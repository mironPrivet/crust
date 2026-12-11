//! The address answer section the DNS server relays to its clients.
//!
//! mihomo hands the client the upstream answer section intact (`withResolver`
//! returns the cached/forwarded `D.Msg`): every A/AAAA record of the RRset
//! plus the CNAME chain, in upstream order, each record under its own owner
//! name and with its own TTL (the cache ages them by one common delta).
//!
//! The address pipeline here works on `IpAddr` lists, so that shape is carried
//! next to them: an [`AnswerShape`] is recorded only when the answer is not a
//! plain "all records owned by the query name, all with one TTL" RRset — i.e.
//! when it has a CNAME chain or mixed TTLs. Plain RRsets (the overwhelmingly
//! common case) need nothing beyond the IP list, and the writer reproduces
//! them from it without any per-record bookkeeping.

use crate::cache::IpList;
use hickory_proto::op::Message;
use hickory_proto::rr::{Name, Record, RecordType};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Owner-name index meaning "the query name" — written as a compression
/// pointer to the question, so one shape serves any case the client used.
pub(crate) const QNAME: u16 = u16::MAX;

/// Compression pointers address 14 bits.
const MAX_POINTER_OFFSET: usize = 0x3fff;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecData {
    /// CNAME whose target is `names[idx]`.
    Cname(u16),
    Addr(IpAddr),
}

/// One relayed record. `extra` is the record's TTL above the answer minimum:
/// mihomo serves `ttl_i - (min - remaining)`, which is `remaining + extra`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ShapeRec {
    /// `QNAME` or an index into `AnswerShape::names`.
    pub(crate) owner: u16,
    pub(crate) data: RecData,
    pub(crate) extra: u32,
}

/// The relayed records of one family's answer, in upstream order.
#[derive(Debug, PartialEq)]
pub(crate) struct AnswerShape {
    /// Distinct non-query names, uncompressed wire form.
    names: Box<[Box<[u8]>]>,
    recs: Box<[ShapeRec]>,
    /// Whether the upstream set RA. mihomo hands its message on, so the
    /// client sees the upstream's bit, not a constant.
    ra: bool,
    /// How far the answer section's minimum TTL sits above the minimum over
    /// the whole message (answer + authority + additional), which is what
    /// mihomo caches by. A fresh answer is written from `ttl + lift`; a cache
    /// hit ages the answer section to its remaining lifetime.
    lift: u32,
    /// The authority / additional records that came with the answer, relayed
    /// like the answer itself (only `authority` and `additional` are used).
    extras: Option<Arc<Sections>>,
}

impl AnswerShape {
    pub(crate) fn new(
        names: Vec<Box<[u8]>>,
        recs: Vec<ShapeRec>,
        ra: bool,
        lift: u32,
        extras: Option<Arc<Sections>>,
    ) -> Self {
        Self {
            names: names.into(),
            recs: recs.into(),
            ra,
            lift,
            extras,
        }
    }

    pub(crate) fn ra(&self) -> bool {
        self.ra
    }

    pub(crate) fn extras(&self) -> Option<&Arc<Sections>> {
        self.extras.as_ref()
    }
}

/// A multi-record or CNAME-bearing address answer for the server.
/// Single plain records stay on the allocation-free `Answer(ip, ttl)` path.
#[derive(Clone, Debug)]
pub(crate) struct AnswerSet {
    pub(crate) ips: IpList,
    /// Remaining lifetime of the answer (the minimum TTL), clamped by the
    /// resolver.
    pub(crate) ttl: Duration,
    pub(crate) shape: Option<Arc<AnswerShape>>,
    /// True for a cache hit: the other sections age to `ttl` like mihomo's
    /// `updateTTL`; a fresh upstream answer keeps the TTLs it came with.
    pub(crate) aged: bool,
}

impl AnswerSet {
    /// The seconds the minimum-TTL record carries: the upstream's own TTL,
    /// 0 included, like the single-record path.
    pub(crate) fn ttl_secs(&self) -> u32 {
        self.ttl.as_secs().min(u64::from(u32::MAX)) as u32
    }

    /// Append the answer records to `buf` (a response whose question starts
    /// at offset 12) and return the record count.
    pub(crate) fn write_answers(&self, buf: &mut Vec<u8>) -> u16 {
        let mut ttl = self.ttl_secs();
        let Some(shape) = &self.shape else {
            for ip in &self.ips {
                buf.extend_from_slice(&[0xc0, 0x0c]);
                write_tail(buf, rtype(*ip), ttl);
                write_addr(buf, *ip);
            }
            return clamp_count(self.ips.len());
        };

        if !self.aged {
            ttl = ttl.saturating_add(shape.lift);
        }
        // Offset of the first occurrence of each name, for compression.
        let mut seen: smallvec::SmallVec<[u16; 4]> = smallvec::smallvec![0; shape.names.len()];
        for rec in &*shape.recs {
            let rec_ttl = ttl.saturating_add(rec.extra);
            match rec.owner {
                QNAME => buf.extend_from_slice(&[0xc0, 0x0c]),
                idx => write_name(buf, &shape.names, &mut seen, idx),
            }
            match rec.data {
                RecData::Addr(ip) => {
                    write_tail(buf, rtype(ip), rec_ttl);
                    write_addr(buf, ip);
                }
                RecData::Cname(target) => {
                    write_tail(buf, 5, rec_ttl);
                    let len_at = buf.len();
                    buf.extend_from_slice(&[0, 0]);
                    write_name(buf, &shape.names, &mut seen, target);
                    let rdlen = (buf.len() - len_at - 2) as u16;
                    buf[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
                }
            }
        }
        clamp_count(shape.recs.len())
    }
}

fn clamp_count(n: usize) -> u16 {
    n.min(usize::from(u16::MAX)) as u16
}

fn rtype(ip: IpAddr) -> u16 {
    if ip.is_ipv4() {
        1
    } else {
        28
    }
}

/// `TYPE CLASS TTL` — what follows an owner name.
fn write_tail(buf: &mut Vec<u8>, rtype: u16, ttl: u32) {
    buf.extend_from_slice(&rtype.to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x01]); // CLASS IN
    buf.extend_from_slice(&ttl.to_be_bytes());
}

fn write_addr(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf.extend_from_slice(&4u16.to_be_bytes());
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.extend_from_slice(&16u16.to_be_bytes());
            buf.extend_from_slice(&v6.octets());
        }
    }
}

/// Write `names[idx]`, as a pointer when it was already written.
fn write_name(buf: &mut Vec<u8>, names: &[Box<[u8]>], seen: &mut [u16], idx: u16) {
    let i = usize::from(idx);
    let Some(name) = names.get(i) else {
        // A shape never references past its table; keep the wire valid anyway.
        buf.push(0);
        return;
    };
    if seen[i] != 0 {
        buf.extend_from_slice(&(0xc000 | seen[i]).to_be_bytes());
        return;
    }
    if buf.len() <= MAX_POINTER_OFFSET {
        seen[i] = buf.len() as u16;
    }
    buf.extend_from_slice(name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn name(s: &str) -> Box<[u8]> {
        let mut out = Vec::new();
        for label in s.trim_end_matches('.').split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.into()
    }

    #[test]
    fn plain_set_writes_one_record_per_ip_under_the_question_name() {
        let set = AnswerSet {
            ips: [
                IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3)),
                IpAddr::V4(Ipv4Addr::new(3, 3, 3, 1)),
            ]
            .into_iter()
            .collect(),
            ttl: Duration::from_secs(60),
            shape: None,
            aged: false,
        };
        let mut buf = Vec::new();
        assert_eq!(set.write_answers(&mut buf), 2);
        assert_eq!(buf.len(), 2 * 16);
        assert_eq!(&buf[..2], &[0xc0, 0x0c]);
        assert_eq!(&buf[12..16], &[3, 3, 3, 3]);
        assert_eq!(&buf[28..32], &[3, 3, 3, 1]);
    }

    #[test]
    fn shaped_set_keeps_order_owners_and_per_record_ttl() {
        let shape = AnswerShape::new(
            vec![name("hop1.zone.t"), name("hop2.zone.t")],
            vec![
                ShapeRec {
                    owner: QNAME,
                    data: RecData::Cname(0),
                    extra: 0,
                },
                ShapeRec {
                    owner: 0,
                    data: RecData::Cname(1),
                    extra: 20,
                },
                ShapeRec {
                    owner: 1,
                    data: RecData::Addr(IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))),
                    extra: 40,
                },
            ],
            true,
            0,
            None,
        );
        let set = AnswerSet {
            ips: [IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))]
                .into_iter()
                .collect(),
            ttl: Duration::from_secs(45),
            shape: Some(Arc::new(shape)),
            aged: false,
        };
        let mut buf = vec![0u8; 12]; // stand-in for header+question prefix
        assert_eq!(set.write_answers(&mut buf), 3);
        let b = &buf[12..];
        // rec 1: pointer owner, CNAME, ttl 45, rdata = hop1 name (full)
        assert_eq!(&b[..2], &[0xc0, 0x0c]);
        assert_eq!(&b[2..4], &5u16.to_be_bytes());
        assert_eq!(&b[6..10], &45u32.to_be_bytes());
        let hop1_len = name("hop1.zone.t").len();
        assert_eq!(&b[10..12], &(hop1_len as u16).to_be_bytes());
        let hop1_at = 12 + 12; // buf offset of the hop1 rdata name
        assert_eq!(&b[12..12 + hop1_len], &name("hop1.zone.t")[..]);
        // rec 2: owner hop1 -> pointer to the rdata above, ttl 65
        let r2 = 12 + hop1_len;
        assert_eq!(&b[r2..r2 + 2], &(0xc000u16 | hop1_at as u16).to_be_bytes());
        assert_eq!(&b[r2 + 2..r2 + 4], &5u16.to_be_bytes());
        assert_eq!(&b[r2 + 6..r2 + 10], &65u32.to_be_bytes());
    }
}

/// The sections of an upstream answer that carries no addresses — an
/// NXDOMAIN/NODATA with its SOA, or a CNAME that leads nowhere — relayed to
/// the client as mihomo does: `withResolver` hands the upstream message on
/// with only the rcode/AA touched, so the client sees the same answer,
/// authority and additional records, each with the TTL the cache ages it to.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Sections {
    answers: Box<[Record]>,
    authority: Box<[Record]>,
    additional: Box<[Record]>,
    /// The upstream's RA bit (see [`AnswerShape`]); `Default` leaves it off,
    /// every constructor sets it.
    ra: bool,
}

impl Sections {
    /// The relayable records of `message`; `None` when it has none. Hop-level
    /// TSIG/SIG records never travel (they cannot verify client-side).
    pub(crate) fn from_message(message: &Message) -> Option<Arc<Self>> {
        let sections = Self {
            answers: Self::keep(&message.answers),
            authority: Self::keep(&message.authorities),
            additional: Self::keep(&message.additionals),
            ra: message.metadata.recursion_available,
        };
        let empty = sections.answers.is_empty()
            && sections.authority.is_empty()
            && sections.additional.is_empty();
        // A message without RA still has to remember that, even with nothing
        // else to relay.
        (!empty || !sections.ra).then(|| Arc::new(sections))
    }

    /// The authority and additional records of a positive answer (its answer
    /// section is carried by the [`AnswerShape`] / address list); `None` when
    /// it has neither.
    pub(crate) fn extras_of(message: &Message) -> Option<Arc<Self>> {
        let sections = Self {
            answers: Box::default(),
            authority: Self::keep(&message.authorities),
            additional: Self::keep(&message.additionals),
            ra: message.metadata.recursion_available,
        };
        (!sections.authority.is_empty() || !sections.additional.is_empty())
            .then(|| Arc::new(sections))
    }

    fn keep(records: &[Record]) -> Box<[Record]> {
        records
            .iter()
            .filter(|r| !matches!(r.record_type(), RecordType::TSIG | RecordType::SIG))
            .cloned()
            .collect()
    }

    pub(crate) fn ra(&self) -> bool {
        self.ra
    }

    /// The smallest TTL of any record held — what mihomo's `minimalTTL` sees
    /// beyond the answer section.
    pub(crate) fn min_ttl(&self) -> Option<u32> {
        self.answers
            .iter()
            .chain(&*self.authority)
            .chain(&*self.additional)
            .map(|r| r.ttl)
            .min()
    }

    /// Add the records to `response`. `remaining` is `None` for an answer
    /// straight from the upstream (TTLs as sent) and the cache entry's
    /// remaining whole seconds for a hit: mihomo's `updateTTL` then shifts
    /// each section so its minimum reads `remaining`, never above a record's
    /// own TTL and never below 1. Records owned by the query name are written
    /// under the name the client asked with.
    pub(crate) fn add_to(&self, response: &mut Message, qname: &Name, remaining: Option<u32>) {
        let aged = |records: &[Record]| -> Vec<Record> {
            let min = records.iter().map(|r| r.ttl).min().unwrap_or(0);
            records
                .iter()
                .map(|record| {
                    let mut record = record.clone();
                    if record.name.eq_ignore_root(qname) {
                        record.name = qname.clone();
                    }
                    if let Some(remaining) = remaining {
                        let aged = i64::from(record.ttl) - i64::from(min) + i64::from(remaining);
                        record.ttl = aged.clamp(1, i64::from(record.ttl.max(1))) as u32;
                    }
                    record
                })
                .collect()
        };
        response.add_answers(aged(&self.answers));
        response.add_authorities(aged(&self.authority));
        response.add_additionals(aged(&self.additional));
    }
}

/// A negative address answer — NODATA or NXDOMAIN — plus what the upstream
/// sent alongside it, as the server relays it.
#[derive(Clone, Debug, Default)]
pub(crate) struct Negative {
    /// Answered from the hosts table (mihomo's `r.Copy()` path) rather than
    /// relayed from an upstream or synthesised empty.
    pub(crate) local: bool,
    pub(crate) sections: Option<Arc<Sections>>,
    /// Remaining whole seconds of the cache entry the answer came from;
    /// `None` for an answer straight from the upstream.
    pub(crate) remaining: Option<u32>,
}

impl Negative {
    /// A synthesised negative with nothing to relay (hosts, ipv6 off, ...).
    pub(crate) fn bare() -> Self {
        Self::default()
    }

    /// A NODATA from the hosts table (the name is mapped, but not for this
    /// family).
    pub(crate) fn local() -> Self {
        Self {
            local: true,
            ..Self::default()
        }
    }

    /// The RA bit the client should see: the upstream's, true when the
    /// negative was synthesised here.
    pub(crate) fn ra(&self) -> bool {
        self.sections.as_ref().is_none_or(|s| s.ra())
    }

    pub(crate) fn fresh(sections: Option<Arc<Sections>>) -> Self {
        Self {
            local: false,
            sections,
            remaining: None,
        }
    }

    pub(crate) fn cached(sections: Option<Arc<Sections>>, remaining: Duration) -> Self {
        Self {
            local: false,
            sections,
            remaining: Some(remaining.as_secs().min(u64::from(u32::MAX)) as u32),
        }
    }
}
