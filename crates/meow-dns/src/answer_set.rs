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
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AnswerShape {
    /// Distinct non-query names, uncompressed wire form.
    names: Box<[Box<[u8]>]>,
    recs: Box<[ShapeRec]>,
}

impl AnswerShape {
    pub(crate) fn new(names: Vec<Box<[u8]>>, recs: Vec<ShapeRec>) -> Self {
        Self {
            names: names.into(),
            recs: recs.into(),
        }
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
}

impl AnswerSet {
    /// The seconds the minimum-TTL record carries: sub-second remainders
    /// round up to 1, like the single-record path.
    pub(crate) fn ttl_secs(&self) -> u32 {
        self.ttl.as_secs().clamp(1, u64::from(u32::MAX)) as u32
    }

    /// Append the answer records to `buf` (a response whose question starts
    /// at offset 12) and return the record count.
    pub(crate) fn write_answers(&self, buf: &mut Vec<u8>) -> u16 {
        let ttl = self.ttl_secs();
        let Some(shape) = &self.shape else {
            for ip in &self.ips {
                buf.extend_from_slice(&[0xc0, 0x0c]);
                write_tail(buf, rtype(*ip), ttl);
                write_addr(buf, *ip);
            }
            return clamp_count(self.ips.len());
        };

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
        );
        let set = AnswerSet {
            ips: [IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))]
                .into_iter()
                .collect(),
            ttl: Duration::from_secs(45),
            shape: Some(Arc::new(shape)),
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
