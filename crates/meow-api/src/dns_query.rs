//! `GET /dns/query` rendered the way mihomo's `hub/route/dns.go` does:
//! the upstream `Message` as `Status`/`Question`/`TC`/`RD`/`RA`/`AD`/`CD`
//! plus `Answer`/`Authority`/`Additional` records, each `{name, type, TTL,
//! data}` where `data` is miekg/dns' presentation form of the rdata
//! (`rr.String()` minus the header). Names are escaped like miekg's
//! `UnpackDomainName` (`\DDD` for non-printable bytes, `\X` for the
//! specials), so a label with a space or a UTF-8 byte reads the same as in
//! mihomo.

use hickory_proto::op::Message;
use hickory_proto::rr::{rdata::TXT, Name, RData, Record, RecordType};
use serde::Serialize;
use std::fmt::Write as _;

/// miekg/dns `TypeToString` (name, code). `StringToType` is its reverse and
/// is case-sensitive: `a` is not a type.
const TYPES: &[(&str, u16)] = &[
    ("A", 1),
    ("AAAA", 28),
    ("AFSDB", 18),
    ("AMTRELAY", 260),
    ("ANY", 255),
    ("APL", 42),
    ("ATMA", 34),
    ("AVC", 258),
    ("AXFR", 252),
    ("CAA", 257),
    ("CDNSKEY", 60),
    ("CDS", 59),
    ("CERT", 37),
    ("CNAME", 5),
    ("CSYNC", 62),
    ("DHCID", 49),
    ("DLV", 32769),
    ("DNAME", 39),
    ("DNSKEY", 48),
    ("DS", 43),
    ("EID", 31),
    ("EUI48", 108),
    ("EUI64", 109),
    ("GID", 102),
    ("GPOS", 27),
    ("HINFO", 13),
    ("HIP", 55),
    ("HTTPS", 65),
    ("IPSECKEY", 45),
    ("ISDN", 20),
    ("IXFR", 251),
    ("KEY", 25),
    ("KX", 36),
    ("L32", 105),
    ("L64", 106),
    ("LOC", 29),
    ("LP", 107),
    ("MAILA", 254),
    ("MAILB", 253),
    ("MB", 7),
    ("MD", 3),
    ("MF", 4),
    ("MG", 8),
    ("MINFO", 14),
    ("MR", 9),
    ("MX", 15),
    ("NAPTR", 35),
    ("NID", 104),
    ("NIMLOC", 32),
    ("NINFO", 56),
    ("NS", 2),
    ("NSEC", 47),
    ("NSEC3", 50),
    ("NSEC3PARAM", 51),
    ("NULL", 10),
    ("NXNAME", 128),
    ("NXT", 30),
    ("None", 0),
    ("OPENPGPKEY", 61),
    ("OPT", 41),
    ("PTR", 12),
    ("PX", 26),
    ("RESINFO", 261),
    ("RKEY", 57),
    ("RP", 17),
    ("RRSIG", 46),
    ("RT", 21),
    ("Reserved", 65535),
    ("SIG", 24),
    ("SMIMEA", 53),
    ("SOA", 6),
    ("SPF", 99),
    ("SRV", 33),
    ("SSHFP", 44),
    ("SVCB", 64),
    ("TA", 32768),
    ("TALINK", 58),
    ("TKEY", 249),
    ("TLSA", 52),
    ("TSIG", 250),
    ("TXT", 16),
    ("UID", 101),
    ("UINFO", 100),
    ("UNSPEC", 103),
    ("URI", 256),
    ("X25", 19),
    ("ZONEMD", 63),
    ("NSAP-PTR", 23),
];

/// `dns.StringToType[s]`.
pub(crate) fn string_to_type(s: &str) -> Option<u16> {
    TYPES.iter().find(|(n, _)| *n == s).map(|(_, c)| *c)
}

/// Why a query name could not be packed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NameError {
    /// miekg `ErrRdata`: leading/doubled dot or a label of 64+ bytes.
    BadRdata,
    /// Over 255 wire octets in total.
    TooLong,
}

/// miekg `isDDD`: backslash is already consumed; `s` starts with 3 digits.
fn ddd(s: &[u8]) -> Option<u8> {
    if s.len() < 3 || !s[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let v = u32::from(s[0] - b'0') * 100 + u32::from(s[1] - b'0') * 10 + u32::from(s[2] - b'0');
    u8::try_from(v).ok()
}

/// `dns.IsFqdn`: ends in an unescaped dot.
fn is_fqdn(s: &[u8]) -> bool {
    match s.split_last() {
        Some((b'.', rest)) => {
            let backslashes = rest.iter().rev().take_while(|b| **b == b'\\').count();
            backslashes % 2 == 0
        }
        _ => false,
    }
}

/// `msg.SetQuestion(dns.Fqdn(name), ..)` + pack: the presentation-form
/// `name` as wire labels.
pub(crate) fn parse_query_name(name: &str) -> Result<Name, NameError> {
    let mut bytes = name.as_bytes().to_vec();
    if !is_fqdn(&bytes) {
        bytes.push(b'.');
    }
    if bytes == b"." {
        return Name::from_labels(Vec::<Vec<u8>>::new()).map_err(|_| NameError::BadRdata);
    }
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if let Some(b) = ddd(&bytes[i + 1..]) {
                    cur.push(b);
                    i += 4;
                } else if let Some(&b) = bytes.get(i + 1) {
                    cur.push(b);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'.' => {
                if cur.is_empty() || cur.len() >= 64 {
                    return Err(NameError::BadRdata);
                }
                labels.push(std::mem::take(&mut cur));
                i += 1;
            }
            b => {
                cur.push(b);
                i += 1;
            }
        }
    }
    if !cur.is_empty() {
        if cur.len() >= 64 {
            return Err(NameError::BadRdata);
        }
        labels.push(cur);
    }
    let wire = labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1;
    if wire > 255 {
        return Err(NameError::TooLong);
    }
    Name::from_labels(labels).map_err(|_| NameError::BadRdata)
}

fn special(b: u8) -> bool {
    matches!(
        b,
        b'.' | b' ' | b'\'' | b'@' | b';' | b'(' | b')' | b'"' | b'\\'
    )
}

/// miekg `UnpackDomainName` text form of a name (`.` for the root).
pub(crate) fn go_name(name: &Name) -> String {
    let mut out = String::new();
    for label in name.iter() {
        for &b in label {
            if special(b) {
                out.push('\\');
                out.push(char::from(b));
            } else if !(b' '..=b'~').contains(&b) {
                let _ = write!(out, "\\{b:03}");
            } else {
                out.push(char::from(b));
            }
        }
        out.push('.');
    }
    if out.is_empty() {
        out.push('.');
    }
    out
}

/// miekg `sprintTxt`: each character-string quoted, space separated.
fn go_txt(txt: &TXT) -> String {
    let mut out = String::new();
    for (i, s) in txt.txt_data.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        push_txt_bytes(&mut out, s);
        out.push('"');
    }
    out
}

fn push_txt_bytes(out: &mut String, s: &[u8]) {
    for &b in s {
        if b == b'"' || b == b'\\' {
            out.push('\\');
            out.push(char::from(b));
        } else if !(b' '..=b'~').contains(&b) {
            let _ = write!(out, "\\{b:03}");
        } else {
            out.push(char::from(b));
        }
    }
}

/// `rr.String()` minus the header: the rdata in presentation form.
fn go_data(rdata: &RData) -> String {
    match rdata {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(a) => a.0.to_string(),
        RData::CNAME(n) => go_name(&n.0),
        RData::NS(n) => go_name(&n.0),
        RData::PTR(n) => go_name(&n.0),
        RData::MX(mx) => format!("{} {}", mx.preference, go_name(&mx.exchange)),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            go_name(&srv.target)
        ),
        RData::SOA(soa) => format!(
            "{} {} {} {} {} {} {}",
            go_name(&soa.mname),
            go_name(&soa.rname),
            soa.serial,
            soa.refresh,
            soa.retry,
            soa.expire,
            soa.minimum
        ),
        RData::TXT(txt) => go_txt(txt),
        RData::CAA(caa) => {
            let flag = u8::from(caa.issuer_critical) << 7 | caa.reserved_flags;
            let mut value = String::from("\"");
            push_txt_bytes(&mut value, &caa.value);
            value.push('"');
            format!("{flag} {} {value}", caa.tag)
        }
        other => other.to_string(),
    }
}

#[derive(Serialize)]
struct QuestionJson {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Qtype")]
    qtype: u16,
    #[serde(rename = "Qclass")]
    qclass: u16,
}

fn records(records: &[Record]) -> serde_json::Value {
    serde_json::Value::Array(
        records
            .iter()
            .map(|r| {
                serde_json::json!({
                    "name": go_name(&r.name),
                    "type": u16::from(r.record_type()),
                    "TTL": r.ttl,
                    "data": go_data(&r.data),
                })
            })
            .collect(),
    )
}

/// The JSON object mihomo's `queryDNS` renders for `resp`. `asked` is the
/// question the API sent, used when the upstream echoed none.
pub(crate) fn render(resp: &Message, asked: &Name, qtype: RecordType) -> serde_json::Value {
    let questions: Vec<QuestionJson> = if resp.queries.is_empty() {
        vec![QuestionJson {
            name: go_name(asked),
            qtype: u16::from(qtype),
            qclass: 1,
        }]
    } else {
        resp.queries
            .iter()
            .map(|q| QuestionJson {
                name: go_name(&q.name),
                qtype: u16::from(q.query_type),
                qclass: u16::from(q.query_class),
            })
            .collect()
    };
    let m = &resp.metadata;
    let mut out = serde_json::Map::new();
    out.insert("Status".into(), u16::from(m.response_code).into());
    out.insert(
        "Question".into(),
        serde_json::to_value(questions).unwrap_or_default(),
    );
    out.insert("TC".into(), m.truncation.into());
    out.insert("RD".into(), m.recursion_desired.into());
    out.insert("RA".into(), m.recursion_available.into());
    out.insert("AD".into(), m.authentic_data.into());
    out.insert("CD".into(), m.checking_disabled.into());
    if !resp.answers.is_empty() {
        out.insert("Answer".into(), records(&resp.answers));
    }
    if !resp.authorities.is_empty() {
        out.insert("Authority".into(), records(&resp.authorities));
    }
    if !resp.additionals.is_empty() {
        out.insert("Additional".into(), records(&resp.additionals));
    }
    serde_json::Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_table_is_case_sensitive() {
        assert_eq!(string_to_type("A"), Some(1));
        assert_eq!(string_to_type("AAAA"), Some(28));
        assert_eq!(string_to_type("NSAP-PTR"), Some(23));
        assert_eq!(string_to_type("a"), None);
        assert_eq!(string_to_type("255"), None);
        assert_eq!(string_to_type("BOGUS"), None);
    }

    #[test]
    fn query_names_pack_like_miekg() {
        assert!(parse_query_name("").unwrap().is_root());
        assert!(parse_query_name(".").unwrap().is_root());
        assert_eq!(
            go_name(&parse_query_name("host-a.test").unwrap()),
            "host-a.test."
        );
        assert_eq!(
            go_name(&parse_query_name("a b.test").unwrap()),
            "a\\ b.test."
        );
        assert_eq!(
            go_name(&parse_query_name("\u{4e2d}.test").unwrap()),
            "\\228\\184\\173.test."
        );
        assert_eq!(parse_query_name("a..b"), Err(NameError::BadRdata));
        assert_eq!(parse_query_name(".a"), Err(NameError::BadRdata));
        assert_eq!(
            parse_query_name(&format!("{}.test", "a".repeat(70))),
            Err(NameError::BadRdata)
        );
        assert_eq!(
            parse_query_name(&vec!["a".repeat(60); 5].join(".")),
            Err(NameError::TooLong)
        );
        // `\.` is a literal dot inside one label; `\065` is `A`.
        let n = parse_query_name("a\\.b.test").unwrap();
        assert_eq!(n.num_labels(), 2);
        assert_eq!(go_name(&n), "a\\.b.test.");
        assert_eq!(go_name(&parse_query_name("\\065.test").unwrap()), "A.test.");
    }

    #[test]
    fn txt_is_quoted_and_escaped() {
        let txt = TXT::new(vec!["he\"llo".to_string(), "x".to_string()]);
        assert_eq!(go_txt(&txt), "\"he\\\"llo\" \"x\"");
    }
}
