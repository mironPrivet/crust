//! DNS-01: the address answer section is the upstream's, intact — every
//! A/AAAA record of the RRset and the CNAME chain, in order — on the first
//! (upstream) query and on the cache-hit query alike (mihomo `withResolver`).

use super::*;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, AAAA, CNAME};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_common::DnsMode;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

fn name(s: &str) -> Name {
    s.parse().unwrap()
}

fn a(owner: &str, ttl: u32, o: [u8; 4]) -> Record {
    Record::from_rdata(name(owner), ttl, RData::A(A(Ipv4Addr::from(o))))
}

fn aaaa(owner: &str, ttl: u32, last: u16) -> Record {
    Record::from_rdata(
        name(owner),
        ttl,
        RData::AAAA(AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))),
    )
}

fn cname(owner: &str, ttl: u32, target: &str) -> Record {
    Record::from_rdata(name(owner), ttl, RData::CNAME(CNAME(name(target))))
}

fn query(host: &str, qtype: RecordType, edns: bool) -> Vec<u8> {
    let mut m = Message::new(0x4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(name(host), qtype));
    if edns {
        m.edns = Some(hickory_proto::op::Edns::new());
    }
    m.to_bytes().unwrap()
}

/// A one-shot upstream: it answers a single query, so a second client query
/// can only be served if the cache kept the whole answer.
async fn resolver_answering(records: Vec<Record>) -> Resolver {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = upstream.recv_from(&mut buf).await.unwrap();
        let req = Message::from_bytes(&buf[..len]).unwrap();
        let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
        resp.add_queries(req.queries.iter().cloned());
        for r in records {
            resp.add_answer(r);
        }
        upstream
            .send_to(&resp.to_bytes().unwrap(), peer)
            .await
            .unwrap();
    });
    Resolver::new(
        vec![addr],
        Vec::new(),
        DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    )
}

type Row = (String, RecordType, u32, String);

fn rows(wire: &[u8]) -> Vec<Row> {
    let m = Message::from_bytes(wire).expect("response decodes");
    m.answers
        .iter()
        .map(|r| {
            let data = match &r.data {
                RData::A(a) => a.0.to_string(),
                RData::AAAA(a) => a.0.to_string(),
                RData::CNAME(c) => c.0.to_string(),
                other => panic!("unexpected {other:?}"),
            };
            (r.name.to_string(), r.record_type(), r.ttl, data)
        })
        .collect()
}

fn row(owner: &str, t: RecordType, ttl: u32, data: &str) -> Row {
    (owner.to_string(), t, ttl, data.to_string())
}

/// First query goes upstream, second is a cache hit answered inline by
/// `try_answer_local`; both must equal `expected` (the cache hit may be at
/// most one second older).
async fn assert_relayed(resolver: &Resolver, q: &[u8], expected: &[Row]) {
    let first = DnsServer::handle_query(q, resolver).await.unwrap();
    assert_eq!(rows(&first), expected, "upstream answer");
    let m = Message::from_bytes(&first).unwrap();
    assert_eq!(usize::from(m.metadata.response_code.low()), 0);

    let LocalAnswer::Answer(LocalResponse { response, .. }) =
        DnsServer::try_answer_local(q, resolver)
    else {
        panic!("a fresh cache entry must answer locally");
    };
    let hit = rows(&response);
    assert_eq!(hit.len(), expected.len(), "cache-hit record count");
    for (got, want) in hit.iter().zip(expected) {
        assert_eq!((&got.0, got.1, &got.3), (&want.0, want.1, &want.3));
        assert!(got.2 <= want.2 && got.2 + 2 >= want.2, "aged TTL {got:?}");
    }
    // handle_query on the warm cache agrees with the inline path byte for byte.
    let again = DnsServer::handle_query(q, resolver).await.unwrap();
    assert_eq!(again, response, "task path vs inline path on a cache hit");
}

#[tokio::test]
async fn multi_a_rrset_keeps_every_record_in_upstream_order() {
    let r = resolver_answering(vec![
        a("multi.t.", 60, [3, 3, 3, 3]),
        a("multi.t.", 60, [3, 3, 3, 1]),
        a("multi.t.", 60, [3, 3, 3, 2]),
    ])
    .await;
    assert_relayed(
        &r,
        &query("multi.t.", RecordType::A, false),
        &[
            row("multi.t.", RecordType::A, 60, "3.3.3.3"),
            row("multi.t.", RecordType::A, 60, "3.3.3.1"),
            row("multi.t.", RecordType::A, 60, "3.3.3.2"),
        ],
    )
    .await;
}

#[tokio::test]
async fn multi_aaaa_rrset_keeps_every_record_in_upstream_order() {
    let r = resolver_answering(vec![
        aaaa("v6.t.", 60, 3),
        aaaa("v6.t.", 60, 1),
        aaaa("v6.t.", 60, 2),
    ])
    .await;
    assert_relayed(
        &r,
        &query("v6.t.", RecordType::AAAA, false),
        &[
            row("v6.t.", RecordType::AAAA, 60, "2001:db8::3"),
            row("v6.t.", RecordType::AAAA, 60, "2001:db8::1"),
            row("v6.t.", RecordType::AAAA, 60, "2001:db8::2"),
        ],
    )
    .await;
}

#[tokio::test]
async fn cname_then_a_is_relayed_with_each_records_own_owner_and_ttl() {
    let r = resolver_answering(vec![
        cname("cname.t.", 100, "target.t."),
        a("target.t.", 200, [5, 5, 5, 5]),
    ])
    .await;
    assert_relayed(
        &r,
        &query("cname.t.", RecordType::A, false),
        &[
            row("cname.t.", RecordType::CNAME, 100, "target.t."),
            row("target.t.", RecordType::A, 200, "5.5.5.5"),
        ],
    )
    .await;
}

#[tokio::test]
async fn cname_chain_with_two_addresses_is_relayed_whole() {
    let r = resolver_answering(vec![
        cname("chain.t.", 50, "hop1.zone.t."),
        cname("hop1.zone.t.", 70, "hop2.zone.t."),
        a("hop2.zone.t.", 90, [6, 6, 6, 6]),
        a("hop2.zone.t.", 90, [6, 6, 6, 7]),
    ])
    .await;
    assert_relayed(
        &r,
        &query("chain.t.", RecordType::A, true),
        &[
            row("chain.t.", RecordType::CNAME, 50, "hop1.zone.t."),
            row("hop1.zone.t.", RecordType::CNAME, 70, "hop2.zone.t."),
            row("hop2.zone.t.", RecordType::A, 90, "6.6.6.6"),
            row("hop2.zone.t.", RecordType::A, 90, "6.6.6.7"),
        ],
    )
    .await;
}

#[tokio::test]
async fn mixed_ttl_rrset_keeps_per_record_ttls_like_mihomo() {
    // mihomo `updateTTL` ages every record by one common delta (cache hit);
    // the first (upstream) answer is untouched: 30 and 300 stay.
    let r = resolver_answering(vec![
        a("mix.t.", 30, [1, 0, 1, 1]),
        a("mix.t.", 300, [1, 0, 1, 2]),
    ])
    .await;
    assert_relayed(
        &r,
        &query("mix.t.", RecordType::A, false),
        &[
            row("mix.t.", RecordType::A, 30, "1.0.1.1"),
            row("mix.t.", RecordType::A, 300, "1.0.1.2"),
        ],
    )
    .await;
}

#[tokio::test]
async fn owner_names_keep_the_clients_query_case() {
    let r = resolver_answering(vec![
        cname("CaSe.T.", 100, "target.t."),
        a("target.t.", 100, [5, 5, 5, 5]),
    ])
    .await;
    // Hand-built wire: hickory's name parser would fold the case.
    let mut q = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x04CaSe\x01T\x00\x00\x01\x00\x01");
    let resp = DnsServer::handle_query(&q, &r).await.unwrap();
    let m = Message::from_bytes(&resp).unwrap();
    assert_eq!(m.answers.len(), 2);
    assert_eq!(&resp[12..12 + 8], b"\x04CaSe\x01T\x00", "question verbatim");
    // The first answer's owner is a pointer back to the question, so the
    // client's case survives; the CNAME target keeps the upstream's name.
    assert_eq!(&resp[24..26], &[0xc0, 0x0c]);
}

#[tokio::test]
async fn single_plain_record_still_takes_the_single_record_path() {
    let r = resolver_answering(vec![a("plain.t.", 120, [1, 1, 1, 1])]).await;
    assert_relayed(
        &r,
        &query("plain.t.", RecordType::A, false),
        &[row("plain.t.", RecordType::A, 120, "1.1.1.1")],
    )
    .await;
}

#[tokio::test]
async fn oversize_set_is_truncated_for_udp_clients_only() {
    let records: Vec<Record> = (0..60u8)
        .map(|i| a("big.t.", 60, [10, 0, 0, i + 1]))
        .collect();
    let r = resolver_answering(records).await;
    let q = query("big.t.", RecordType::A, false);
    let full = DnsServer::handle_query(&q, &r).await.unwrap();
    assert_eq!(Message::from_bytes(&full).unwrap().answers.len(), 60);
    assert!(full.len() > 512);

    let udp = fit_udp_reply(&q, full.clone());
    let m = Message::from_bytes(&udp).unwrap();
    assert!(udp.len() <= 512, "{} bytes", udp.len());
    assert!(m.metadata.truncation, "TC must be set");
    assert!(m.answers.len() < 60 && !m.answers.is_empty());
    // Records survive in order from the front.
    assert_eq!(rows(&udp)[0].3, "10.0.0.1");

    // A client advertising 4096 gets the whole thing, no TC.
    let big = query("big.t.", RecordType::A, false);
    let mut with_edns = Message::from_bytes(&big).unwrap();
    with_edns.edns = Some({
        let mut e = hickory_proto::op::Edns::new();
        e.set_max_payload(4096);
        e
    });
    let q4096 = with_edns.to_bytes().unwrap();
    let kept = fit_udp_reply(&q4096, full.clone());
    assert_eq!(kept, full);
}

#[tokio::test]
async fn hosts_entries_answer_every_address_of_the_family_with_hosts_ttl() {
    let mut hosts = meow_trie::DomainTrie::new();
    hosts.insert(
        "myhost.test",
        crate::resolver::HostEntry::Addresses(vec![
            std::net::IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            std::net::IpAddr::V4(Ipv4Addr::new(9, 9, 9, 8)),
        ]),
    );
    let r = Resolver::new(Vec::new(), Vec::new(), DnsMode::Normal, hosts, true, true);
    let wire = DnsServer::handle_query(&query("myhost.test.", RecordType::A, false), &r)
        .await
        .unwrap();
    // mihomo `withHosts.handleIPs` appends one record per address of the
    // queried family; the TTL is its hard-coded 10 s (DNS-04).
    assert_eq!(
        rows(&wire),
        [
            row("myhost.test.", RecordType::A, 10, "9.9.9.9"),
            row("myhost.test.", RecordType::A, 10, "9.9.9.8")
        ]
    );
}

/// DNS-02 end to end: a UDP client that advertised nothing gets a reply cut
/// to 512 bytes with TC set — on the upstream-bound query and on the
/// cache-hit query alike — and the TCP retry returns the whole RRset
/// untruncated (mihomo `serverHandler.ServeDNS`: `Truncate` only when UDP).
#[tokio::test]
async fn udp_reply_is_cut_with_tc_and_the_tcp_retry_gets_everything() {
    use tokio::net::{TcpStream, UdpSocket};

    let records: Vec<Record> = (0..60u8)
        .map(|i| a("big.t.", 60, [10, 0, 0, i + 1]))
        .collect();
    let resolver = Arc::new(resolver_answering(records).await);
    let bound = DnsServer::new(resolver, "127.0.0.1:0".parse().unwrap())
        .bind()
        .await
        .unwrap();
    let addr = bound.local_addr().unwrap();
    let serve = tokio::spawn(bound.run());
    let q = query("big.t.", RecordType::A, false);

    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // 1st: resolved upstream; 2nd: served from the warm cache.
    for round in ["upstream", "cache"] {
        sock.send_to(&q, addr).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let (len, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let m = Message::from_bytes(&buf[..len]).unwrap();
        assert!(len <= 512, "{round}: {len} bytes");
        assert!(m.metadata.truncation, "{round}: TC must be set");
        assert!(
            (1..60).contains(&m.answers.len()),
            "{round}: {} answers",
            m.answers.len()
        );
    }

    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_u16(q.len() as u16).await.unwrap();
    tcp.write_all(&q).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(3), tcp.read_u16())
        .await
        .unwrap()
        .unwrap();
    let mut wire = vec![0u8; usize::from(n)];
    tcp.read_exact(&mut wire).await.unwrap();
    let m = Message::from_bytes(&wire).unwrap();
    assert!(!m.metadata.truncation, "TCP is never truncated");
    assert_eq!(m.answers.len(), 60);
    assert!(wire.len() > 512);
    serve.abort();
}

/// DNS-04: the served TTL is the upstream's own — no 10 s floor, no 3600 s
/// ceiling (mihomo `putMsgToCache` / `updateTTL`). A 0 TTL stays 0 and is
/// not cached; a small TTL is served as-is and ages on cache hits but never
/// reads below 1 while the entry is fresh.
#[tokio::test]
async fn upstream_ttl_is_served_without_a_floor_or_ceiling() {
    for (ttl, cacheable) in [(0u32, false), (1, true), (3, true), (86_400, true)] {
        let r = resolver_answering(vec![a("t.t.", ttl, [1, 0, 0, 3])]).await;
        let q = query("t.t.", RecordType::A, false);
        let first = DnsServer::handle_query(&q, &r).await.unwrap();
        assert_eq!(
            rows(&first),
            [row("t.t.", RecordType::A, ttl, "1.0.0.3")],
            "ttl {ttl}: fresh answer carries the upstream TTL"
        );
        let LocalAnswer::Answer(LocalResponse { response, .. }) =
            DnsServer::try_answer_local(&q, &r)
        else {
            // A 0-TTL answer must not have been cached.
            assert!(!cacheable, "ttl {ttl}: a cacheable answer must hit locally");
            continue;
        };
        assert!(cacheable, "ttl {ttl}: a 0 TTL must not be cached");
        let hit = rows(&response);
        assert_eq!(hit.len(), 1);
        assert!(
            hit[0].2 >= 1 && hit[0].2 <= ttl,
            "ttl {ttl}: cache hit reads {}",
            hit[0].2
        );
    }
}
