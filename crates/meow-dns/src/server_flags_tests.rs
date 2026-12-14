//! DNS-05: header flags, OPT and the authority / additional sections of the
//! answers the server builds, compared with mihomo (`withResolver` forces AA
//! and leaves RA to the upstream; `withHosts` answers on a copy of the
//! request with AA and RA on; `ServeDNS` builds SERVFAIL on a fresh message;
//! `Service.ServeMsg` answers an OPT-bearing query with a 1232-byte OPT).

use super::*;
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, NS};
use hickory_proto::rr::{RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_common::DnsMode;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicUsize, Ordering};

fn query_wire(host: &str, qtype: RecordType, edns: Option<bool>, cd: bool) -> Vec<u8> {
    let mut m = Message::new(0x4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.metadata.checking_disabled = cd;
    m.add_query(Query::query(host.parse().unwrap(), qtype));
    if let Some(dnssec_ok) = edns {
        let mut e = Edns::new();
        e.set_dnssec_ok(dnssec_ok);
        e.set_max_payload(4096);
        m.edns = Some(e);
    }
    m.to_bytes().unwrap()
}

async fn upstream_with(
    build: impl Fn(&mut Message) + Send + 'static,
) -> (Resolver, Arc<AtomicUsize>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            counter.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_bytes(&buf[..len]).unwrap();
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.add_queries(req.queries.iter().cloned());
            build(&mut resp);
            let _ = socket.send_to(&resp.to_bytes().unwrap(), peer).await;
        }
    });
    let resolver = Resolver::new(
        vec![addr],
        Vec::new(),
        DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    );
    (resolver, seen)
}

fn a_record(host: &str, ttl: u32) -> Record {
    Record::from_rdata(
        host.parse().unwrap(),
        ttl,
        RData::A(A(Ipv4Addr::new(1, 2, 3, 4))),
    )
}

/// Answer the query with RA per `ra`, one A record, and an NS + glue pair.
fn with_sections(ra: bool, ttl: u32) -> impl Fn(&mut Message) + Send + 'static {
    move |resp| {
        resp.metadata.recursion_available = ra;
        let owner = resp.queries[0].name.to_string();
        resp.add_answer(a_record(&owner, ttl));
        resp.add_authority(Record::from_rdata(
            "zone.t.".parse().unwrap(),
            ttl + 40,
            RData::NS(NS("ns1.zone.t.".parse().unwrap())),
        ));
        resp.add_additional(a_record("ns1.zone.t.", ttl + 80));
    }
}

fn flags(wire: &[u8]) -> (bool, bool, bool, bool, bool, bool) {
    let m = Message::from_bytes(wire).unwrap();
    (
        m.metadata.message_type == MessageType::Response,
        m.metadata.authoritative,
        m.metadata.recursion_desired,
        m.metadata.recursion_available,
        m.metadata.checking_disabled,
        m.metadata.truncation,
    )
}

/// An upstream answer carries AA (forced), the client's RD/CD, and the RA the
/// upstream set — fresh from the upstream and again from the cache.
#[tokio::test]
async fn relayed_answer_forces_aa_and_follows_upstream_ra() {
    for ra in [true, false] {
        let (resolver, seen) = upstream_with(move |resp| {
            resp.metadata.recursion_available = ra;
            let owner = resp.queries[0].name.to_string();
            resp.add_answer(a_record(&owner, 120));
        })
        .await;
        let q = query_wire("plain.t.", RecordType::A, None, true);
        for round in 0..2 {
            let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
            // (QR, AA, RD, RA, CD, TC)
            assert_eq!(
                flags(&wire),
                (true, true, true, ra, true, false),
                "ra={ra} round={round}"
            );
        }
        assert_eq!(seen.load(Ordering::SeqCst), 1, "second answer is cached");
        let local = match DnsServer::try_answer_local(&q, &resolver) {
            LocalAnswer::Answer(local) => local.response,
            other => panic!("cache hit expected, got {other:?}"),
        };
        assert_eq!(flags(&local), (true, true, true, ra, true, false));
    }
}

/// NODATA and NXDOMAIN answers keep the upstream's RA too.
#[tokio::test]
async fn relayed_negatives_follow_upstream_ra() {
    for (rcode, ra) in [
        (ResponseCode::NoError, false),
        (ResponseCode::NXDomain, false),
        (ResponseCode::NXDomain, true),
    ] {
        let (resolver, _) = upstream_with(move |resp| {
            resp.metadata.recursion_available = ra;
            resp.metadata.response_code = rcode;
            resp.add_authority(Record::from_rdata(
                "zone.t.".parse().unwrap(),
                60,
                RData::SOA(hickory_proto::rr::rdata::SOA::new(
                    "ns.zone.t.".parse().unwrap(),
                    "h.zone.t.".parse().unwrap(),
                    1,
                    2,
                    3,
                    4,
                    60,
                )),
            ));
        })
        .await;
        let q = query_wire("neg.t.", RecordType::A, None, false);
        for round in 0..2 {
            let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
            let m = Message::from_bytes(&wire).unwrap();
            assert_eq!(m.metadata.response_code, rcode, "{rcode} round {round}");
            assert!(m.metadata.authoritative, "AA forced");
            assert_eq!(m.metadata.recursion_available, ra, "{rcode} ra={ra}");
            assert_eq!(m.authorities.len(), 1, "SOA relayed");
        }
    }
}

/// An upstream answer's authority and additional records reach the client,
/// on the upstream query and on the cache hit, aged like `updateTTL`.
#[tokio::test]
async fn positive_answer_relays_authority_and_additional() {
    let (resolver, seen) = upstream_with(with_sections(true, 60)).await;
    let q = query_wire("auth.t.", RecordType::A, None, false);

    let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
    let m = Message::from_bytes(&wire).unwrap();
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.authorities.len(), 1, "NS relayed");
    assert_eq!(m.additionals.len(), 1, "glue relayed");
    assert_eq!(
        (m.answers[0].ttl, m.authorities[0].ttl, m.additionals[0].ttl),
        (60, 100, 140),
        "fresh answer keeps the upstream TTLs"
    );
    assert_eq!(m.authorities[0].name, "zone.t.".parse().unwrap());

    let cached = match DnsServer::try_answer_local(&q, &resolver) {
        LocalAnswer::Answer(local) => local.response,
        other => panic!("cache hit expected, got {other:?}"),
    };
    let m = Message::from_bytes(&cached).unwrap();
    assert_eq!(m.answers.len(), 1);
    assert_eq!(m.authorities.len(), 1, "NS relayed from the cache");
    assert_eq!(m.additionals.len(), 1, "glue relayed from the cache");
    // Each section ages so its own minimum reads the remaining lifetime
    // (60 s, within a second of the fresh answer).
    for (label, ttl) in [
        ("answer", m.answers[0].ttl),
        ("authority", m.authorities[0].ttl),
        ("additional", m.additionals[0].ttl),
    ] {
        assert!((58..=60).contains(&ttl), "{label} ttl {ttl}");
    }
    assert_eq!(seen.load(Ordering::SeqCst), 1);
}

/// The authority section's smaller TTL bounds the cache lifetime and the
/// answer's own TTL keeps its offset above it (`minimalTTL` over all three
/// sections, then `updateTTL` per section).
#[tokio::test]
async fn cache_lifetime_is_the_minimum_over_all_sections() {
    let (resolver, _) = upstream_with(|resp| {
        resp.metadata.recursion_available = true;
        let owner = resp.queries[0].name.to_string();
        resp.add_answer(a_record(&owner, 300));
        resp.add_authority(Record::from_rdata(
            "zone.t.".parse().unwrap(),
            30,
            RData::NS(NS("ns1.zone.t.".parse().unwrap())),
        ));
    })
    .await;
    let q = query_wire("min.t.", RecordType::A, None, false);
    let fresh =
        Message::from_bytes(&DnsServer::handle_query(&q, &resolver).await.unwrap()).unwrap();
    assert_eq!((fresh.answers[0].ttl, fresh.authorities[0].ttl), (300, 30));
    let cached = match DnsServer::try_answer_local(&q, &resolver) {
        LocalAnswer::Answer(local) => Message::from_bytes(&local.response).unwrap(),
        other => panic!("cache hit expected, got {other:?}"),
    };
    // Answer ages to the remaining lifetime of the *entry* (30 s), not 300.
    assert!(
        (28..=30).contains(&cached.answers[0].ttl),
        "{}",
        cached.answers[0].ttl
    );
}

/// An OPT-bearing query is answered with a fresh 1232-byte OPT (DO echoed)
/// on the relay path, whatever payload the client advertised.
#[tokio::test]
async fn relayed_answer_carries_a_1232_opt() {
    let (resolver, _) = upstream_with(with_sections(true, 60)).await;
    for dnssec_ok in [false, true] {
        let q = query_wire("opt.t.", RecordType::A, Some(dnssec_ok), false);
        for _ in 0..2 {
            let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
            let m = Message::from_bytes(&wire).unwrap();
            let edns = m.edns.expect("OPT echoed");
            assert_eq!(edns.max_payload(), 1232);
            assert_eq!(edns.flags().dnssec_ok, dnssec_ok);
            assert!(!m
                .additionals
                .iter()
                .any(|r| r.record_type() == RecordType::OPT));
        }
    }
    // No OPT in, no OPT out.
    let q = query_wire("opt.t.", RecordType::A, None, false);
    let m = Message::from_bytes(&DnsServer::handle_query(&q, &resolver).await.unwrap()).unwrap();
    assert!(m.edns.is_none());
}

fn resolver_with_hosts() -> Resolver {
    let mut hosts = meow_trie::DomainTrie::new();
    hosts.insert(
        "h.t",
        crate::resolver::HostEntry::Addresses(vec![std::net::IpAddr::V4(Ipv4Addr::new(
            10, 1, 1, 1,
        ))]),
    );
    Resolver::new(Vec::new(), Vec::new(), DnsMode::Normal, hosts, true, true)
}

/// `withHosts` answers on a copy of the request: AA and RA forced on, the
/// request's CD echoed, and the client's own OPT record returned unchanged.
#[tokio::test]
async fn hosts_answer_is_a_copy_of_the_request() {
    let resolver = resolver_with_hosts();
    let q = query_wire("h.t.", RecordType::A, Some(true), true);
    for wire in [
        DnsServer::handle_query(&q, &resolver).await.unwrap(),
        match DnsServer::try_answer_local(&q, &resolver) {
            LocalAnswer::Answer(local) => local.response,
            other => panic!("hosts answer expected, got {other:?}"),
        },
    ] {
        assert_eq!(flags(&wire), (true, true, true, true, true, false));
        let m = Message::from_bytes(&wire).unwrap();
        assert_eq!(m.answers.len(), 1);
        let edns = m.edns.expect("client OPT copied");
        assert_eq!(edns.max_payload(), 4096, "copy of the request OPT");
        assert!(edns.flags().dnssec_ok);
    }
    // A hosts name asked for the other family: NODATA, still AA + RA.
    let q = query_wire("h.t.", RecordType::AAAA, None, false);
    let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
    assert_eq!(flags(&wire), (true, true, true, true, false, false));
}

/// SERVFAIL is built on a fresh message: QR, RD, CD and nothing else.
#[tokio::test]
async fn servfail_has_neither_aa_nor_ra() {
    let (resolver, _) = upstream_with(|resp| {
        resp.metadata.response_code = ResponseCode::ServFail;
        resp.metadata.recursion_available = true;
        resp.metadata.authoritative = true;
    })
    .await;
    let q = query_wire("fail.t.", RecordType::A, None, true);
    let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
    assert_eq!(flags(&wire), (true, false, true, false, true, false));
}

/// A query with RD clear gets an answer with RD clear (AA forced, RA kept).
#[tokio::test]
async fn rd_is_echoed_not_forced() {
    let (resolver, _) = upstream_with(with_sections(true, 60)).await;
    let mut q = query_wire("rd.t.", RecordType::A, None, false);
    q[2] &= !0x01;
    let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
    assert_eq!(flags(&wire), (true, true, false, true, false, false));
}
