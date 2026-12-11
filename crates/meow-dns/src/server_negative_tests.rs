//! DNS-07 / DNS-03: what the server says when the upstream's answer carries
//! no addresses — error rcodes and negative (NXDOMAIN / NODATA) answers —
//! compared with mihomo's `withResolver` + `ServeDNS`.

use super::*;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{CNAME, SOA};
use hickory_proto::rr::{RData, Record};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_common::DnsMode;
use std::sync::atomic::{AtomicUsize, Ordering};

fn query(host: &str, qtype: RecordType) -> Vec<u8> {
    let mut m = Message::new(0x4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(host.parse().unwrap(), qtype));
    m.to_bytes().unwrap()
}

/// An upstream that answers every query with `build`, counting them.
async fn upstream_addr(
    build: impl Fn(&mut Message) + Send + 'static,
) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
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
    (addr, seen)
}

async fn upstream(build: impl Fn(&mut Message) + Send + 'static) -> (Resolver, Arc<AtomicUsize>) {
    let (addr, seen) = upstream_addr(build).await;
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

fn decode(wire: &[u8]) -> Message {
    Message::from_bytes(wire).expect("response decodes")
}

/// NOTIMP and FORMERR from the upstream reach the client as they are (RA set,
/// empty body); REFUSED and SERVFAIL — which mihomo's `batchExchange` turns
/// into an error — become a bare SERVFAIL (QR + RD, no RA). Same through the
/// task path and the inline cache probe, for A and AAAA.
#[tokio::test]
async fn upstream_error_rcodes_follow_mihomo() {
    for (code, want, ra) in [
        (ResponseCode::NotImp, ResponseCode::NotImp, true),
        (ResponseCode::FormErr, ResponseCode::FormErr, true),
        (ResponseCode::Refused, ResponseCode::ServFail, false),
        (ResponseCode::ServFail, ResponseCode::ServFail, false),
    ] {
        for qtype in [RecordType::A, RecordType::AAAA] {
            let (resolver, seen) = upstream(move |m| m.metadata.response_code = code).await;
            let q = query("err.t.", qtype);
            for round in 0..2 {
                let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
                let m = decode(&wire);
                let label = format!("{code} {qtype} round {round}");
                assert_eq!(m.metadata.response_code, want, "{label}");
                assert_eq!(m.metadata.recursion_available, ra, "{label}: RA");
                assert!(m.metadata.recursion_desired, "{label}: RD echoed");
                assert!(m.answers.is_empty() && m.authorities.is_empty(), "{label}");
                assert_eq!(m.queries.len(), 1, "{label}: question echoed");
                // Error answers have no cacheable body: each query is
                // re-asked and the inline probe never answers it.
                assert!(
                    matches!(
                        DnsServer::try_answer_local(&q, &resolver),
                        LocalAnswer::Upstream
                    ),
                    "{label}: must not be cached"
                );
            }
            assert!(seen.load(Ordering::SeqCst) >= 2, "{code} {qtype}");
        }
    }
}

fn soa(ttl: u32) -> Record {
    Record::from_rdata(
        "zone.t.".parse().unwrap(),
        ttl,
        RData::SOA(SOA::new(
            "ns.zone.t.".parse().unwrap(),
            "h.zone.t.".parse().unwrap(),
            7,
            3600,
            600,
            86400,
            45,
        )),
    )
}

fn soa_rows(m: &Message) -> Vec<(String, u32)> {
    m.authorities
        .iter()
        .map(|r| (r.name.to_string(), r.ttl))
        .collect()
}

/// DNS-03: an NXDOMAIN / NODATA keeps the upstream's SOA in the authority
/// section — on the answer that went upstream and on the cache hit that
/// follows, whose TTL has aged (mihomo returns the upstream message intact).
/// The cache lifetime is the SOA *record's* TTL (120), not its MINIMUM (45).
#[tokio::test]
async fn negative_answers_relay_the_upstream_soa() {
    for (nxdomain, qtype) in [
        (true, RecordType::A),
        (true, RecordType::AAAA),
        (false, RecordType::A),
        (false, RecordType::AAAA),
    ] {
        let (resolver, seen) = upstream(move |m| {
            if nxdomain {
                m.metadata.response_code = ResponseCode::NXDomain;
            }
            m.add_authority(soa(120));
        })
        .await;
        let q = query("neg.t.", qtype);
        let want_rcode = if nxdomain {
            ResponseCode::NXDomain
        } else {
            ResponseCode::NoError
        };

        let first = decode(&DnsServer::handle_query(&q, &resolver).await.unwrap());
        let label = format!("nxdomain={nxdomain} {qtype}");
        assert_eq!(first.metadata.response_code, want_rcode, "{label}");
        assert!(first.answers.is_empty(), "{label}");
        assert_eq!(soa_rows(&first), [("zone.t.".to_string(), 120)], "{label}");

        // The inline probe answers from cache without asking again, SOA aged.
        let LocalAnswer::Answer(LocalResponse { response, .. }) =
            DnsServer::try_answer_local(&q, &resolver)
        else {
            panic!("{label}: a negative with an SOA must be cached");
        };
        let hit = decode(&response);
        assert_eq!(hit.metadata.response_code, want_rcode, "{label}: hit");
        let rows = soa_rows(&hit);
        assert_eq!(rows.len(), 1, "{label}: hit keeps the SOA");
        assert!((118..=120).contains(&rows[0].1), "{label}: aged {rows:?}");
        assert_eq!(
            seen.load(Ordering::SeqCst),
            1,
            "{label}: one upstream query"
        );
    }
}

/// A negative with no record at all has minimal TTL 0 in mihomo and is not
/// cached; it carries no authority section either.
#[tokio::test]
async fn negative_without_soa_is_empty_and_not_cached() {
    let (resolver, seen) = upstream(|m| m.metadata.response_code = ResponseCode::NXDomain).await;
    let q = query("nosoa.t.", RecordType::A);
    for _ in 0..2 {
        let m = decode(&DnsServer::handle_query(&q, &resolver).await.unwrap());
        assert_eq!(m.metadata.response_code, ResponseCode::NXDomain);
        assert!(m.authorities.is_empty() && m.answers.is_empty());
    }
    assert_eq!(seen.load(Ordering::SeqCst), 2, "asked again, not cached");
}

/// A name whose CNAME leads to no address (NODATA with only the CNAME) is
/// answered with that CNAME, not an empty answer (mihomo relays the message).
#[tokio::test]
async fn cname_only_answer_is_relayed_not_emptied() {
    let (resolver, _seen) = upstream(|m| {
        m.add_answer(Record::from_rdata(
            "alias.t.".parse().unwrap(),
            100,
            RData::CNAME(CNAME("dangling.zone.t.".parse().unwrap())),
        ));
    })
    .await;
    for qtype in [RecordType::A, RecordType::AAAA] {
        let q = {
            let mut m = Message::new(0x4242, MessageType::Query, OpCode::Query);
            m.metadata.recursion_desired = true;
            m.add_query(Query::query(
                hickory_proto::rr::Name::from_ascii("Alias.T.").unwrap(),
                qtype,
            ));
            m.to_bytes().unwrap()
        };
        for round in ["upstream", "cache"] {
            let wire = DnsServer::handle_query(&q, &resolver).await.unwrap();
            let m = decode(&wire);
            assert_eq!(m.metadata.response_code, ResponseCode::NoError);
            assert_eq!(m.answers.len(), 1, "{qtype} {round}");
            let rec = &m.answers[0];
            assert_eq!(rec.record_type(), RecordType::CNAME, "{qtype} {round}");
            assert_eq!(
                rec.name.to_string(),
                "Alias.T.",
                "owner keeps the client's case"
            );
            assert!(
                (99..=100).contains(&rec.ttl),
                "{qtype} {round}: {}",
                rec.ttl
            );
            assert!(matches!(&rec.data, RData::CNAME(t) if t.0.to_string() == "dangling.zone.t."));
        }
    }
}

/// HTTPS / SVCB for a fake-ip name that the upstream has no record for get
/// mihomo's empty NOERROR (`handleMsgWithEmptyAnswer`) — no SOA, no NXDOMAIN —
/// without an upstream round trip.
#[tokio::test]
async fn fake_ip_https_and_svcb_are_empty_answers() {
    use crate::fakeip::{MemoryStore, Pool};
    let (addr, seen) = upstream_addr(|m| {
        m.add_authority(soa(120));
    })
    .await;
    let mut resolver = Resolver::new(
        vec![addr],
        Vec::new(),
        DnsMode::FakeIp,
        meow_trie::DomainTrie::new(),
        false,
        true,
    );
    resolver.set_fakeip_v4(Arc::new(
        Pool::new(
            "198.18.0.0/16".parse().unwrap(),
            Arc::new(MemoryStore::new(32)),
        )
        .unwrap(),
    ));
    for qtype in [RecordType::HTTPS, RecordType::SVCB] {
        let m = decode(
            &DnsServer::handle_query(&query("fake.t.", qtype), &resolver)
                .await
                .unwrap(),
        );
        assert_eq!(m.metadata.response_code, ResponseCode::NoError, "{qtype}");
        assert!(m.answers.is_empty() && m.authorities.is_empty(), "{qtype}");
    }
    // `withFakeIP` answers HTTPS/SVCB itself: the upstream is never asked.
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

/// DNS-10: mihomo sends a failed exchange (SERVFAIL / REFUSED) twice — the
/// client's attempt and one background retry — and no more.
#[tokio::test]
async fn failed_exchange_is_retried_once_in_background() {
    let (addr, seen) = upstream_addr(|m| m.metadata.response_code = ResponseCode::ServFail).await;
    let resolver = Arc::new(Resolver::new(
        vec![addr],
        Vec::new(),
        DnsMode::Normal,
        meow_trie::DomainTrie::new(),
        false,
        true,
    ));
    resolver.arm_retry();
    let wire = DnsServer::handle_query(&query("fail.t.", RecordType::A), &resolver)
        .await
        .unwrap();
    assert_eq!(decode(&wire).metadata.response_code, ResponseCode::ServFail);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "one retry, not a retry loop"
    );
}

/// DNS-10: `fallback:` is queried at the same time as the main servers —
/// even when the main answer is accepted — unless `fallback-lazy-query`.
#[tokio::test]
async fn fallback_races_main_unless_lazy() {
    use std::net::Ipv4Addr;
    for lazy in [false, true] {
        let (main, main_seen) = upstream_addr(|m| {
            m.add_answer(Record::from_rdata(
                "ok.t.".parse().unwrap(),
                60,
                RData::A(Ipv4Addr::new(1, 1, 1, 1).into()),
            ));
        })
        .await;
        let (fallback, fallback_seen) = upstream_addr(|m| {
            m.add_answer(Record::from_rdata(
                "ok.t.".parse().unwrap(),
                60,
                RData::A(Ipv4Addr::new(2, 2, 2, 2).into()),
            ));
        })
        .await;
        let mut resolver = Resolver::new(
            vec![main],
            vec![fallback],
            DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        );
        resolver.set_fallback_lazy_query(lazy);
        let wire = DnsServer::handle_query(&query("ok.t.", RecordType::A), &resolver)
            .await
            .unwrap();
        let answer = decode(&wire).answers;
        assert!(
            matches!(&answer[0].data, RData::A(a) if a.0 == Ipv4Addr::new(1, 1, 1, 1)),
            "lazy={lazy}: the accepted main answer wins"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(main_seen.load(Ordering::SeqCst), 1, "lazy={lazy}");
        assert_eq!(
            fallback_seen.load(Ordering::SeqCst),
            usize::from(!lazy),
            "lazy={lazy}: fallback races main only when not lazy"
        );
    }
}
