//! DNS-07 / DNS-03: what the server says when the upstream's answer carries
//! no addresses — error rcodes and negative (NXDOMAIN / NODATA) answers —
//! compared with mihomo's `withResolver` + `ServeDNS`.

use super::*;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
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
async fn upstream(build: impl Fn(&mut Message) + Send + 'static) -> (Resolver, Arc<AtomicUsize>) {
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
