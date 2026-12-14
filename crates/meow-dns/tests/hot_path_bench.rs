//! Manual micro-benchmark of the fake-IP serve path (`try_answer_local`),
//! the DNS leg of `meow-bench`. Ignored by default:
//! `cargo test --release -p meow-dns --test hot_path_bench -- --ignored --nocapture`

use std::sync::Arc;
use std::time::Instant;

use meow_common::DnsMode;
use meow_dns::server::{DnsServer, LocalAnswer};
use meow_dns::Resolver;
use meow_dns::{MemoryStore, Pool};

fn query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

#[test]
#[ignore]
fn fakeip_try_answer_local() {
    let mut resolver = Resolver::new(
        Vec::new(),
        Vec::new(),
        DnsMode::FakeIp,
        meow_trie::DomainTrie::new(),
        true,
        false,
    );
    resolver.set_fakeip_v4(Arc::new(
        Pool::new(
            "198.18.0.1/16".parse().unwrap(),
            Arc::new(MemoryStore::new(65532)),
        )
        .unwrap(),
    ));
    let hits: Vec<Vec<u8>> = (0..500)
        .map(|i| query(&format!("bench-cache-{i}.bench.")))
        .collect();
    let misses: Vec<Vec<u8>> = (0..200_000)
        .map(|i| query(&format!("bench-miss-1781234567-{i}.bench.")))
        .collect();
    for q in &hits {
        let _ = DnsServer::try_answer_local(q, &resolver);
    }
    let mut best_hit = f64::MAX;
    let mut best_miss = f64::MAX;
    for round in 0..7 {
        let t = Instant::now();
        let mut n = 0usize;
        for i in 0..200_000 {
            if let LocalAnswer::Answer(a) = DnsServer::try_answer_local(&hits[i % 500], &resolver) {
                n += a.response.len();
            }
        }
        let hit = t.elapsed().as_nanos() as f64 / 200_000.0;
        // Misses are unique names per round so each allocates a fresh address.
        let off = round * 20_000;
        let t = Instant::now();
        for i in 0..20_000 {
            if let LocalAnswer::Answer(a) = DnsServer::try_answer_local(&misses[off + i], &resolver)
            {
                n += a.response.len();
            }
        }
        let miss = t.elapsed().as_nanos() as f64 / 20_000.0;
        std::hint::black_box(n);
        best_hit = best_hit.min(hit);
        best_miss = best_miss.min(miss);
    }
    println!("try_answer_local: hit {best_hit:.0} ns, miss(alloc) {best_miss:.0} ns");
}
