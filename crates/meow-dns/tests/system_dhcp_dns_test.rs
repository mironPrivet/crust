//! Integration and isolated Linux netns tests for `system` and `dhcp://<iface>`
//! dynamic DNS upstreams and `meow_common::net_change` integration.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use meow_common::net_change::{self, ChangeSource};
use meow_common::DnsMode;
use meow_dns::{DnsClient, NameServerUrl, Resolver};
use meow_trie::DomainTrie;
use parking_lot::RwLock;
use tokio::net::UdpSocket;

/// Spawn a minimal UDP DNS server on `bind_addr` that answers every `A` query
/// with `answer_ip` and counts received packets.
async fn spawn_mock_dns(
    bind_addr: SocketAddr,
    answer_ip: Ipv4Addr,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind(bind_addr).await.expect("bind mock dns");
    let local = sock.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let Ok(req) = Message::from_bytes(&buf[..n]) else {
                continue;
            };
            let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
            resp.metadata.recursion_desired = req.metadata.recursion_desired;
            resp.metadata.recursion_available = true;
            resp.metadata.response_code = ResponseCode::NoError;
            for q in &req.queries {
                resp.add_query(q.clone());
                if q.query_type == RecordType::A {
                    resp.add_answer(Record::from_rdata(
                        q.name.clone(),
                        60,
                        RData::A(A(answer_ip)),
                    ));
                }
            }
            if let Ok(wire) = resp.to_bytes() {
                let _ = sock.send_to(&wire, peer).await;
            }
        }
    });
    (local, hits, handle)
}

#[tokio::test]
async fn system_upstream_resolves_and_switches_on_network_change() {
    let (addr_a, hits_a, task_a) = spawn_mock_dns(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 1, 0, 1),
    )
    .await;
    let (addr_b, hits_b, task_b) = spawn_mock_dns(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 2, 0, 2),
    )
    .await;

    let current = Arc::new(RwLock::new(vec![addr_a]));
    let current_for_fetcher = Arc::clone(&current);
    let client = DnsClient::system_with_fetcher(Arc::new(move || {
        let addrs = current_for_fetcher.read().clone();
        Box::pin(async move { addrs })
    }))
    .with_timeout(Duration::from_secs(2));

    assert_eq!(client.upstream_label(), "system");

    let (ips, _) = client.lookup_ip("app.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))]);
    let hits_a_before = hits_a.load(Ordering::SeqCst);
    assert!(hits_a_before >= 1);

    // Switch system DNS to server B and fire a network-change event.
    *current.write() = vec![addr_b];
    net_change::notify(ChangeSource::Manual);

    // Wait briefly for the background watcher to refresh (or lazy check on query).
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (ips, _) = client.lookup_ip("app.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2))]);
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        hits_a_before,
        "stale server A must not be queried after network change"
    );
    assert!(hits_b.load(Ordering::SeqCst) >= 1);

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn dhcp_upstream_falls_back_across_servers_and_refreshes_on_reset() {
    // Bind and immediately drop a socket to get a port that refuses/fails fast or doesn't answer.
    let (addr_b, _hits_b, task_b) = spawn_mock_dns(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 3, 0, 3),
    )
    .await;
    let (addr_c, _hits_c, task_c) = spawn_mock_dns(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 4, 0, 4),
    )
    .await;

    // A closed UDP port on loopback produces ECONNREFUSED on Linux, causing fast fallback to addr_b.
    let closed_sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let dead_addr = closed_sock.local_addr().unwrap();
    drop(closed_sock);

    let current = Arc::new(RwLock::new(vec![dead_addr, addr_b]));
    let current_for_fetcher = Arc::clone(&current);
    let client = DnsClient::dhcp_with_fetcher(
        "eth0",
        Arc::new(move || {
            let addrs = current_for_fetcher.read().clone();
            Box::pin(async move { addrs })
        }),
    )
    .with_timeout(Duration::from_secs(2));

    assert_eq!(client.upstream_label(), "dhcp://eth0");

    let (ips, _) = client.lookup_ip("corp.internal").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 3, 0, 3))]);

    // Simulate DHCP lease renewal / Tunnel::flush_for_network_change calling reset_connections().
    *current.write() = vec![addr_c];
    client.reset_connections();

    let (ips, _) = client.lookup_ip("corp.internal").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 4, 0, 4))]);

    task_b.abort();
    task_c.abort();
}

#[tokio::test]
async fn dhcp_upstream_empty_discovery_errors_and_recovers_on_network_change() {
    let (addr_a, _hits_a, task_a) = spawn_mock_dns(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 5, 0, 5),
    )
    .await;

    let current: Arc<RwLock<Vec<SocketAddr>>> = Arc::new(RwLock::new(Vec::new()));
    let current_for_fetcher = Arc::clone(&current);
    let client = DnsClient::dhcp_with_fetcher(
        "wlan0",
        Arc::new(move || {
            let addrs = current_for_fetcher.read().clone();
            Box::pin(async move { addrs })
        }),
    )
    .with_timeout(Duration::from_secs(2));

    let err = client.lookup_ip("recover.example").await.unwrap_err();
    assert!(
        err.to_string().contains("no DNS servers discovered"),
        "unexpected error: {err}"
    );

    *current.write() = vec![addr_a];
    net_change::notify(ChangeSource::Os);
    tokio::time::sleep(Duration::from_millis(20)).await;

    let (ips, _) = client.lookup_ip("recover.example").await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 5, 0, 5))]);

    task_a.abort();
}

#[tokio::test]
async fn resolver_builds_with_system_and_dhcp_without_bootstrap() {
    let resolver = Resolver::new_with_bootstrap(
        vec![
            NameServerUrl::parse("system").unwrap(),
            NameServerUrl::parse("dhcp://lo").unwrap(),
        ],
        vec![],
        vec![NameServerUrl::parse("system").unwrap()],
        DnsMode::Normal,
        DomainTrie::new(),
        false,
        false,
        None,
        None,
    )
    .await
    .expect("system and dhcp:// must not require bootstrap");

    let labels: Vec<String> = resolver
        .main_nameservers()
        .iter()
        .map(|c| c.upstream_label())
        .collect();
    assert_eq!(labels, vec!["system", "dhcp://lo"]);

    // Verify build_single_resolver handles both variants directly.
    let sys_client = Resolver::build_single_resolver(&NameServerUrl::System, &HashMap::new());
    assert_eq!(sys_client.upstream_label(), "system");
    let dhcp_client = Resolver::build_single_resolver(
        &NameServerUrl::Dhcp {
            iface: "en0".to_string(),
        },
        &HashMap::new(),
    );
    assert_eq!(dhcp_client.upstream_label(), "dhcp://en0");
}

/// Isolated Linux `netns` E2E test for `dhcp://system` + live DHCPv4
/// `DHCPINFORM`/`DHCPACK` + real rtnetlink network switch (`wifi0` -> `lte0`).
///
/// Run inside an isolated network namespace (never touches host networking):
/// ```sh
/// CRUST_NETNS_TEST=1 unshare -rn <test-bin> --ignored netns_dhcp_inform_and_interface_switch --nocapture
/// ```
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires isolated Linux netns (run with CRUST_NETNS_TEST=1 unshare -rn)"]
async fn netns_dhcp_inform_and_interface_switch() {
    if std::env::var("CRUST_NETNS_TEST").ok().as_deref() != Some("1") {
        panic!("refusing to touch network outside CRUST_NETNS_TEST=1 unshare -rn");
    }

    fn run_ip(args: &[&str]) {
        let status = std::process::Command::new("ip")
            .args(args)
            .status()
            .expect("spawn ip");
        assert!(status.success(), "ip {args:?} failed with {status}");
    }

    // Bring up loopback and two veth pairs simulating Wi-Fi and LTE interfaces.
    run_ip(&["link", "set", "lo", "up"]);
    run_ip(&[
        "link", "add", "wifi0", "type", "veth", "peer", "name", "wifi0p",
    ]);
    run_ip(&["addr", "add", "10.201.1.2/24", "dev", "wifi0"]);
    run_ip(&["addr", "add", "10.201.1.1/24", "dev", "wifi0p"]);
    run_ip(&["link", "set", "wifi0", "up"]);
    run_ip(&["link", "set", "wifi0p", "up"]);

    run_ip(&[
        "link", "add", "lte0", "type", "veth", "peer", "name", "lte0p",
    ]);
    run_ip(&["addr", "add", "10.202.1.2/24", "dev", "lte0"]);
    run_ip(&["addr", "add", "10.202.1.1/24", "dev", "lte0p"]);
    run_ip(&["link", "set", "lte0", "up"]);
    run_ip(&["link", "set", "lte0p", "up"]);

    // Both veth ends live inside this isolated netns; allow packets between
    // local peer addresses across the veth wire.
    for iface in ["wifi0", "wifi0p", "lte0", "lte0p"] {
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/accept_local"), "1")
            .expect("set accept_local in netns");
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/rp_filter"), "0")
            .expect("set rp_filter in netns");
    }

    // Default route starts on wifi0.
    run_ip(&[
        "route",
        "replace",
        "default",
        "via",
        "10.201.1.1",
        "dev",
        "wifi0",
    ]);

    // Spawn mock DNS servers on wifi0p (10.201.1.1:53 -> 198.51.100.1) and lte0p (10.202.1.1:53 -> 198.51.100.2).
    let (_dns_w_addr, _hits_w, dns_w_task) = spawn_mock_dns(
        SocketAddr::from(([10, 201, 1, 1], 53)),
        Ipv4Addr::new(198, 51, 100, 1),
    )
    .await;
    let (_dns_l_addr, _hits_l, dns_l_task) = spawn_mock_dns(
        SocketAddr::from(([10, 202, 1, 1], 53)),
        Ipv4Addr::new(198, 51, 100, 2),
    )
    .await;

    // Spawn mock DHCPv4 servers on wifi0p and lte0p answering DHCPINFORM with Option 6.
    async fn spawn_mock_dhcp(
        iface: &'static str,
        server_ip: Ipv4Addr,
        dns_ip: Ipv4Addr,
    ) -> tokio::task::JoinHandle<()> {
        let opts = meow_common::socket_protect::DialerOpts {
            interface_name: Some(Arc::from(iface)),
            ..Default::default()
        };
        let sock = meow_common::socket_protect::dialer_opts_scope(
            opts,
            meow_common::socket_protect::bind_udp(SocketAddr::from(([0, 0, 0, 0], 67))),
        )
        .await
        .expect("bind mock dhcp server");
        let _ = sock.set_broadcast(true);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if n < 240 || buf[0] != 1 {
                    continue;
                }
                let xid = &buf[4..8];
                let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                let mut ack = vec![0u8; 240];
                ack[0] = 2; // BOOTREPLY
                ack[1] = 1;
                ack[2] = 6;
                ack[4..8].copy_from_slice(xid);
                ack[12..16].copy_from_slice(&ciaddr.octets());
                ack[20..24].copy_from_slice(&server_ip.octets());
                ack[28..34].copy_from_slice(&buf[28..34]);
                ack[236..240].copy_from_slice(&[99, 130, 83, 99]);
                ack.extend_from_slice(&[53, 1, 5]); // DHCPACK
                ack.extend_from_slice(&[54, 4]);
                ack.extend_from_slice(&server_ip.octets());
                ack.extend_from_slice(&[6, 4]);
                ack.extend_from_slice(&dns_ip.octets());
                ack.push(255);
                let target = if !ciaddr.is_unspecified() {
                    SocketAddr::new(IpAddr::V4(ciaddr), peer.port())
                } else {
                    SocketAddr::from(([255, 255, 255, 255], peer.port()))
                };
                let _ = sock.send_to(&ack, target).await;
            }
        })
    }

    let dhcp_w_task = spawn_mock_dhcp(
        "wifi0p",
        Ipv4Addr::new(10, 201, 1, 1),
        Ipv4Addr::new(10, 201, 1, 1),
    )
    .await;
    let dhcp_l_task = spawn_mock_dhcp(
        "lte0p",
        Ipv4Addr::new(10, 202, 1, 1),
        Ipv4Addr::new(10, 202, 1, 1),
    )
    .await;

    // Start the real Linux rtnetlink monitor.
    let _monitor = net_change::spawn_monitor().expect("spawn rtnetlink monitor");
    let mut rx = net_change::subscribe();

    // Query via `dhcp://system` -> resolves wifi0 -> DHCPINFORM -> 10.201.1.1 -> 198.51.100.1.
    let client = DnsClient::dhcp("system").with_timeout(Duration::from_secs(3));
    let (ips, _) = client.lookup_ip("netns.test").await.expect("wifi0 lookup");
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]);

    // Also test explicit `dhcp://lte0` directly while default route is still wifi0.
    let lte_client = DnsClient::dhcp("lte0").with_timeout(Duration::from_secs(3));
    let (lte_ips, _) = lte_client
        .lookup_ip("netns.test")
        .await
        .expect("explicit lte0 lookup");
    assert_eq!(lte_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]);

    // Switch default route from wifi0 to lte0; rtnetlink monitor detects it and
    // triggers `DynamicUpstream` refresh on `dhcp://system`.
    run_ip(&[
        "route",
        "replace",
        "default",
        "via",
        "10.202.1.1",
        "dev",
        "lte0",
    ]);
    tokio::time::timeout(Duration::from_secs(2), rx.changed())
        .await
        .expect("rtnetlink monitor should fire on default route switch")
        .expect("net_change channel open");

    // Wait briefly for proactive refresh (or immediate lazy refresh on query).
    tokio::time::sleep(Duration::from_millis(50)).await;
    let (ips_after, _) = client
        .lookup_ip("netns.test")
        .await
        .expect("lte0 lookup after switch");
    assert_eq!(ips_after, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))]);

    dns_w_task.abort();
    dns_l_task.abort();
    dhcp_w_task.abort();
    dhcp_l_task.abort();
}
