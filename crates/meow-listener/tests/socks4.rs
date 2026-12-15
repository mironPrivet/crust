//! LS-06: SOCKS4 / SOCKS4a parity with mihomo
//! (`transport/socks4` `ServerHandshake`, `listener/socks/tcp.go`).
//!
//! Every exchange is raw bytes; the expected reply bytes come from the Go
//! source: `00 5A` granted, `00 5D` (identd mismatched) when the USERID
//! fails the authenticator, `00 5B` for a request we refuse, the request's
//! port + IPv4 fields echoed back verbatim.
#![cfg(all(feature = "listener-socks5", feature = "listener-mixed"))]

mod common;

use common::{direct_tunnel, spawn_echo_server};
use meow_common::auth::{AuthConfig, Credentials};
use meow_listener::MixedListener;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn loopback_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (accepted, connected) = tokio::join!(listener.accept(), TcpStream::connect(addr));
    (accepted.unwrap().0, connected.unwrap())
}

/// Direct-mode tunnel whose `hosts:` maps `echo.test` to loopback, so a 4a
/// domain resolves without any nameserver.
fn hosts_tunnel() -> meow_tunnel::Tunnel {
    let mut hosts = meow_trie::DomainTrie::new();
    hosts.insert(
        "echo.test",
        meow_dns::HostEntry::Addresses(vec!["127.0.0.1".parse().unwrap()]),
    );
    let resolver = Arc::new(meow_dns::Resolver::new(
        vec![],
        vec![],
        meow_common::DnsMode::Normal,
        hosts,
        true,
        true,
    ));
    let tunnel = meow_tunnel::Tunnel::new(resolver);
    tunnel.set_mode(meow_common::TunnelMode::Direct);
    tunnel
}

fn auth_with(user: &str, pass: &str) -> AuthConfig {
    let mut m = HashMap::new();
    m.insert(user.to_string(), pass.to_string());
    AuthConfig::new(Arc::new(Credentials::new(m)), Vec::new())
}

/// Drive `handle_socks4` directly (the `socks` listener path) with `request`;
/// returns the client side.
async fn start_socks4(auth: Option<AuthConfig>) -> TcpStream {
    let (server, client) = loopback_pair().await;
    let tunnel = hosts_tunnel();
    let src: SocketAddr = "192.0.2.10:12345".parse().unwrap();
    tokio::spawn(async move {
        meow_listener::socks5::handle_socks4(
            &tunnel,
            server,
            src,
            None,
            auth.as_ref(),
            "socks",
            0,
            None,
        )
        .await;
    });
    client
}

fn v4_request(port: u16, ip: [u8; 4], userid: &[u8], domain: Option<&[u8]>) -> Vec<u8> {
    let mut r = vec![0x04, 0x01];
    r.extend_from_slice(&port.to_be_bytes());
    r.extend_from_slice(&ip);
    r.extend_from_slice(userid);
    r.push(0);
    if let Some(d) = domain {
        r.extend_from_slice(d);
        r.push(0);
    }
    r
}

async fn read_reply(c: &mut TcpStream) -> [u8; 8] {
    let mut reply = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut reply))
        .await
        .expect("SOCKS4 reply timed out")
        .expect("SOCKS4 reply read failed");
    reply
}

async fn assert_echo(c: &mut TcpStream) {
    c.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(2), c.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .unwrap();
    assert_eq!(&buf, b"hello");
}

async fn assert_closed_silently(c: &mut TcpStream) {
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf))
        .await
        .expect("connection was not closed");
    assert!(matches!(n, Ok(0) | Err(_)), "expected EOF, got {n:?}");
}

#[tokio::test]
async fn socks4_connect_ipv4_granted_and_relays() {
    let echo = spawn_echo_server().await;
    let mut c = start_socks4(None).await;
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"", None))
        .await
        .unwrap();
    let reply = read_reply(&mut c).await;
    let mut expected = [0x00, 0x5A, 0, 0, 127, 0, 0, 1];
    expected[2..4].copy_from_slice(&echo.port().to_be_bytes());
    assert_eq!(reply, expected, "port/IP echo the request verbatim");
    assert_echo(&mut c).await;
}

#[tokio::test]
async fn socks4a_domain_after_userid_is_resolved_and_relayed() {
    let echo = spawn_echo_server().await;
    let mut c = start_socks4(None).await;
    // DSTIP 0.0.0.1 marks 4a; the reply still echoes 0.0.0.1.
    c.write_all(&v4_request(
        echo.port(),
        [0, 0, 0, 1],
        b"me",
        Some(b"echo.test"),
    ))
    .await
    .unwrap();
    let reply = read_reply(&mut c).await;
    assert_eq!(reply[..2], [0x00, 0x5A]);
    assert_eq!(reply[4..8], [0, 0, 0, 1]);
    assert_echo(&mut c).await;
}

#[tokio::test]
async fn socks4a_ip_literal_name_is_treated_as_address() {
    // Upstream re-parses `host:port` with socks5.ParseAddr, so an IP-looking
    // 4a name becomes an IP destination.
    let echo = spawn_echo_server().await;
    let mut c = start_socks4(None).await;
    c.write_all(&v4_request(
        echo.port(),
        [0, 0, 0, 7],
        b"",
        Some(b"127.0.0.1"),
    ))
    .await
    .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5A]);
    assert_echo(&mut c).await;
}

#[tokio::test]
async fn socks4_0_0_0_0_is_a_plain_ip_not_4a() {
    // isReservedIP excludes the unspecified address: no domain is read, the
    // reply is granted and the (unroutable) dial simply fails afterwards.
    let mut c = start_socks4(None).await;
    c.write_all(&v4_request(9, [0, 0, 0, 0], b"", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await, [0x00, 0x5A, 0, 9, 0, 0, 0, 0]);
}

#[tokio::test]
async fn socks4_auth_userid_checked_with_empty_password() {
    let echo = spawn_echo_server().await;

    // `users:` entry with an empty password: the USERID alone authenticates.
    let mut c = start_socks4(Some(auth_with("alice", ""))).await;
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"alice", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5A]);
    assert_echo(&mut c).await;

    // Unknown USERID: 0x5D (identd mismatched), request fields echoed, close.
    let mut c = start_socks4(Some(auth_with("alice", ""))).await;
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"mallory", None))
        .await
        .unwrap();
    let reply = read_reply(&mut c).await;
    assert_eq!(reply[..2], [0x00, 0x5D]);
    assert_eq!(reply[2..4], echo.port().to_be_bytes());
    assert_eq!(reply[4..8], [127, 0, 0, 1]);
    assert_closed_silently(&mut c).await;

    // Known user but non-empty password: Verify(user, "") fails.
    let mut c = start_socks4(Some(auth_with("alice", "secret"))).await;
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"alice", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5D]);
    assert_closed_silently(&mut c).await;

    // No USERID at all under auth.
    let mut c = start_socks4(Some(auth_with("alice", ""))).await;
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5D]);
}

#[tokio::test]
async fn socks4_bind_and_bad_version_close_without_reply() {
    // CMD BIND: upstream returns errCommandNotSupported before any write.
    let mut c = start_socks4(None).await;
    c.write_all(&[0x04, 0x02, 0, 80, 127, 0, 0, 1, 0])
        .await
        .unwrap();
    assert_closed_silently(&mut c).await;

    // Overlong USERID (> 256 bytes): readUntilNull errors, silent close.
    let mut c = start_socks4(None).await;
    let mut r = vec![0x04, 0x01, 0, 80, 127, 0, 0, 1];
    r.extend(std::iter::repeat_n(b'u', 300));
    c.write_all(&r).await.unwrap();
    assert_closed_silently(&mut c).await;
}

#[tokio::test]
async fn socks4a_overlong_domain_is_refused_without_panic() {
    // Upstream panics on a >255-byte name (nil ParseAddr); crust answers 0x5B.
    let mut c = start_socks4(None).await;
    let long = vec![b'a'; 256];
    c.write_all(&v4_request(80, [0, 0, 0, 1], b"", Some(&long)))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5B]);
    assert_closed_silently(&mut c).await;
}

/// The mixed listener hands a leading `0x04` to the SOCKS4 handler.
#[tokio::test]
async fn mixed_listener_dispatches_socks4() {
    let echo = spawn_echo_server().await;
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = probe.local_addr().unwrap();
    let listener = MixedListener::new(direct_tunnel(), bound, "mixed".into());
    tokio::spawn(async move {
        let _ = listener.run_on(probe).await;
    });
    let mut c = TcpStream::connect(bound).await.unwrap();
    c.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"x", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut c).await[..2], [0x00, 0x5A]);
    assert_echo(&mut c).await;
}

/// Under a `users:` store the mixed listener applies the same USERID check.
#[tokio::test]
async fn mixed_listener_socks4_with_users_store() {
    let echo = spawn_echo_server().await;
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = probe.local_addr().unwrap();
    let mut m = HashMap::new();
    m.insert("alice".to_string(), String::new());
    let listener = MixedListener::new(direct_tunnel(), bound, "mixed".into())
        .with_users(Some(Arc::new(Credentials::new(m))));
    tokio::spawn(async move {
        let _ = listener.run_on(probe).await;
    });
    let mut bad = TcpStream::connect(bound).await.unwrap();
    bad.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"eve", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut bad).await[..2], [0x00, 0x5D]);
    let mut good = TcpStream::connect(bound).await.unwrap();
    good.write_all(&v4_request(echo.port(), [127, 0, 0, 1], b"alice", None))
        .await
        .unwrap();
    assert_eq!(read_reply(&mut good).await[..2], [0x00, 0x5A]);
    assert_echo(&mut good).await;
}
