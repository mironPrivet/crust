//! `listeners[].users` on `type: mixed|http|socks` (mihomo
//! `listener/inbound/mixed.go` `Users` -> `AuthUsers.GetAuthStore`): the
//! listener enforces ITS OWN credential store. Before this was wired the
//! key was ignored and the listener stayed open.
//!
//! Go semantics pinned here:
//! * non-empty `users` -> auth required on HTTP and SOCKS5 of that listener;
//! * `users: []` -> authentication off for that listener;
//! * the own store replaces the global one and is NOT subject to
//!   `skip-auth-prefixes` / `lan-allowed-ips` (those only apply to the
//!   default store).

#![cfg(feature = "listener-mixed")]

mod common;

use common::{direct_tunnel, spawn_echo_server};
use meow_common::{AuthConfig, Credentials, LanAcl};
use meow_listener::MixedListener;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn creds(pairs: &[(&str, &str)]) -> Arc<Credentials> {
    Arc::new(Credentials::new(
        pairs
            .iter()
            .map(|(u, p)| (u.to_string(), p.to_string()))
            .collect::<HashMap<_, _>>(),
    ))
}

async fn start(listener: impl FnOnce(MixedListener) -> MixedListener) -> SocketAddr {
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = socket.local_addr().unwrap();
    let l = listener(MixedListener::new(
        direct_tunnel(),
        bound,
        "users-test".to_string(),
    ));
    tokio::spawn(async move {
        let _ = l.run_on(socket).await;
    });
    bound
}

async fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match tokio::time::timeout(Duration::from_secs(3), s.read(&mut b)).await {
            Ok(Ok(1)) => buf.push(b[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn http_connect(bound: SocketAddr, echo: SocketAddr, auth: Option<&str>) -> String {
    let mut s = TcpStream::connect(bound).await.unwrap();
    let hdr = auth
        .map(|a| format!("Proxy-Authorization: {a}\r\n"))
        .unwrap_or_default();
    s.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n{hdr}\r\n").as_bytes())
        .await
        .unwrap();
    read_head(&mut s).await
}

fn basic(u: &str, p: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"))
    )
}

#[tokio::test]
async fn own_users_http_requires_credentials() {
    let echo = spawn_echo_server().await;
    let bound = start(|l| l.with_users(Some(creds(&[("u1", "p1")])))).await;

    let none = http_connect(bound, echo, None).await;
    assert!(none.starts_with("HTTP/1.1 407 "), "no creds: {none:?}");
    let bad = http_connect(bound, echo, Some(&basic("u1", "nope"))).await;
    assert!(bad.starts_with("HTTP/1.1 403 "), "bad creds: {bad:?}");
    let echo2 = spawn_echo_server().await;
    let ok = http_connect(bound, echo2, Some(&basic("u1", "p1"))).await;
    assert!(ok.starts_with("HTTP/1.1 200 "), "good creds: {ok:?}");
}

#[tokio::test]
async fn own_users_socks5_requires_userpass() {
    let echo = spawn_echo_server().await;
    let bound = start(|l| l.with_users(Some(creds(&[("u1", "p1")])))).await;

    // Go answers 05 02 and demands RFC 1929; a wrong password is `01 01`.
    let mut s = TcpStream::connect(bound).await.unwrap();
    s.write_all(&[5, 1, 2]).await.unwrap();
    let mut m = [0u8; 2];
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [5, 2]);
    s.write_all(b"\x01\x02u1\x03bad").await.unwrap();
    let mut a = [0u8; 2];
    s.read_exact(&mut a).await.unwrap();
    assert_eq!(a, [1, 1]);

    let mut s = TcpStream::connect(bound).await.unwrap();
    s.write_all(&[5, 1, 2]).await.unwrap();
    s.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [5, 2]);
    s.write_all(b"\x01\x02u1\x02p1").await.unwrap();
    s.read_exact(&mut a).await.unwrap();
    assert_eq!(a, [1, 0]);
    let SocketAddr::V4(v4) = echo else {
        unreachable!()
    };
    let mut req = vec![5, 1, 0, 1];
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "CONNECT must succeed after good credentials");
    s.write_all(b"hello").await.unwrap();
    let mut e = [0u8; 5];
    s.read_exact(&mut e).await.unwrap();
    assert_eq!(&e, b"hello");
}

#[tokio::test]
async fn empty_users_list_disables_authentication() {
    let echo = spawn_echo_server().await;
    // `users: []` beats a configured global store (upstream `authStore.Nil`).
    let global = Arc::new(AuthConfig::new(creds(&[("g", "g")]), Vec::new()));
    let bound = start(|l| l.with_auth(global).with_users(Some(creds(&[])))).await;
    let ok = http_connect(bound, echo, None).await;
    assert!(
        ok.starts_with("HTTP/1.1 200 "),
        "users: [] must be open: {ok:?}"
    );
}

#[tokio::test]
async fn own_store_ignores_skip_auth_prefixes_and_global_store() {
    let echo = spawn_echo_server().await;
    // Global store exempts loopback; the listener's own store must NOT.
    let global = Arc::new(AuthConfig::new(
        creds(&[("g", "g")]),
        vec!["127.0.0.0/8".parse().unwrap()],
    ));
    let bound = start(|l| l.with_auth(global).with_users(Some(creds(&[("u1", "p1")])))).await;
    let none = http_connect(bound, echo, None).await;
    assert!(none.starts_with("HTTP/1.1 407 "), "{none:?}");
    // The global credentials are not accepted on this listener.
    let g = http_connect(bound, echo, Some(&basic("g", "g"))).await;
    assert!(g.starts_with("HTTP/1.1 403 "), "{g:?}");
}

#[tokio::test]
async fn own_store_is_not_gated_by_lan_acl() {
    let echo = spawn_echo_server().await;
    let acl = Arc::new(LanAcl::new(Vec::new(), Vec::new())); // empty allow-list: drops everyone
    let bound = start(|l| l.with_lan_acl(acl).with_users(Some(creds(&[("u1", "p1")])))).await;
    let ok = http_connect(bound, echo, Some(&basic("u1", "p1"))).await;
    assert!(ok.starts_with("HTTP/1.1 200 "), "{ok:?}");
}

#[tokio::test]
async fn absent_users_keeps_global_store() {
    let echo = spawn_echo_server().await;
    let global = Arc::new(AuthConfig::new(creds(&[("g", "g")]), Vec::new()));
    let bound = start(|l| l.with_auth(global).with_users(None)).await;
    let none = http_connect(bound, echo, None).await;
    assert!(none.starts_with("HTTP/1.1 407 "), "{none:?}");
}

/// LS-03: byte-exact error responses (mihomo `listener/http/proxy.go`,
/// `responseWith` + `Response.Write`): `Connection: close` first, then
/// `Proxy-Authenticate: Basic` (407 only), then `Content-Length: 0`.
#[tokio::test]
async fn http_auth_error_bytes_match_mihomo() {
    let echo = spawn_echo_server().await;
    let bound = start(|l| l.with_users(Some(creds(&[("user", "pass")])))).await;
    assert_eq!(
        http_connect(bound, echo, None).await,
        "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\n\
         Proxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n"
    );
    for h in [
        basic("user", "bad"),
        basic("nobody", "pass"),
        basic("user", ""),
        "Basic !!!notb64!!!".to_string(),
        "Basic dXNlcnBhc3M=".to_string(), // no colon
    ] {
        assert_eq!(
            http_connect(bound, echo, Some(&h)).await,
            "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            "credential {h:?}"
        );
    }
    // Not the Basic scheme / empty -> counted as absent -> 407.
    for h in ["Bearer abc", "Basic "] {
        let r = http_connect(bound, echo, Some(h)).await;
        assert!(r.starts_with("HTTP/1.1 407 "), "credential {h:?}: {r:?}");
    }
    // Scheme is case-insensitive; the password may contain colons.
    let ok = http_connect(bound, echo, Some("basic dXNlcjpwYXNz")).await;
    assert!(ok.starts_with("HTTP/1.1 200 "), "{ok:?}");
}

/// `type: socks` closes on an HTTP request and `type: http` never answers a
/// SOCKS greeting (mihomo dispatches by listener type; only `mixed` peeks).
#[tokio::test]
async fn single_protocol_listeners_do_not_cross_dispatch() {
    use meow_listener::ListenerProtocols;
    let echo = spawn_echo_server().await;

    let socks_only = start(|l| l.with_protocols(ListenerProtocols::Socks)).await;
    let mut c = TcpStream::connect(socks_only).await.unwrap();
    c.write_all(format!("CONNECT {echo} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut out))
        .await
        .expect("socks listener kept an HTTP client open")
        .unwrap();
    assert!(out.is_empty(), "socks listener answered HTTP: {out:?}");
    // SOCKS5 still works there.
    let mut c = TcpStream::connect(socks_only).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    c.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [5, 0]);

    let http_only = start(|l| l.with_protocols(ListenerProtocols::Http)).await;
    let mut c = TcpStream::connect(http_only).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut r = [0u8; 2];
    let got = tokio::time::timeout(Duration::from_millis(500), c.read_exact(&mut r)).await;
    assert!(
        got.is_err(),
        "http listener answered a SOCKS greeting: {r:?}"
    );
    // HTTP CONNECT still works there.
    let head = http_connect(http_only, echo, None).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
}

/// LS-03: mihomo's `trusted` flag is per connection and never cleared: once
/// one request authenticated, later requests on the same connection are
/// forwarded even with wrong or no credentials.
#[tokio::test]
async fn trusted_connection_skips_later_auth_checks() {
    let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = origin.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = c.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = c
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });
    let bound = start(|l| l.with_users(Some(creds(&[("user", "pass")])))).await;
    let mut s = TcpStream::connect(bound).await.unwrap();
    let req = |auth: &str| {
        format!(
            "GET http://{origin_addr}/x HTTP/1.1\r\nHost: {origin_addr}\r\nProxy-Connection: keep-alive\r\n{auth}\r\n"
        )
    };
    let good = format!("Proxy-Authorization: {}\r\n", basic("user", "pass"));
    let bad = format!("Proxy-Authorization: {}\r\n", basic("user", "nope"));
    for auth in [good.as_str(), bad.as_str(), ""] {
        s.write_all(req(auth).as_bytes()).await.unwrap();
        let head = read_head(&mut s).await;
        assert!(
            head.starts_with("HTTP/1.1 200 OK\r\n"),
            "{auth:?}: {head:?}"
        );
        let mut body = [0u8; 2];
        s.read_exact(&mut body).await.unwrap();
    }
}

/// Error replies keep the connection when the client sent
/// `Proxy-Connection: keep-alive` (and are then `Connection: keep-alive`
/// + `Keep-Alive: timeout=4` + `Proxy-Connection: keep-alive`).
#[tokio::test]
async fn auth_error_keeps_the_connection_for_proxy_connection_keep_alive() {
    let bound = start(|l| l.with_users(Some(creds(&[("user", "pass")])))).await;
    let mut s = TcpStream::connect(bound).await.unwrap();
    let req = "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: 127.0.0.1:9\r\nProxy-Connection: keep-alive\r\n\r\n";
    for _ in 0..2 {
        s.write_all(req.as_bytes()).await.unwrap();
        assert_eq!(
            read_head(&mut s).await,
            "HTTP/1.1 407 Proxy Authentication Required\r\nConnection: keep-alive\r\n\
             Keep-Alive: timeout=4\r\nProxy-Authenticate: Basic\r\n\
             Proxy-Connection: keep-alive\r\nContent-Length: 0\r\n\r\n"
        );
    }
}

/// `ReadRequest` failures close without a byte; only this listener's extra
/// strictness (bare LF, oversize head) still answers 400.
#[tokio::test]
async fn unparseable_request_line_closes_silently() {
    let bound = start(|l| l).await;
    for raw in [
        &b"GARBAGE\r\n\r\n"[..],
        b"\x00\x01\x02\x03\r\n\r\n",
        b"GET http://127.0.0.1:9/x\r\n\r\n",
        b"GET http://127.0.0.1:9/x HTTP/1.1\r\nBadHeader\r\n\r\n",
    ] {
        let mut s = TcpStream::connect(bound).await.unwrap();
        s.write_all(raw).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), s.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert!(out.is_empty(), "{raw:?} got a reply: {out:?}");
    }
}
