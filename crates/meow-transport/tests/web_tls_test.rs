//! Native browser-hello TLS 1.3 path (`reality_tls/web_tls.rs`) against a
//! rustls loopback server: every browser profile completes a verified
//! handshake and echoes data; verification failures are real failures;
//! a TLS 1.2-only server falls back to BoringSSL on the retry.

mod support;

use meow_transport::{
    tls::{TlsConfig, TlsLayer},
    Transport,
};
use support::loopback::{gen_cert, install_crypto_provider, spawn_tls_server, ServerOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn cfg(fp: &str, root: Option<Vec<u8>>, skip: bool) -> TlsConfig {
    let mut c = TlsConfig::new("localhost");
    c.fingerprint = Some(fp.into());
    c.alpn = vec!["http/1.1".into()];
    c.skip_cert_verify = skip;
    if let Some(r) = root {
        c.additional_roots = vec![r];
    }
    c
}

async fn echo(layer: &TlsLayer, addr: std::net::SocketAddr) -> std::io::Result<()> {
    let tcp = TcpStream::connect(addr).await?;
    let t = std::time::Duration::from_secs(5);
    let mut s = tokio::time::timeout(t, layer.connect(Box::new(tcp)))
        .await
        .map_err(|_| std::io::Error::other("handshake timed out"))?
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    s.write_all(b"hello web tls").await?;
    s.flush().await?;
    let mut buf = [0u8; 13];
    tokio::time::timeout(t, s.read_exact(&mut buf))
        .await
        .map_err(|_| std::io::Error::other("echo timed out"))??;
    assert_eq!(&buf, b"hello web tls");
    // A larger transfer crosses several TLS records.
    let big = vec![0x5au8; 100_000];
    s.write_all(&big).await?;
    s.flush().await?;
    let mut back = vec![0u8; big.len()];
    tokio::time::timeout(t, s.read_exact(&mut back))
        .await
        .map_err(|_| std::io::Error::other("big echo timed out"))??;
    assert_eq!(back, big);
    Ok(())
}

async fn spawn_echo(
    names: &[&str],
    tls12_only: bool,
) -> (std::net::SocketAddr, Vec<u8>) {
    install_crypto_provider();
    let (cert, key, _, _) = gen_cert(names);
    let der = cert.to_vec();
    let builder = if tls12_only {
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
    } else {
        rustls::ServerConfig::builder()
    };
    let mut config = builder
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        // Serve several connections: the TLS 1.2 case reconnects after fallback.
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut buf = [0u8; 4096];
                loop {
                    match tls.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tls.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            let _ = tls.flush().await;
                        }
                    }
                }
            });
        }
    });
    (addr, der)
}

async fn server() -> (std::net::SocketAddr, Vec<u8>) {
    spawn_echo(&["localhost"], false).await
}

#[tokio::test]
async fn every_browser_profile_verifies_and_echoes() {
    for fp in ["chrome", "firefox", "safari", "ios", "edge"] {
        let (addr, root) = server().await;
        let layer = TlsLayer::new(&cfg(fp, Some(root), false)).unwrap();
        echo(&layer, addr)
            .await
            .unwrap_or_else(|e| panic!("{fp}: {e}"));
    }
}

#[tokio::test]
async fn xray_pack_after_fallback_also_works() {
    for fp in ["chrome", "firefox", "safari", "edge"] {
        let (addr, root) = server().await;
        let layer = TlsLayer::new(&cfg(fp, Some(root), false)).unwrap();
        assert!(layer.fingerprint_fallback(), "{fp}: no fallback pack");
        echo(&layer, addr)
            .await
            .unwrap_or_else(|e| panic!("{fp} (xray pack): {e}"));
    }
}

#[tokio::test]
async fn untrusted_certificate_is_rejected() {
    let (addr, _root) = server().await;
    let layer = TlsLayer::new(&cfg("chrome", None, false)).unwrap();
    assert!(echo(&layer, addr).await.is_err());
}

#[tokio::test]
async fn skip_cert_verify_accepts_untrusted() {
    let (addr, _root) = server().await;
    let layer = TlsLayer::new(&cfg("chrome", None, true)).unwrap();
    echo(&layer, addr).await.unwrap();
}

#[tokio::test]
async fn wrong_name_is_rejected() {
    let (addr, der) = spawn_echo(&["other.example"], false).await;
    let layer = TlsLayer::new(&cfg("chrome", Some(der), false)).unwrap();
    assert!(echo(&layer, addr).await.is_err());
}

#[tokio::test]
async fn tls12_only_server_falls_back_to_boringssl_on_retry() {
    let (addr, root) = spawn_echo(&["localhost"], true).await;
    let layer = TlsLayer::new(&cfg("chrome", Some(root), false)).unwrap();
    assert!(echo(&layer, addr).await.is_err(), "first try cannot succeed natively");
    assert!(layer.fingerprint_fallback(), "adapter must be told to retry");
    echo(&layer, addr).await.expect("BoringSSL path serves TLS 1.2");
}

/// Handshake cost, native vs BoringSSL: `cargo test --release --test web_tls_test -- --ignored --nocapture`.
#[tokio::test]
#[ignore]
async fn handshake_cost_native_vs_boringssl() {
    for fp in ["chrome", "boring-chrome"] {
        let (addr, root) = server().await;
        let layer = TlsLayer::new(&cfg(fp, Some(root), false)).unwrap();
        // warm up (root store build, key gen paths)
        echo_small(&layer, addr).await;
        let n = 200;
        let t = std::time::Instant::now();
        for _ in 0..n {
            echo_small(&layer, addr).await;
        }
        eprintln!("{fp}: {:.2} ms per connect+echo", t.elapsed().as_secs_f64() * 1000.0 / n as f64);
    }
}

async fn echo_small(layer: &TlsLayer, addr: std::net::SocketAddr) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut s = layer.connect(Box::new(tcp)).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    s.flush().await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
}
