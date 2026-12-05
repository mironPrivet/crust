//! Plain TLS 1.3 with a hand-built browser ClientHello.
//!
//! BoringSSL only exposes knobs for the hello (cipher/curve lists, GREASE…),
//! so the exact browser shape — extension set and order, ALPS codepoint, ECH
//! GREASE size, key shares, ML-DSA sigalgs — can only be produced by the
//! in-tree builder `reality_hello.rs` already uses for REALITY. This module
//! runs a normal (certificate-authenticated) TLS 1.3 handshake on top of it,
//! sharing REALITY's key schedule and record layer, and falls back to the
//! BoringSSL path for everything it does not cover (TLS 1.2 servers,
//! HelloRetryRequest, ECH, client certificates, pinning).

use std::sync::atomic::{AtomicU8, Ordering};

use super::*;
use crate::tls::{TlsConfig, boring_backend};

const HS_COMPRESSED_CERTIFICATE: u8 = 25;
const HS_CERTIFICATE_REQUEST: u8 = 13;
const MAX_DECOMPRESSED_CERT: usize = 256 * 1024;

/// Why the native path gave up.
pub(super) enum WebTlsError {
    /// The server cannot be served by this path (TLS 1.2, HRR): use BoringSSL.
    Incompatible(String),
    Fatal(TransportError),
}

impl From<TransportError> for WebTlsError {
    fn from(e: TransportError) -> Self {
        Self::Fatal(e)
    }
}

impl From<std::io::Error> for WebTlsError {
    fn from(e: std::io::Error) -> Self {
        Self::Fatal(TransportError::Io(e))
    }
}

/// Native TLS layer with staged fallback: 0 = Fresh pack, 1 = Xray pack,
/// 2 = BoringSSL (server not servable natively).
pub(crate) struct WebTlsLayer {
    server_name: String,
    alpn: Vec<String>,
    skip_verify: bool,
    additional_roots: Vec<Vec<u8>>,
    system_roots: bool,
    fresh: HelloProfile,
    xray: Option<HelloProfile>,
    stage: AtomicU8,
    /// Set when the native path bailed out with `Incompatible`: the next
    /// `fingerprint_fallback` call reports a retry without moving the pack.
    retry_pending: std::sync::atomic::AtomicBool,
    boring: crate::tls::boring_backend::LazyBoringInner,
}

impl WebTlsLayer {
    /// `None` when this config needs something only BoringSSL does.
    pub(crate) fn try_new(config: &TlsConfig, system_roots: bool) -> Option<Self> {
        let fp = config.fingerprint.as_deref()?;
        if !matches!(fp, "chrome" | "firefox" | "safari" | "ios" | "edge" | "random") {
            return None;
        }
        if config.ech.is_some()
            || config.client_cert.is_some()
            || config.cert_pin.is_some()
            || config.verify_name.is_some()
            || config.reality.is_some()
        {
            return None;
        }
        let server_name = config.sni.clone()?;
        let (fresh, xray) = HelloProfile::resolve_pair(Some(fp));
        Some(Self {
            server_name,
            alpn: config.alpn.clone(),
            skip_verify: config.skip_cert_verify,
            additional_roots: config.additional_roots.clone(),
            system_roots,
            fresh,
            xray,
            stage: AtomicU8::new(0),
            retry_pending: Default::default(),
            boring: crate::tls::boring_backend::LazyBoringInner::new(config.clone(), system_roots),
        })
    }

    /// Typed (non-boxed) connects are for callers that need BoringSSL's
    /// stream type; they always take the BoringSSL path.
    pub(crate) async fn connect_typed<S>(&self, inner: S) -> crate::tls::TypedConnectResult<S>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.boring.connect_typed(inner).await
    }

    pub(crate) fn fingerprint_fallback(&self) -> bool {
        if self.retry_pending.swap(false, Ordering::Relaxed) {
            return true;
        }
        match self.stage.load(Ordering::Relaxed) {
            0 if self.xray.is_some() => {
                self.stage.store(1, Ordering::Relaxed);
                true
            }
            2 => self.boring.fingerprint_fallback(),
            _ => false,
        }
    }
}

#[async_trait::async_trait]
impl crate::Transport for WebTlsLayer {
    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        let stage = self.stage.load(Ordering::Relaxed);
        if stage == 2 {
            return self.boring.connect(inner).await;
        }
        let profile = match (stage, self.xray) {
            (1, Some(x)) => x,
            _ => self.fresh,
        };
        let run = web_tls_handshake(inner, self, profile);
        match tokio::time::timeout(REALITY_HANDSHAKE_TIMEOUT, run).await {
            Err(_) => Err(TransportError::Tls("TLS handshake timed out".into())),
            Ok(Ok(state)) => Ok(spawn_reality_stream(state)),
            Ok(Err(WebTlsError::Fatal(e))) => Err(e),
            Ok(Err(WebTlsError::Incompatible(why))) => {
                tracing::debug!("native TLS path not usable ({why}); using BoringSSL");
                self.stage.store(2, Ordering::Relaxed);
                self.retry_pending.store(true, Ordering::Relaxed);
                Err(TransportError::Tls(format!("server needs the BoringSSL path: {why}")))
            }
        }
    }

    fn fingerprint_fallback(&self) -> bool {
        WebTlsLayer::fingerprint_fallback(self)
    }
}

fn tls_err(msg: impl Into<String>) -> WebTlsError {
    WebTlsError::Fatal(TransportError::Tls(msg.into()))
}

async fn web_tls_handshake(
    mut inner: Box<dyn Stream>,
    cfg: &WebTlsLayer,
    profile: HelloProfile,
) -> std::result::Result<RealityConnected, WebTlsError> {
    let mut client_private = Zeroizing::new(rand::random::<[u8; 32]>());
    clamp_x25519_private(&mut client_private);
    let client_public = x25519_public_from_private(&client_private);

    let (pq_public, pq_private) =
        boring::mlkem::MlKemPrivateKey::generate(boring::mlkem::Algorithm::MlKem768)
            .map_err(|e| tls_err(format!("ML-KEM-768 keygen: {e}")))?;
    let mut x_private = Zeroizing::new(rand::random::<[u8; 32]>());
    clamp_x25519_private(&mut x_private);
    let x_public = x25519_public_from_private(&x_private);
    let hybrid = HybridKeyMaterial {
        pq_public,
        pq_private,
        x_private,
        x_public,
    };

    let client_random = rand::random::<[u8; 32]>();
    let mut client_hello = build_client_hello(
        profile,
        &HelloParams {
            server_name: &cfg.server_name,
            alpn: &cfg.alpn,
            random: &client_random,
            x25519_public: &client_public,
            x25519_mlkem768: Some((hybrid.pq_public.as_bytes(), &hybrid.x_public)),
        },
    )?;
    // Browsers send a random 32-byte legacy_session_id (middlebox compat).
    let session_id = rand::random::<[u8; 32]>();
    client_hello[39..71].copy_from_slice(&session_id);

    inner
        .write_all(&wrap_plain_record(TLS_RECORD_HANDSHAKE, &client_hello)?)
        .await?;
    inner.flush().await?;

    let mut transcript = Vec::with_capacity(8192);
    transcript.extend_from_slice(&client_hello);

    let server_hello = match read_plain_handshake(&mut inner, HS_SERVER_HELLO).await {
        Ok(h) => h,
        // A TLS 1.2 server coalesces ServerHello with Certificate etc. in one
        // record; this path only speaks TLS 1.3.
        Err(TransportError::Tls(m)) if m.contains("fragmented plaintext ServerHello") => {
            return Err(WebTlsError::Incompatible(m));
        }
        Err(e) => return Err(e.into()),
    };
    let parsed = match parse_server_hello(&server_hello) {
        Ok(p) => p,
        Err(TransportError::Tls(m))
            if m.contains("did not negotiate TLS 1.3")
                || m.contains("HelloRetryRequest")
                || m.contains("non-TLS1.3 legacy version")
                || m.contains("missing key share") =>
        {
            return Err(WebTlsError::Incompatible(m));
        }
        Err(e) => return Err(e.into()),
    };
    if parsed.session_id != &client_hello[39..71] {
        return Err(tls_err("server did not echo the ClientHello session_id"));
    }
    let shared = complete_key_exchange(&parsed, &client_private, Some(&hybrid))?;
    drop(hybrid);
    transcript.extend_from_slice(&server_hello);

    let cipher = CipherSuite::try_from(parsed.cipher_suite)?;
    let hs = HandshakeKeys::derive(cipher, shared.as_bytes(), &transcript);
    drop(shared);
    let mut server_hs = hs.server;
    let mut client_hs = hs.client;

    let mut buf = VecDeque::new();
    let mut saw_ee = false;
    let mut chain: Option<Vec<Vec<u8>>> = None;
    let mut cert_verify: Option<(u16, Vec<u8>, Vec<u8>)> = None; // scheme, sig, transcript hash
    loop {
        let msg = loop {
            if let Some(m) = pop_handshake_message(&mut buf) {
                break m;
            }
            validate_handshake_reassembly_budget(transcript.len(), &buf, cipher.hash().len() + 4)?;
            fill_decrypted_handshake(
                &mut inner,
                &mut server_hs,
                &mut buf,
                transcript.len(),
                cipher.hash().len() + 4,
            )
            .await?;
        };
        match msg.typ {
            HS_ENCRYPTED_EXTENSIONS if !saw_ee => {
                saw_ee = true;
                transcript.extend_from_slice(&msg.raw);
            }
            HS_CERTIFICATE | HS_COMPRESSED_CERTIFICATE if saw_ee && chain.is_none() => {
                let body = if msg.typ == HS_COMPRESSED_CERTIFICATE {
                    decompress_certificate(&msg.body)?
                } else {
                    msg.body.clone()
                };
                chain = Some(parse_certificate_list(&body)?);
                transcript.extend_from_slice(&msg.raw);
            }
            HS_CERTIFICATE_VERIFY if chain.is_some() && cert_verify.is_none() => {
                let hash = cipher.hash().digest(&transcript);
                let mut p = 0;
                let scheme = take_u16(&msg.body, &mut p)?;
                let len = take_u16(&msg.body, &mut p)? as usize;
                let sig = take(&msg.body, &mut p, len)?.to_vec();
                cert_verify = Some((scheme, sig, hash));
                transcript.extend_from_slice(&msg.raw);
            }
            HS_FINISHED => {
                if chain.is_none() || cert_verify.is_none() {
                    return Err(tls_err("incomplete server handshake"));
                }
                verify_finished(cipher.hash(), &hs.server_secret, &transcript, &msg.body)?;
                transcript.extend_from_slice(&msg.raw);
                break;
            }
            HS_CERTIFICATE_REQUEST => {
                return Err(tls_err("server requested a client certificate"));
            }
            other => {
                return Err(tls_err(format!("unexpected handshake message {other}")));
            }
        }
        if transcript.len() > MAX_PRE_AUTH_TRANSCRIPT_LEN + 4096 {
            return Err(tls_err("server flight too large"));
        }
    }

    let chain = chain.expect("checked above");
    let (scheme, sig, hash) = cert_verify.expect("checked above");
    let leaf = if cfg.skip_verify {
        boring::x509::X509::from_der(&chain[0]).map_err(|e| tls_err(format!("leaf: {e}")))?
    } else {
        let inter: Vec<&[u8]> = chain[1..].iter().map(Vec::as_slice).collect();
        boring_backend::verify_server_chain(
            &chain[0],
            &inter,
            &cfg.server_name,
            &cfg.additional_roots,
            cfg.system_roots,
        )?
    };
    verify_certificate_signature(&leaf, scheme, &hash, &sig)?;

    let app = ApplicationKeys::derive(cipher, &hs.master_secret, &transcript);
    let fin_body = finished_verify_data(cipher.hash(), &hs.client_secret, &transcript);
    let mut fin = Vec::with_capacity(4 + fin_body.len());
    fin.push(HS_FINISHED);
    put_u24(fin_body.len(), &mut fin);
    fin.extend_from_slice(&fin_body);
    let mut out = vec![TLS_RECORD_CHANGE_CIPHER_SPEC, 3, 3, 0, 1, 1]; // fake CCS, as browsers do
    out.extend_from_slice(&client_hs.seal(TLS_RECORD_HANDSHAKE, &fin)?);
    inner.write_all(&out).await?;
    inner.flush().await?;

    Ok(RealityConnected {
        inner,
        read_key: app.server,
        write_key: app.client,
    })
}

fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut p = 0;
    let ctx = take_u8(body, &mut p)? as usize;
    take(body, &mut p, ctx)?;
    let list_len = take_u24(body, &mut p)?;
    let list = take(body, &mut p, list_len)?;
    let mut q = 0;
    let mut out = Vec::new();
    while q < list.len() {
        let n = take_u24(list, &mut q)?;
        out.push(take(list, &mut q, n)?.to_vec());
        let ext = take_u16(list, &mut q)? as usize;
        take(list, &mut q, ext)?;
    }
    if out.is_empty() {
        return Err(TransportError::Tls("server sent no certificate".into()));
    }
    Ok(out)
}

/// RFC 8879 CompressedCertificate body → plain Certificate body.
fn decompress_certificate(body: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut p = 0;
    let alg = take_u16(body, &mut p)?;
    let ulen = take_u24(body, &mut p)?;
    let clen = take_u24(body, &mut p)?;
    let data = take(body, &mut p, clen)?;
    if ulen > MAX_DECOMPRESSED_CERT {
        return Err(TransportError::ResourceLimit("certificate too large".into()));
    }
    let mut out = Vec::with_capacity(ulen);
    match alg {
        1 => {
            flate2::read::ZlibDecoder::new(data)
                .take(ulen as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| TransportError::Tls(format!("zlib certificate: {e}")))?;
        }
        2 => {
            brotli_decompressor::Decompressor::new(data, 4096)
                .take(ulen as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| TransportError::Tls(format!("brotli certificate: {e}")))?;
        }
        other => {
            return Err(TransportError::Tls(format!(
                "unsupported certificate compression {other}"
            )))
        }
    }
    if out.len() != ulen {
        return Err(TransportError::Tls("certificate length mismatch".into()));
    }
    Ok(out)
}

/// RFC 8446 §4.4.3: verify the CertificateVerify signature with the leaf key.
fn verify_certificate_signature(
    leaf: &boring::x509::X509,
    scheme: u16,
    transcript_hash: &[u8],
    sig: &[u8],
) -> Result<()> {
    use boring::{
        hash::MessageDigest,
        rsa::Padding,
        sign::{RsaPssSaltlen, Verifier},
    };
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    content.extend_from_slice(transcript_hash);
    let key = leaf
        .public_key()
        .map_err(|e| TransportError::Tls(format!("leaf public key: {e}")))?;
    let e = |e: boring::error::ErrorStack| TransportError::Tls(format!("CertificateVerify: {e}"));
    let ok = match scheme {
        0x0403 | 0x0503 | 0x0603 => {
            let md = match scheme {
                0x0403 => MessageDigest::sha256(),
                0x0503 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut v = Verifier::new(md, &key).map_err(e)?;
            v.update(&content).map_err(e)?;
            v.verify(sig).map_err(e)?
        }
        0x0804..=0x0806 => {
            let md = match scheme {
                0x0804 => MessageDigest::sha256(),
                0x0805 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut v = Verifier::new(md, &key).map_err(e)?;
            v.set_rsa_padding(Padding::PKCS1_PSS).map_err(e)?;
            v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).map_err(e)?;
            v.set_rsa_mgf1_md(md).map_err(e)?;
            v.update(&content).map_err(e)?;
            v.verify(sig).map_err(e)?
        }
        0x0807 => {
            let mut v = Verifier::new_without_digest(&key).map_err(e)?;
            v.verify_oneshot(sig, &content).map_err(e)?
        }
        other => {
            return Err(TransportError::Tls(format!(
                "unsupported CertificateVerify scheme 0x{other:04x}"
            )))
        }
    };
    if ok {
        Ok(())
    } else {
        Err(TransportError::Tls("CertificateVerify signature mismatch".into()))
    }
}
