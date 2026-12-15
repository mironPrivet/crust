//! Xray `finalmask.tcp` masks other than `fragment` (`noise`, `header-custom`,
//! `header/http`, `header/dns`, `filter`, `sudoku`, `realm`, `xmc`), client
//! side.
//!
//! The masks themselves (settings, preambles, codecs) are in `xcommon`, the
//! crate shared with xrust, so both cores put the same bytes on the wire.
//! This module lends them crust's crypto ([`CRYPTO`]) and drives a
//! [`TcpSession`] from an async stream ([`FinalmaskLayer`]).
//!
//! `fragment` stays with [`crate::fragment`]: in a transport chain the
//! fragment layer goes under this one, so it splits what the masks wrote,
//! as xrust does.

use std::any::Any;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use aes_gcm::aead::AeadInPlace;
use aes_gcm::aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::aes::Aes128;
use aes_gcm::{Aes128Gcm, Nonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use xcommon::finalmask::{Aead, BlockCipher, Crypto, CryptoRef};

pub use xcommon::finalmask::tcp::{TcpMask, TcpMasks, TcpSession};
pub use xcommon::finalmask::udp::{UdpLayer, UdpLayers};

use crate::{Result, Stream, Transport};

/// RustCrypto and `rand` behind the masks' crypto seam.
#[derive(Debug)]
pub struct RustCrypto;

/// What crust hands the shared masks.
pub static CRYPTO: CryptoRef = &RustCrypto;

impl Crypto for RustCrypto {
    fn fill(&self, buf: &mut [u8]) {
        rand::rng().fill_bytes(buf);
    }

    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }

    fn aes128(&self, key: &[u8; 16]) -> Box<dyn BlockCipher> {
        Box::new(Aes(Aes128::new(key.into())))
    }

    fn aes128_gcm(&self, key: &[u8; 16]) -> Arc<dyn Aead> {
        Arc::new(Gcm(Aes128Gcm::new(key.into())))
    }
}

struct Aes(Aes128);

impl BlockCipher for Aes {
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.0.encrypt_block(block.into());
    }
}

struct Gcm(Aes128Gcm);

impl Aead for Gcm {
    fn seal(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) {
        // Only fails past GCM's 64 GiB message limit.
        let _ = self.0.encrypt_in_place(Nonce::from_slice(nonce), b"", buf);
    }

    fn open(&self, nonce: &[u8; 12], buf: &mut Vec<u8>) -> bool {
        self.0
            .decrypt_in_place(Nonce::from_slice(nonce), b"", buf)
            .is_ok()
    }
}

/// `finalmask.udp` types that mean nothing on a stream.
fn is_udp_only(kind: &str) -> bool {
    matches!(kind, "salamander" | "udphop" | "xdns" | "xicmp")
        || kind.starts_with("mkcp-")
        || (kind.starts_with("header-") && kind != "header-custom")
}

/// Compiles a `finalmask.tcp` list, skipping `fragment` (the caller's
/// [`crate::fragment`] layer). Unknown types are an error.
pub fn compile_tcp(list: &[serde_json::Value]) -> std::result::Result<TcpMasks, String> {
    let mut masks = Vec::new();
    for entry in list {
        // Xray lowercases `type` when loading a mask.
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or("finalmask.tcp entry without a type")?
            .to_ascii_lowercase();
        let kind = kind.as_str();
        if kind == "fragment" {
            continue;
        }
        if is_udp_only(kind) {
            return Err(format!(
                "finalmask.tcp type {kind:?} is UDP-only (put it in finalmask.udp)"
            ));
        }
        let settings = entry.get("settings").unwrap_or(&serde_json::Value::Null);
        match TcpMask::compile(CRYPTO, kind, settings) {
            Ok(Some(mask)) => masks.push(mask),
            Ok(None) => {
                return Err(format!(
                    "unsupported finalmask.tcp type {kind:?} (known: fragment, noise, \
                     header-custom, header/http, header/dns, filter, sudoku, realm, xmc, \
                     proxy-protocol)"
                ))
            }
            Err(e) => return Err(format!("finalmask.tcp {kind}: {e}")),
        }
    }
    TcpMasks::try_new(CRYPTO, masks).map_err(|e| format!("finalmask.tcp: {e}"))
}

/// Compiles a `finalmask.udp` list, skipping `salamander` and `udphop` (which
/// are handled by the caller's UDP/QUIC socket). Unknown types are an error.
pub fn compile_udp(
    list: &[serde_json::Value],
    client: bool,
) -> std::result::Result<UdpLayers, String> {
    let mut layers = Vec::new();
    for entry in list {
        // Xray lowercases `type` when loading a mask.
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or("finalmask.udp entry without a type")?
            .to_ascii_lowercase();
        let kind = kind.as_str();
        if matches!(kind, "salamander" | "udphop") {
            continue;
        }
        let settings = entry.get("settings").unwrap_or(&serde_json::Value::Null);
        match UdpLayer::compile(CRYPTO, kind, settings, client) {
            Ok(Some(layer)) => layers.push(layer),
            Ok(None) => return Err(format!("unsupported finalmask.udp type {kind:?}")),
            Err(e) => return Err(format!("finalmask.udp {kind}: {e}")),
        }
    }
    Ok(UdpLayers { layers })
}

/// `(local, remote)` of the TCP socket under `stream`, looking through a
/// [`crate::fragment::FragmentStream`]. `None` when the stream is not a plain
/// TCP connection (a proxy chain, TLS, ...): the masks then degrade as
/// `xcommon` documents (`PROXY UNKNOWN` / `LOCAL`, no `header-custom`
/// address variables).
pub fn stream_addrs(stream: &mut dyn Stream) -> Option<(SocketAddr, SocketAddr)> {
    let any = stream.as_any_mut();
    if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
        return Some((tcp.local_addr().ok()?, tcp.peer_addr().ok()?));
    }
    let frag = any.downcast_mut::<crate::fragment::FragmentStream<Box<dyn Stream>>>()?;
    stream_addrs(&mut **frag.get_mut())
}

impl MaskedStream<Box<dyn Stream>> {
    /// A masked `stream` (client or server side per `session`), taking the
    /// socket addresses from the stream itself where it is plain TCP.
    pub fn from_stream(mut stream: Box<dyn Stream>, session: TcpSession) -> Self {
        let addrs = stream_addrs(&mut *stream);
        let masked = Self::new(stream, session);
        match addrs {
            Some((local, remote)) => masked.with_addrs(local, remote, None),
            None => masked,
        }
    }
}

/// Transport layer applying the masks to the connection under it (put it
/// under TLS, over any fragment layer). [`Transport::connect`] is the client
/// side; [`Self::accept`] the server side.
pub struct FinalmaskLayer {
    masks: TcpMasks,
}

impl FinalmaskLayer {
    pub fn new(masks: TcpMasks) -> Self {
        Self { masks }
    }

    /// Server side: the masks on an accepted connection. `peer_source` of the
    /// result is the PROXY header's source for `proxy-protocol`.
    pub fn accept(&self, stream: Box<dyn Stream>) -> MaskedStream<Box<dyn Stream>> {
        MaskedStream::from_stream(stream, self.masks.session(true))
    }
}

#[async_trait::async_trait]
impl Transport for FinalmaskLayer {
    async fn connect(&self, stream: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        Ok(Box::new(MaskedStream::from_stream(
            stream,
            self.masks.session(false),
        )))
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// A stream with a [`TcpSession`] on it: the preamble goes out before the
/// first write, writes are encoded, reads are decoded.
pub struct MaskedStream<S> {
    inner: S,
    session: TcpSession,
    /// `(bytes, written, delay after)` still to go to `inner`.
    queue: VecDeque<(Vec<u8>, usize, Duration)>,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The caller's write that was queued but not yet drained.
    pending_write_len: Option<usize>,
    read_decoded: Vec<u8>,
    read_pos: usize,
    read_scratch: Box<[u8]>,
    /// `(local, remote, source)` for `set_addrs`, when known.
    addrs: Option<(SocketAddr, SocketAddr, Option<SocketAddr>)>,
    /// The preamble (and the handshake's first writes) are queued.
    started: bool,
    addrs_applied: bool,
    /// A terminal error (decode failure, failed handshake, EOF in the
    /// middle of one); reported once the last handshake writes went out.
    failure: Option<(io::ErrorKind, String)>,
    /// Wakers of a read / write parked in the handshake: both halves drive
    /// it (a write may need the peer's reply first), so progress made by one
    /// wakes the other.
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

impl<S> MaskedStream<S> {
    pub fn new(inner: S, session: TcpSession) -> Self {
        Self {
            inner,
            session,
            queue: VecDeque::new(),
            sleep: None,
            pending_write_len: None,
            read_decoded: Vec::new(),
            read_pos: 0,
            read_scratch: vec![0u8; 16 * 1024].into_boxed_slice(),
            addrs: None,
            started: false,
            addrs_applied: false,
            failure: None,
            read_waker: None,
            write_waker: None,
        }
    }

    /// The connection's socket addresses for `proxy-protocol` (client header)
    /// and `header-custom` variables; `source` is the original inbound source
    /// when known. Without them the PROXY header says `UNKNOWN`/`LOCAL`.
    /// Must be called before the first read or write.
    pub fn with_addrs(
        mut self,
        local: SocketAddr,
        remote: SocketAddr,
        source: Option<SocketAddr>,
    ) -> Self {
        self.addrs = Some((local, remote, source));
        self
    }

    /// The session, e.g. for [`TcpSession::peer_source`] on a server.
    pub fn session(&self) -> &TcpSession {
        &self.session
    }

    /// `proxy-protocol` server: the source address from the peer's header.
    pub fn peer_source(&self) -> Option<SocketAddr> {
        self.session.peer_source()
    }

    /// Hands the session its addresses, once, before it creates anything.
    fn apply_addrs(&mut self) {
        if !std::mem::replace(&mut self.addrs_applied, true) {
            if let Some((local, remote, source)) = self.addrs {
                self.session.set_addrs(local, remote, source);
            }
        }
    }

    /// Queues the preamble once, after handing the session its addresses.
    fn start(&mut self) {
        self.apply_addrs();
        if std::mem::replace(&mut self.started, true) {
            return;
        }
        let preamble = self.session.take_preamble();
        self.queue
            .extend(preamble.into_iter().map(|(bytes, delay)| (bytes, 0, delay)));
    }

    /// Queues what the handshake wrote since the last call.
    fn collect_handshake_writes(&mut self) {
        let writes = self.session.take_handshake_writes();
        self.queue
            .extend(writes.into_iter().map(|(bytes, delay)| (bytes, 0, delay)));
    }

    fn fail(&mut self, kind: io::ErrorKind, msg: impl Into<String>) {
        if self.failure.is_none() {
            self.failure = Some((kind, msg.into()));
        }
    }
}

impl<S: AsyncWrite + Unpin> MaskedStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if let Some(sleep) = &mut self.sleep {
                ready!(sleep.as_mut().poll(cx));
                self.sleep = None;
            }
            let Some((bytes, pos, delay)) = self.queue.front_mut() else {
                return Poll::Ready(Ok(()));
            };
            while *pos < bytes.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &bytes[*pos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                *pos += n;
            }
            let delay = *delay;
            self.queue.pop_front();
            if !delay.is_zero() {
                // The bytes before a delay go out before it starts.
                ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.sleep = Some(Box::pin(tokio::time::sleep(delay)));
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MaskedStream<S> {
    /// Whether reads / writes must first go through [`Self::poll_handshake`].
    /// A client's plain masks never do (the preamble stays lazy, at the
    /// first write); a `header-custom` handshake, a server's PROXY header
    /// (reads only) and a failure do.
    fn needs_handshake(&self, write_half: bool) -> bool {
        self.failure.is_some()
            || self.session.handshake_pending()
            || (!write_half && self.session.proxy_header_pending())
            // Handshake writes a read produced (its last item was a write).
            || (!write_half && self.pending_write_len.is_none() && !self.queue.is_empty())
    }

    /// Brings the connection to a state where payload can flow: starts the
    /// session, writes the preamble and the handshake's writes, and while a
    /// `header-custom` handshake (or, for reads, a server's PROXY header) is
    /// pending reads the peer's bytes into the session; payload that follows
    /// lands in `read_decoded`. After a failure it still writes what the
    /// session queued (a server's `errors[i]`), then returns the error, for
    /// ever. `write_half` says which half polls.
    fn poll_handshake(&mut self, cx: &mut Context<'_>, write_half: bool) -> Poll<io::Result<()>> {
        let mut progress = false;
        let polled = loop {
            self.start();
            if self.session.handshake_failed() {
                self.fail(
                    io::ErrorKind::InvalidData,
                    "finalmask: header-custom handshake failed",
                );
            }
            let had_queue = !self.queue.is_empty();
            if self.poll_drain(cx)?.is_pending() {
                break Poll::Pending;
            }
            progress |= had_queue;
            if let Some((kind, msg)) = &self.failure {
                let err = io::Error::new(*kind, msg.clone());
                // Best effort: let the error sequence reach the peer.
                let _ = Pin::new(&mut self.inner).poll_flush(cx);
                break Poll::Ready(Err(err));
            }
            if !self.needs_handshake(write_half) {
                break Poll::Ready(Ok(()));
            }
            let mut read_buf = ReadBuf::new(&mut self.read_scratch);
            let polled = Pin::new(&mut self.inner).poll_read(cx, &mut read_buf);
            let n = read_buf.filled().len();
            match polled {
                Poll::Pending => break Poll::Pending,
                Poll::Ready(Err(e)) => {
                    self.session.on_read_closed();
                    self.collect_handshake_writes();
                    self.fail(e.kind(), e.to_string());
                }
                Poll::Ready(Ok(())) if n == 0 => {
                    self.session.on_read_closed();
                    self.collect_handshake_writes();
                    self.fail(
                        io::ErrorKind::UnexpectedEof,
                        "finalmask: connection closed during the handshake",
                    );
                }
                Poll::Ready(Ok(())) => {
                    let r = self
                        .session
                        .decode(&self.read_scratch[..n], &mut self.read_decoded);
                    self.collect_handshake_writes();
                    if let Err(e) = r {
                        self.fail(io::ErrorKind::InvalidData, e.to_string());
                    }
                }
            }
            progress = true;
        };
        if polled.is_pending() {
            let slot = if write_half {
                &mut self.write_waker
            } else {
                &mut self.read_waker
            };
            *slot = Some(cx.waker().clone());
        }
        if progress || polled.is_ready() {
            let other = if write_half {
                &mut self.read_waker
            } else {
                &mut self.write_waker
            };
            if let Some(w) = other.take() {
                w.wake();
            }
        }
        polled
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for MaskedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.apply_addrs();
        if this.read_pos >= this.read_decoded.len()
            && !this.needs_handshake(false)
            && !this.session.transforms_reads()
        {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if this.needs_handshake(false) {
                ready!(this.poll_handshake(cx, false))?;
            }
            if this.read_pos < this.read_decoded.len() {
                let avail = &this.read_decoded[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_decoded.len() {
                    this.read_decoded.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            let mut read_buf = ReadBuf::new(&mut this.read_scratch);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read_buf))?;
            let n = read_buf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            let r = this
                .session
                .decode(&this.read_scratch[..n], &mut this.read_decoded);
            // Also after an Err: a server's `errors[i]` goes out first.
            this.collect_handshake_writes();
            if let Err(e) = r {
                this.fail(io::ErrorKind::InvalidData, e.to_string());
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for MaskedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.apply_addrs();
        // A write already queued completes once it has drained.
        if let Some(len) = self.pending_write_len {
            ready!(self.poll_drain(cx))?;
            self.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Payload waits for a `header-custom` handshake (or a failure).
        if self.needs_handshake(true) {
            ready!(self.poll_handshake(cx, true))?;
        }
        ready!(self.poll_drain(cx))?;
        self.start();
        if self.queue.is_empty() && !self.session.has_codecs() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        let wire = if self.session.has_codecs() {
            self.session.encode(buf)?
        } else {
            buf.to_vec()
        };
        self.queue.push_back((wire, 0, Duration::ZERO));
        match self.poll_drain(cx)? {
            Poll::Ready(()) => Poll::Ready(Ok(buf.len())),
            Poll::Pending => {
                self.pending_write_len = Some(buf.len());
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn crypto_known_answers() {
        // FIPS-197 C.1.
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let mut block: [u8; 16] = std::array::from_fn(|i| (i as u8) * 0x11);
        CRYPTO.aes128(&key).encrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
                0xc5, 0x5a
            ]
        );
        assert_eq!(CRYPTO.sha256(&[b"", b""])[..4], [0xe3, 0xb0, 0xc4, 0x42]);
        let gcm = CRYPTO.aes128_gcm(&key);
        let mut buf = b"datagram".to_vec();
        gcm.seal(&[7; 12], &mut buf);
        assert_eq!(buf.len(), 8 + 16);
        assert!(gcm.open(&[7; 12], &mut buf));
        assert_eq!(buf, b"datagram");
    }

    #[test]
    fn unknown_masks_are_refused_and_fragment_is_skipped() {
        let list = serde_json::json!([
            {"type": "fragment", "settings": {"packets": "tlshello"}},
            {"type": "filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}}
        ]);
        let masks = compile_tcp(list.as_array().unwrap()).unwrap();
        assert_eq!(masks.masks().len(), 1);
        assert!(compile_tcp(&[serde_json::json!({"type": "lua"})]).is_err());
        assert!(compile_tcp(&[serde_json::json!({"settings": {}})]).is_err());
    }

    #[test]
    fn mask_type_is_case_insensitive_like_xray() {
        let tcp = serde_json::json!([
            {"type": "FRAGMENT", "settings": {"packets": "tlshello"}},
            {"type": "Filter", "settings": {"allowedSourceIPs": ["127.0.0.1"]}}
        ]);
        assert_eq!(
            compile_tcp(tcp.as_array().unwrap()).unwrap().masks().len(),
            1
        );
        let udp = serde_json::json!([
            {"type": "SALAMANDER", "settings": {"password": "pw"}},
            {"type": "Header-Srtp", "settings": {}}
        ]);
        assert_eq!(
            compile_udp(udp.as_array().unwrap(), true)
                .unwrap()
                .layers
                .len(),
            1
        );
    }

    #[test]
    fn compile_udp_skips_salamander_and_udphop_and_refuses_unknown() {
        let list = serde_json::json!([
            {"type": "salamander", "settings": {"password": "pw"}},
            {"type": "udphop", "settings": {"mode": "intervalRemote"}},
            {"type": "header-srtp", "settings": {}},
            {"type": "xicmp", "settings": {}}
        ]);
        let layers = compile_udp(list.as_array().unwrap(), true).unwrap();
        assert_eq!(layers.layers.len(), 2);
        assert!(compile_udp(&[serde_json::json!({"type": "bogus"})], true).is_err());
        assert!(compile_udp(&[serde_json::json!({"settings": {}})], true).is_err());
    }

    fn masks_of(list: impl std::borrow::Borrow<serde_json::Value>) -> TcpMasks {
        compile_tcp(list.borrow().as_array().unwrap()).unwrap()
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    async fn timed<T>(f: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), f)
            .await
            .expect("timed out")
    }

    #[tokio::test]
    async fn masked_streams_talk_to_each_other() {
        let list = serde_json::json!([
            {"type": "noise", "settings": {"noise": [{"type": "str", "packet": "N", "delay": "1-2"}]}},
            {"type": "header/http", "settings": {}},
            {"type": "sudoku", "settings": {"password": "pw"}},
            {"type": "realm", "settings": {"url": "realm://t@r.example/i", "stunServers": ["s.example:3478"]}},
            {"type": "xmc", "settings": {"password": "pw", "profiles": [{"username": "Steve",
                "uuid": "550e8400-e29b-41d4-a716-446655440000", "texturesValue": "dg==",
                "texturesSignature": "cw=="}]}}
        ]);
        let masks = compile_tcp(list.as_array().unwrap()).unwrap();
        let (a, b) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false));
        let mut server = MaskedStream::new(b, masks.session(true));
        let up: Vec<u8> = (0..5000).map(|i| (i * 7) as u8).collect();
        let down: Vec<u8> = (0..3000).map(|i| (i * 11) as u8).collect();
        let (u, d) = (up.clone(), down.clone());
        let c = tokio::spawn(async move {
            client.write_all(&u).await.unwrap();
            client.flush().await.unwrap();
            let mut got = vec![0; d.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, d);
        });
        let mut got = vec![0; up.len()];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, up);
        server.write_all(&down).await.unwrap();
        server.flush().await.unwrap();
        c.await.unwrap();
    }
    #[tokio::test]
    async fn header_custom_multi_round_with_capture_and_reuse() {
        let masks = masks_of(serde_json::json!([{"type": "header-custom", "settings": {
            "clients": [[{"rand": 4, "capture": "r"}], [{"reuse": "r"}]],
            "servers": [[{"reuse": "r"}], [{"packet": [9]}]]}}]));
        let (a, b) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false));
        let mut server = MaskedStream::new(b, masks.session(true));
        let c = tokio::spawn(async move {
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut got = [0u8; 4];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"pong");
        });
        // The server is driven by its read: it answers the handshake itself.
        let mut got = [0u8; 4];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"ping");
        timed(server.write_all(b"pong")).await.unwrap();
        server.flush().await.unwrap();
        timed(c).await.unwrap();
    }

    #[tokio::test]
    async fn header_custom_mismatch_sends_errors_and_fails_the_read() {
        let server_masks = masks_of(serde_json::json!([{"type": "header-custom", "settings": {
            "clients": [[{"packet": [1, 2, 4]}]], "servers": [[{"packet": [7]}]],
            "errors": [[{"packet": [0xEE, 0xEE]}]]}}]));
        let (mut raw, b) = tokio::io::duplex(1024);
        let mut server = MaskedStream::new(b, server_masks.session(true));
        // A peer that sends the wrong header (1,2,3 instead of 1,2,4).
        raw.write_all(&[1, 2, 3]).await.unwrap();
        let mut buf = [0u8; 8];
        let err = timed(server.read(&mut buf)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("header auth failed"), "{err}");
        assert!(server.session().handshake_failed());
        // Failed for good, and payload writes are refused too.
        assert!(server.read(&mut buf).await.is_err());
        assert!(server.write_all(b"late").await.is_err());
        server.shutdown().await.unwrap();
        drop(server);
        let mut got = Vec::new();
        timed(raw.read_to_end(&mut got)).await.unwrap();
        assert_eq!(got, [0xEE, 0xEE], "errors[0] and nothing else");
    }

    #[tokio::test]
    async fn header_custom_eof_in_handshake_is_a_read_error() {
        let masks = masks_of(serde_json::json!([{"type": "header-custom", "settings": {
            "servers": [[{"packet": [7]}]], "errors": [[{"packet": [0xEE]}]]}}]));
        let (a, b) = tokio::io::duplex(64);
        let mut client = MaskedStream::new(a, masks.session(false));
        drop(b);
        let mut buf = [0u8; 4];
        let err = timed(client.read(&mut buf)).await.unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ),
            "{err}"
        );
    }

    #[tokio::test]
    async fn proxy_protocol_client_header_and_server_peer_source() {
        let masks = masks_of(serde_json::json!([
            {"type": "noise", "settings": {"noise": [{"packet": "N"}]}},
            {"type": "proxy-protocol", "settings": {"version": 1}}
        ]));
        let (a, b) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false)).with_addrs(
            addr("10.0.0.1:40000"),
            addr("192.0.2.9:443"),
            Some(addr("203.0.113.5:5555")),
        );
        let mut server = MaskedStream::new(b, masks.session(true));
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut got = [0u8; 5];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"hello");
        // `source` replaces the socket's local address in the header.
        assert_eq!(server.peer_source(), Some(addr("203.0.113.5:5555")));
        assert!(!server.session().proxy_header_pending());
    }

    #[tokio::test]
    async fn proxy_protocol_wire_bytes_and_unknown_without_addrs() {
        let masks =
            masks_of(serde_json::json!([{"type": "proxy-protocol", "settings": {"version": 1}}]));
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false)).with_addrs(
            addr("10.0.0.1:40000"),
            addr("192.0.2.9:443"),
            None,
        );
        client.write_all(b"x").await.unwrap();
        let mut got = [0u8; 52];
        let want = b"PROXY TCP4 10.0.0.1 192.0.2.9 40000 443\r\nx";
        timed(raw.read_exact(&mut got[..want.len()])).await.unwrap();
        assert_eq!(&got[..want.len()], want);
        // No addresses known: the documented degradation, never an error.
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false));
        client.write_all(b"x").await.unwrap();
        let want = b"PROXY UNKNOWN\r\nx";
        let mut got = vec![0u8; want.len()];
        timed(raw.read_exact(&mut got)).await.unwrap();
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn proxy_protocol_server_refuses_a_connection_without_header() {
        let masks = masks_of(serde_json::json!([{"type": "proxy-protocol"}]));
        let (mut raw, b) = tokio::io::duplex(1024);
        let mut server = MaskedStream::new(b, masks.session(true));
        raw.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 8];
        assert!(timed(server.read(&mut buf)).await.is_err());
    }

    #[tokio::test]
    async fn layer_accept_pairs_with_connect_on_boxed_streams() {
        let layer = FinalmaskLayer::new(masks_of(serde_json::json!([{"type": "proxy-protocol"}])));
        let (a, b) = tokio::io::duplex(1024);
        let mut server = layer.accept(Box::new(b));
        let mut client = layer.connect(Box::new(a)).await.unwrap();
        client.write_all(b"ok").await.unwrap();
        let mut got = [0u8; 2];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(&got, b"ok");
        // Boxed duplex is not TCP: header was LOCAL/UNKNOWN, so no override.
        assert_eq!(server.peer_source(), None);
    }

    #[test]
    fn compile_tcp_orders_and_udp_only_types() {
        let pp = serde_json::json!({"type": "proxy-protocol", "settings": {"version": 2}});
        let hc = serde_json::json!({"type": "header-custom", "settings": {}});
        let sk = serde_json::json!({"type": "sudoku", "settings": {"password": "pw"}});
        assert_eq!(
            compile_tcp(&[sk.clone(), pp.clone()])
                .unwrap()
                .masks()
                .len(),
            2
        );
        // `fragment` and `filter` do not count for the order.
        let frag = serde_json::json!({"type": "fragment", "settings": {}});
        let flt =
            serde_json::json!({"type": "filter", "settings": {"allowedSourceIPs": ["1.1.1.1"]}});
        assert!(compile_tcp(&[hc.clone(), pp.clone(), flt, frag]).is_ok());
        let e = compile_tcp(&[pp.clone(), sk]).unwrap_err();
        assert!(e.contains("proxy-protocol") && e.contains("last"), "{e}");
        let e = compile_tcp(&[pp.clone(), pp]).unwrap_err();
        assert!(e.contains("only once"), "{e}");
        let e = compile_tcp(&[
            serde_json::json!({"type": "proxy-protocol", "settings": {"version": 3}}),
        ])
        .unwrap_err();
        assert!(e.contains("version"), "{e}");
        for kind in [
            "salamander",
            "udphop",
            "xdns",
            "xicmp",
            "mkcp-legacy",
            "mkcp-aes128gcm",
            "header-srtp",
            "header-dns",
            "header-wireguard",
        ] {
            let e = compile_tcp(&[serde_json::json!({"type": kind, "settings": {}})]).unwrap_err();
            assert!(e.contains("UDP-only") && e.contains(kind), "{kind}: {e}");
        }
        let e = compile_tcp(&[serde_json::json!({"type": "lua"})]).unwrap_err();
        assert!(
            e.contains("unsupported") && e.contains("proxy-protocol"),
            "{e}"
        );
        // `header-custom` is both a TCP and a UDP type.
        assert!(compile_tcp(&[hc]).is_ok());
    }

    #[tokio::test]
    async fn stream_addrs_reads_tcp_sockets_through_fragment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let tcp = tokio::net::TcpStream::connect(target).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let mut plain: Box<dyn Stream> = Box::new(tcp);
        assert_eq!(stream_addrs(&mut *plain), Some((local, target)));
        let cfg = crate::fragment::FragmentConfig::new(
            crate::fragment::FragmentPackets::All,
            crate::fragment::FragmentRange::new(1, 5),
            crate::fragment::FragmentRange::new(0, 0),
            crate::fragment::FragmentRange::default(),
        );
        let boxed: Box<dyn Stream> = plain;
        let mut frag: Box<dyn Stream> = Box::new(crate::fragment::FragmentStream::new(boxed, cfg));
        assert_eq!(stream_addrs(&mut *frag), Some((local, target)));
        // Not a TCP socket: unknown.
        let (d, _e) = tokio::io::duplex(8);
        let mut other: Box<dyn Stream> = Box::new(d);
        assert_eq!(stream_addrs(&mut *other), None);
        let _ = accept.await;
    }

    #[tokio::test]
    async fn proxy_protocol_header_carries_the_real_socket_addrs() {
        let layer = FinalmaskLayer::new(masks_of(
            serde_json::json!([{"type": "proxy-protocol", "settings": {"version": 1}}]),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let tcp = tokio::net::TcpStream::connect(target).await.unwrap();
        let local = tcp.local_addr().unwrap();
        let mut client = layer.connect(Box::new(tcp)).await.unwrap();
        client.write_all(b"x").await.unwrap();
        let mut raw = accept.await.unwrap();
        let want = format!(
            "PROXY TCP4 {} {} {} {}\r\nx",
            local.ip(),
            target.ip(),
            local.port(),
            target.port()
        );
        let mut got = vec![0u8; want.len()];
        timed(raw.read_exact(&mut got)).await.unwrap();
        assert_eq!(String::from_utf8(got).unwrap(), want);
    }

    /// Both directions of `masks` over a small duplex, payload `up` then `down`.
    async fn roundtrip(masks: &TcpMasks, buffer: usize) {
        let (a, b) = tokio::io::duplex(buffer);
        let mut client = MaskedStream::new(a, masks.session(false));
        let mut server = MaskedStream::new(b, masks.session(true));
        let up: Vec<u8> = (0..4000).map(|i| (i * 7) as u8).collect();
        let down: Vec<u8> = (0..2500).map(|i| (i * 11) as u8).collect();
        let (u, d) = (up.clone(), down.clone());
        let c = tokio::spawn(async move {
            client.write_all(&u).await.unwrap();
            client.flush().await.unwrap();
            let mut got = vec![0; d.len()];
            client.read_exact(&mut got).await.unwrap();
            assert_eq!(got, d);
        });
        let mut got = vec![0; up.len()];
        timed(server.read_exact(&mut got)).await.unwrap();
        assert_eq!(got, up);
        server.write_all(&down).await.unwrap();
        server.flush().await.unwrap();
        timed(c).await.unwrap();
    }

    #[tokio::test]
    async fn noise_header_http_and_sudoku_each_roundtrip() {
        let noise = serde_json::json!({"type": "noise",
            "settings": {"noise": [{"type": "str", "packet": "NOISE", "delay": "1-2"}]}});
        let http = serde_json::json!({"type": "header/http", "settings": {"path": "/x"}});
        let sudoku = serde_json::json!({"type": "sudoku", "settings": {"password": "pw"}});
        for list in [
            vec![noise.clone()],
            vec![http.clone()],
            vec![sudoku.clone()],
            vec![noise, http, sudoku],
        ] {
            let masks = masks_of(serde_json::Value::Array(list));
            roundtrip(&masks, 256).await;
        }
    }

    #[tokio::test]
    async fn plain_lists_stay_byte_identical_on_the_wire() {
        // Only `filter`: nothing is added, no session work on either half.
        let masks = masks_of(serde_json::json!([{"type": "filter",
            "settings": {"allowedSourceIPs": ["127.0.0.1"]}}]));
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false));
        client.write_all(b"as-is").await.unwrap();
        let mut got = [0u8; 5];
        raw.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"as-is");
        // header/http: exactly its request head, then the payload.
        let masks = masks_of(serde_json::json!([{"type": "header/http", "settings": {}}]));
        let (a, mut raw) = tokio::io::duplex(1024);
        let mut client = MaskedStream::new(a, masks.session(false));
        client.write_all(b"abc").await.unwrap();
        let head = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nConnection: keep-alive\r\n\r\nabc";
        let mut got = vec![0u8; head.len()];
        raw.read_exact(&mut got).await.unwrap();
        assert_eq!(got, head);
    }

    #[tokio::test]
    async fn header_custom_orders_with_sudoku_and_survives_tiny_buffers() {
        let hc = serde_json::json!({"type": "header-custom", "settings": {
            "clients": [[{"packet": [0x47, 0x45, 0x54]}], [{"rand": 3, "capture": "t"}]],
            "servers": [[{"packet": [0x4F, 0x4B]}], [{"reuse": "t"}]]}});
        let sudoku = serde_json::json!({"type": "sudoku", "settings": {"password": "pw"}});
        let noise = serde_json::json!({"type": "noise", "settings": {"noise": [{"packet": "NN"}]}});
        // header sudoku-encoded, header raw, and with a raw noise ahead of both.
        for list in [
            vec![hc.clone(), sudoku.clone()],
            vec![sudoku.clone(), hc.clone()],
            vec![hc, sudoku, noise],
        ] {
            let masks = masks_of(serde_json::Value::Array(list));
            roundtrip(&masks, 64).await;
        }
    }
}
