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
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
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

/// Compiles a `finalmask.tcp` list, skipping `fragment` (the caller's
/// [`crate::fragment`] layer). Unknown types are an error.
pub fn compile_tcp(list: &[serde_json::Value]) -> std::result::Result<TcpMasks, String> {
    let mut masks = Vec::new();
    for entry in list {
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or("finalmask.tcp entry without a type")?;
        if kind == "fragment" {
            continue;
        }
        let settings = entry.get("settings").unwrap_or(&serde_json::Value::Null);
        match TcpMask::compile(CRYPTO, kind, settings) {
            Ok(Some(mask)) => masks.push(mask),
            Ok(None) => return Err(format!("unsupported finalmask.tcp type {kind:?}")),
            Err(e) => return Err(format!("finalmask.tcp {kind}: {e}")),
        }
    }
    Ok(TcpMasks::new(CRYPTO, masks))
}

/// Compiles a `finalmask.udp` list, skipping `salamander` and `udphop` (which
/// are handled by the caller's UDP/QUIC socket). Unknown types are an error.
pub fn compile_udp(
    list: &[serde_json::Value],
    client: bool,
) -> std::result::Result<UdpLayers, String> {
    let mut layers = Vec::new();
    for entry in list {
        let kind = entry
            .get("type")
            .and_then(serde_json::Value::as_str)
            .ok_or("finalmask.udp entry without a type")?;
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

/// Client-side transport layer applying the masks to the connection under
/// it (put it under TLS, over any fragment layer).
pub struct FinalmaskLayer {
    masks: TcpMasks,
}

impl FinalmaskLayer {
    pub fn new(masks: TcpMasks) -> Self {
        Self { masks }
    }
}

#[async_trait::async_trait]
impl Transport for FinalmaskLayer {
    async fn connect(&self, stream: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        Ok(Box::new(MaskedStream::new(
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

impl<S: AsyncRead + Unpin> AsyncRead for MaskedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos >= this.read_decoded.len() && !this.session.transforms_reads() {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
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
            this.session
                .decode(&this.read_scratch[..n], &mut this.read_decoded)?;
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MaskedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // A write already queued completes once it has drained.
        if let Some(len) = self.pending_write_len {
            ready!(self.poll_drain(cx))?;
            self.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(self.poll_drain(cx))?;
        let preamble = self.session.take_preamble();
        self.queue
            .extend(preamble.into_iter().map(|(bytes, delay)| (bytes, 0, delay)));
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
}
