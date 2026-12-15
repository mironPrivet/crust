//! Client-side TLS/TCP fragmentation transport layer (`tls-fragment` / `fragment` / `finalmask`).
//!
//! Matches Xray-core 26.11.9 `finalmask/fragment` and `freedom` fragment semantics:
//! - `packets: "tlshello"` (case-insensitive): splits the initial TLS ClientHello
//!   Handshake record (content type `0x16`) into multiple valid TLS records
//!   (preserving the TLS version bytes and passing any trailing bytes cleanly).
//!   When a single zero delay is configured, split TLS records are merged into
//!   one write matching Xray `mergeTlsHelloSegments`.
//! - `packets: "M-N"` / `"N"` (1-based write index range): splits matching TCP
//!   writes into smaller TCP writes with per-segment lengths and delays.
//! - `packets: "0"` / `""` / `"all"`: splits every TCP write.
//!
//! Async backpressure: `FragmentStream::poll_write` drains all queued chunks
//! and inter-chunk sleep timers before returning `Poll::Ready(Ok(len))`, so TLS
//! handshakes never switch to `poll_read` while delayed fragments are still
//! pending.

use std::any::Any;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::task::{ready, Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Result, Stream, Transport, TransportError};

/// Inclusive integer range `from..=to`, parsed from `"min-max"` or `"exact"`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FragmentRange {
    pub from: u32,
    pub to: u32,
}

impl FragmentRange {
    pub const fn new(from: u32, to: u32) -> Self {
        Self { from, to }
    }

    /// Parse `"min-max"` or `"exact"` (or empty -> `0..=0`).
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return Ok(Self::default());
        }
        let (a, b) = match s.split_once('-') {
            Some((left, right)) => (left.trim(), right.trim()),
            None => (s, s),
        };
        let from: u32 = a
            .parse()
            .map_err(|_| TransportError::Config(format!("invalid fragment range '{raw}'")))?;
        let to: u32 = b
            .parse()
            .map_err(|_| TransportError::Config(format!("invalid fragment range '{raw}'")))?;
        if from > to {
            return Err(TransportError::Config(format!(
                "invalid fragment range '{raw}': min > max"
            )));
        }
        Ok(Self { from, to })
    }

    /// Pick a pseudo-random value uniformly in `from..=to`.
    pub fn random(self) -> u32 {
        if self.from >= self.to {
            return self.from;
        }
        let span = u64::from(self.to - self.from) + 1;
        self.from + (next_random_u64() % span) as u32
    }
}

/// Which packets/writes to fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentPackets {
    /// Split the first TLS Handshake (`0x16`) record into multiple valid TLS records.
    TlsHello,
    /// Fragment every TCP write (`""`, `"0"`, or `"all"`).
    All,
    /// Split writes whose 1-based sequence number falls in `from..=to`.
    Range { from: u64, to: u64 },
}

impl FragmentPackets {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("tlshello") {
            return Ok(Self::TlsHello);
        }
        if s.is_empty() || s == "0" || s.eq_ignore_ascii_case("all") {
            return Ok(Self::All);
        }
        let (a, b) = match s.split_once('-') {
            Some((left, right)) => (left.trim(), right.trim()),
            None => (s, s),
        };
        let from: u64 = a
            .parse()
            .map_err(|_| TransportError::Config(format!("invalid fragment packets '{raw}'")))?;
        let to: u64 = b
            .parse()
            .map_err(|_| TransportError::Config(format!("invalid fragment packets '{raw}'")))?;
        if from == 0 || from > to {
            return Err(TransportError::Config(format!(
                "invalid fragment packets '{raw}': expected 'tlshello', 'all'/'0'/'', or 1-based range 'M-N'"
            )));
        }
        Ok(Self::Range { from, to })
    }
}

/// Configuration for [`FragmentLayer`] / [`FragmentStream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragmentConfig {
    pub packets: FragmentPackets,
    /// Chunk lengths in bytes; if multiple ranges are given, chunk `i` uses
    /// `lengths[i.min(lengths.len() - 1)]`.
    pub lengths: Vec<FragmentRange>,
    /// Inter-chunk delays in milliseconds; `0-0` disables sleeping.
    pub delays: Vec<FragmentRange>,
    /// Maximum number of fragments per write (`0-0` = unlimited).
    pub max_split: FragmentRange,
}

impl FragmentConfig {
    /// Create a simple single-range `tlshello`, `all`, or packet-range config.
    pub fn new(
        packets: FragmentPackets,
        length: FragmentRange,
        delay: FragmentRange,
        max_split: FragmentRange,
    ) -> Self {
        Self {
            packets,
            lengths: vec![length],
            delays: vec![delay],
            max_split,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.lengths.is_empty() {
            return Err(TransportError::Config(
                "fragment length list must not be empty".into(),
            ));
        }
        if self.lengths.iter().any(|r| r.from == 0 || r.from > r.to) {
            return Err(TransportError::Config(
                "fragment length must be > 0 and min <= max".into(),
            ));
        }
        if self.delays.iter().any(|r| r.from > r.to) {
            return Err(TransportError::Config(
                "fragment delay must have min <= max".into(),
            ));
        }
        if self.max_split.from > self.max_split.to {
            return Err(TransportError::Config(
                "fragment max-split must have min <= max".into(),
            ));
        }
        Ok(())
    }

    /// Returns true if the 1-based `write_index` should be fragmented.
    pub fn applies_to_write(&self, write_index: u64) -> bool {
        match self.packets {
            FragmentPackets::TlsHello => write_index == 1,
            FragmentPackets::All => true,
            FragmentPackets::Range { from, to } => (from..=to).contains(&write_index),
        }
    }

    /// Matches Xray `mergeTlsHelloSegments()`: merge split TLS ClientHello
    /// records into a single write only when delays has a single zero entry
    /// (or is empty).
    pub fn merge_tls_hello_segments(&self) -> bool {
        self.delays.is_empty() || (self.delays.len() == 1 && self.delays[0].to == 0)
    }

    /// Split a TLS Handshake (`0x16`) record at the start of `first` into
    /// smaller valid TLS records, returning `(records, trailing_bytes)`.
    /// Returns `None` if `first` does not begin with a complete TLS handshake record.
    pub fn split_tls_hello<'a>(&self, first: &'a [u8]) -> Option<(Vec<Vec<u8>>, &'a [u8])> {
        if first.len() <= 5 || first[0] != 22 {
            return None;
        }
        let record_len = usize::from(u16::from_be_bytes([first[3], first[4]]));
        let end = 5 + record_len;
        let data = first.get(5..end)?;
        if data.is_empty() {
            return None;
        }
        let limit = self.max_split.random() as usize;
        let mut records = Vec::new();
        let mut from: usize = 0;
        loop {
            let range = self.lengths[records.len().min(self.lengths.len() - 1)];
            let step = (range.random() as usize).max(1);
            let mut to = from.saturating_add(step);
            if to > data.len() || (limit > 0 && records.len() + 1 >= limit) {
                to = data.len();
            }
            let chunk_len = to - from;
            let mut record = Vec::with_capacity(5 + chunk_len);
            record.extend_from_slice(&first[..3]);
            record.extend_from_slice(&(chunk_len as u16).to_be_bytes());
            record.extend_from_slice(&data[from..to]);
            records.push(record);
            from = to;
            if from == data.len() {
                return Some((records, &first[end..]));
            }
        }
    }

    /// Split raw bytes into chunks using `lengths` and `max_split`.
    pub fn split_raw(&self, data: &[u8]) -> Vec<Vec<u8>> {
        if data.is_empty() {
            return Vec::new();
        }
        let limit = self.max_split.random() as usize;
        let mut chunks = Vec::new();
        let mut from: usize = 0;
        loop {
            let range = self.lengths[chunks.len().min(self.lengths.len() - 1)];
            let step = (range.random() as usize).max(1);
            let mut to = from.saturating_add(step);
            if to > data.len() || (limit > 0 && chunks.len() + 1 >= limit) {
                to = data.len();
            }
            chunks.push(data[from..to].to_vec());
            from = to;
            if from == data.len() {
                return chunks;
            }
        }
    }

    /// The configured delay range for segment `index` (clamped to the last
    /// entry; `0-0` when no delays are configured).
    pub fn delay_range_for_chunk(&self, index: usize) -> FragmentRange {
        match self.delays.len() {
            0 => FragmentRange::default(),
            n => self.delays[index.min(n - 1)],
        }
    }

    /// What this config does with the caller's `write_index`-th (1-based)
    /// write of `buf`: `None` when it goes through untouched, else the writes
    /// that replace it, in order. Pure apart from the random lengths and
    /// delays; [`FragmentStream`] queues exactly this plan.
    pub fn plan_write(&self, write_index: u64, buf: &[u8]) -> Option<Vec<PlannedWrite>> {
        if !self.applies_to_write(write_index) {
            return None;
        }
        let at = |bytes: Vec<u8>, idx: usize| PlannedWrite {
            bytes,
            delay: self.delay_for_chunk(idx),
            delay_range: self.delay_range_for_chunk(idx),
        };
        let unpaced = |bytes: Vec<u8>| PlannedWrite {
            bytes,
            delay: Duration::ZERO,
            delay_range: FragmentRange::default(),
        };
        let mut plan = Vec::new();
        match self.packets {
            FragmentPackets::TlsHello => {
                let (records, rest) = self.split_tls_hello(buf)?;
                if self.merge_tls_hello_segments() {
                    plan.push(unpaced(records.concat()));
                } else {
                    plan.extend(records.into_iter().enumerate().map(|(i, r)| at(r, i)));
                }
                if !rest.is_empty() {
                    plan.push(unpaced(rest.to_vec()));
                }
            }
            FragmentPackets::All | FragmentPackets::Range { .. } => {
                plan.extend(
                    self.split_raw(buf)
                        .into_iter()
                        .enumerate()
                        .map(|(i, c)| at(c, i)),
                );
            }
        }
        Some(plan)
    }

    /// Inter-chunk delay for segment `index` (clamped to the last entry).
    pub fn delay_for_chunk(&self, index: usize) -> Duration {
        if self.delays.is_empty() {
            return Duration::ZERO;
        }
        let range = self.delays[index.min(self.delays.len() - 1)];
        if range.to == 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(u64::from(range.random()))
        }
    }
}

/// One write [`FragmentConfig::plan_write`] decided on: the bytes, the delay
/// drawn for after them, and the configured range the delay came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedWrite {
    pub bytes: Vec<u8>,
    /// Pause after `bytes` (drawn at random from `delay_range`).
    pub delay: Duration,
    /// The configured delay range (`0-0` when the segment has no delay).
    pub delay_range: FragmentRange,
}

/// Composable [`Transport`] layer that wraps an underlying stream with
/// [`FragmentStream`].
#[derive(Debug, Clone)]
pub struct FragmentLayer {
    config: FragmentConfig,
}

impl FragmentLayer {
    pub fn new(config: FragmentConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &FragmentConfig {
        &self.config
    }
}

#[async_trait::async_trait]
impl Transport for FragmentLayer {
    async fn connect(&self, stream: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        Ok(Box::new(FragmentStream::new(stream, self.config.clone())))
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }
}

/// Async stream wrapper that fragments initial TLS ClientHello records or
/// TCP writes before passing through to `inner`.
pub struct FragmentStream<S> {
    inner: S,
    config: FragmentConfig,
    write_count: u64,
    /// Queued `(chunk, delay_after)` segments waiting to be written.
    pending: VecDeque<(Vec<u8>, Duration)>,
    /// Currently writing `(chunk, bytes_written, delay_after)`.
    current: Option<(Vec<u8>, usize, Duration)>,
    need_flush: bool,
    pending_delay: Duration,
    /// Length of the caller's in-flight `poll_write` buffer currently draining.
    /// Ensures `poll_write` never returns `Poll::Ready(Ok(len))` before all
    /// delayed fragments have been written and flushed.
    pending_write_len: Option<usize>,
    // Guarded by a Mutex so FragmentStream is unconditionally Sync (required by crate::Stream).
    sleep: Mutex<Option<Pin<Box<tokio::time::Sleep>>>>,
}

impl<S> FragmentStream<S> {
    pub fn new(inner: S, config: FragmentConfig) -> Self {
        Self {
            inner,
            config,
            write_count: 0,
            pending: VecDeque::new(),
            current: None,
            need_flush: false,
            pending_delay: Duration::ZERO,
            pending_write_len: None,
            sleep: Mutex::new(None),
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    fn is_drained(&self) -> bool {
        self.current.is_none()
            && self.pending.is_empty()
            && !self.need_flush
            && self
                .sleep
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_none()
    }
}

impl<S: AsyncWrite + Unpin> FragmentStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            {
                let mut sleep_guard = self
                    .sleep
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(sleep) = sleep_guard.as_mut() {
                    ready!(sleep.as_mut().poll(cx));
                    *sleep_guard = None;
                }
            }

            if let Some((buf, pos, delay)) = &mut self.current {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[*pos..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "fragment stream inner write returned 0 bytes",
                    )));
                }
                *pos += n;
                if *pos == buf.len() {
                    let d = *delay;
                    self.current = None;
                    self.need_flush = true;
                    self.pending_delay = d;
                }
                continue;
            }

            if self.need_flush {
                ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.need_flush = false;
                let delay = std::mem::replace(&mut self.pending_delay, Duration::ZERO);
                if !delay.is_zero() && !self.pending.is_empty() {
                    let mut sleep_guard = self
                        .sleep
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *sleep_guard = Some(Box::pin(tokio::time::sleep(delay)));
                    continue;
                }
            }

            if let Some((next, delay)) = self.pending.pop_front() {
                self.current = Some((next, 0, delay));
                continue;
            }

            return Poll::Ready(Ok(()));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FragmentStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.is_drained() {
            if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
                return Poll::Ready(Err(e));
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(len) = this.pending_write_len {
            ready!(this.poll_drain(cx))?;
            this.pending_write_len = None;
            return Poll::Ready(Ok(len));
        }
        ready!(this.poll_drain(cx))?;

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        this.write_count = this.write_count.saturating_add(1);
        if let Some(plan) = this.config.plan_write(this.write_count, buf) {
            this.pending
                .extend(plan.into_iter().map(|w| (w.bytes, w.delay)));
            return match this.poll_drain(cx)? {
                Poll::Ready(()) => Poll::Ready(Ok(buf.len())),
                Poll::Pending => {
                    this.pending_write_len = Some(buf.len());
                    Poll::Pending
                }
            };
        }

        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Lightweight lock-free SplitMix64 PRNG so `fragment` has zero optional crate deps.
fn next_random_u64() -> u64 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut cur = STATE.load(Ordering::Relaxed);
    if cur == 0 {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0x9e37_79b9_7f4a_7c15, |d| d.as_nanos() as u64);
        let _ = STATE.compare_exchange(0, seed | 1, Ordering::Relaxed, Ordering::Relaxed);
        cur = STATE.load(Ordering::Relaxed);
    }
    let z = STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed) ^ cur;
    let z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Recording sink that logs every individual `poll_write` chunk.
    struct RecordingSink {
        writes: Vec<Vec<u8>>,
    }

    impl RecordingSink {
        fn new() -> Self {
            Self { writes: Vec::new() }
        }
    }

    impl AsyncRead for RecordingSink {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.get_mut().writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn parses_packets_modes() {
        assert_eq!(
            FragmentPackets::parse("tlshello").unwrap(),
            FragmentPackets::TlsHello
        );
        assert_eq!(
            FragmentPackets::parse("TlsHello").unwrap(),
            FragmentPackets::TlsHello
        );
        assert_eq!(FragmentPackets::parse("").unwrap(), FragmentPackets::All);
        assert_eq!(FragmentPackets::parse("0").unwrap(), FragmentPackets::All);
        assert_eq!(FragmentPackets::parse("all").unwrap(), FragmentPackets::All);
        assert_eq!(FragmentPackets::parse("ALL").unwrap(), FragmentPackets::All);
        assert_eq!(
            FragmentPackets::parse("1-3").unwrap(),
            FragmentPackets::Range { from: 1, to: 3 }
        );
        assert_eq!(
            FragmentPackets::parse("2").unwrap(),
            FragmentPackets::Range { from: 2, to: 2 }
        );
        for bad in ["0-3", "3-1", "abc", "-1"] {
            assert!(
                FragmentPackets::parse(bad).is_err(),
                "expected error for packets={bad:?}"
            );
        }
    }

    #[test]
    fn splits_tls_hello_record_within_limits() {
        let cfg = FragmentConfig::new(
            FragmentPackets::TlsHello,
            FragmentRange::parse("100-200").unwrap(),
            FragmentRange::parse("1-5").unwrap(),
            FragmentRange::parse("3-6").unwrap(),
        );
        cfg.validate().unwrap();

        let body: Vec<u8> = (0..1000).map(|i| i as u8).collect();
        let mut first = vec![22, 3, 1, 3, 232]; // 1000 bytes
        first.extend(&body);
        first.extend([20, 3, 3, 0, 1, 1]); // trailing ChangeCipherSpec

        let (records, rest) = cfg.split_tls_hello(&first).unwrap();
        assert!((3..=6).contains(&records.len()), "got {}", records.len());
        assert!(records[..records.len() - 1]
            .iter()
            .all(|r| (105..=205).contains(&r.len())));
        assert!(records.iter().all(|r| r[..3] == [22, 3, 1]));
        for r in &records {
            let declared = usize::from(u16::from_be_bytes([r[3], r[4]]));
            assert_eq!(declared, r.len() - 5);
        }
        let joined: Vec<u8> = records.iter().flat_map(|r| &r[5..]).copied().collect();
        assert_eq!(joined, body);
        assert_eq!(rest, [20, 3, 3, 0, 1, 1]);
        // Non-TLS and truncated records pass through untouched.
        assert!(cfg.split_tls_hello(b"GET / HTTP/1.1").is_none());
        assert!(cfg.split_tls_hello(&[22, 3, 1, 0, 50, 1, 2, 3]).is_none());
    }

    #[test]
    fn lengths_and_delays_arrays_clamp_to_last_entry() {
        let cfg = FragmentConfig {
            packets: FragmentPackets::All,
            lengths: vec![
                FragmentRange::new(2, 2),
                FragmentRange::new(4, 4),
                FragmentRange::new(10, 10),
            ],
            delays: vec![FragmentRange::new(1, 1), FragmentRange::new(5, 5)],
            max_split: FragmentRange::default(),
        };
        cfg.validate().unwrap();

        let payload = vec![b'x'; 26]; // 2 + 4 + 10 + 10
        let chunks = cfg.split_raw(&payload);
        let lens: Vec<usize> = chunks.iter().map(Vec::len).collect();
        assert_eq!(lens, vec![2, 4, 10, 10]);

        assert_eq!(cfg.delay_for_chunk(0), Duration::from_millis(1));
        assert_eq!(cfg.delay_for_chunk(1), Duration::from_millis(5));
        assert_eq!(cfg.delay_for_chunk(2), Duration::from_millis(5));
        assert_eq!(cfg.delay_for_chunk(99), Duration::from_millis(5));
    }

    #[tokio::test]
    async fn tlshello_zero_delay_merges_records_and_nonzero_delay_splits_writes() {
        let body = vec![0xABu8; 60];
        let mut hello = vec![22, 3, 1, 0, 60];
        hello.extend_from_slice(&body);

        // Zero delay merges split TLS records into one write (Xray parity).
        let cfg_zero = FragmentConfig::new(
            FragmentPackets::TlsHello,
            FragmentRange::new(20, 20),
            FragmentRange::new(0, 0),
            FragmentRange::default(),
        );
        let mut s_zero = FragmentStream::new(RecordingSink::new(), cfg_zero);
        s_zero.write_all(&hello).await.unwrap();
        assert_eq!(s_zero.inner.writes.len(), 1);
        // 3 records * (5 header + 20 payload) = 75 bytes
        assert_eq!(s_zero.inner.writes[0].len(), 75);
        assert_eq!(&s_zero.inner.writes[0][0..5], &[22, 3, 1, 0, 20]);
        assert_eq!(&s_zero.inner.writes[0][25..30], &[22, 3, 1, 0, 20]);
        assert_eq!(&s_zero.inner.writes[0][50..55], &[22, 3, 1, 0, 20]);

        // Non-zero delay sends each TLS record as a separate write and drains
        // BEFORE write_all returns (without needing flush).
        let cfg_delay = FragmentConfig::new(
            FragmentPackets::TlsHello,
            FragmentRange::new(20, 20),
            FragmentRange::new(5, 5),
            FragmentRange::default(),
        );
        let mut s_delay = FragmentStream::new(RecordingSink::new(), cfg_delay);
        let t0 = Instant::now();
        s_delay.write_all(&hello).await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(s_delay.inner.writes.len(), 3);
        assert!(
            elapsed >= Duration::from_millis(8),
            "poll_write must wait for inter-chunk delays before returning Ready, elapsed={elapsed:?}"
        );
    }

    #[tokio::test]
    async fn packet_range_splits_only_selected_writes_with_delay() {
        let cfg = FragmentConfig::new(
            FragmentPackets::parse("1-2").unwrap(),
            FragmentRange::parse("4-6").unwrap(),
            FragmentRange::parse("2-2").unwrap(),
            FragmentRange::default(),
        );
        let mut stream = FragmentStream::new(RecordingSink::new(), cfg);

        // No flush() call needed: poll_write drains all delayed chunks before returning.
        stream.write_all(b"0123456789abcdef").await.unwrap();
        let after_first = stream.inner.writes.len();
        assert!(
            after_first >= 3,
            "write #1 should be split, got {after_first}"
        );
        let joined_first: Vec<u8> = stream.inner.writes.concat();
        assert_eq!(joined_first, b"0123456789abcdef");

        stream.write_all(b"second-write-data").await.unwrap();
        let after_second = stream.inner.writes.len();
        assert!(
            after_second >= after_first + 3,
            "write #2 should be split, got {}",
            after_second - after_first
        );

        // Write #3 is outside "1-2" and must pass through as a single write.
        stream.write_all(b"third-write-unsplit").await.unwrap();
        assert_eq!(stream.inner.writes.len(), after_second + 1);
        assert_eq!(stream.inner.writes.last().unwrap(), b"third-write-unsplit");
    }

    #[tokio::test]
    async fn packets_all_splits_every_write() {
        let cfg = FragmentConfig::new(
            FragmentPackets::All,
            FragmentRange::new(3, 3),
            FragmentRange::new(0, 0),
            FragmentRange::default(),
        );
        let mut stream = FragmentStream::new(RecordingSink::new(), cfg);
        stream.write_all(b"abcdef").await.unwrap();
        stream.write_all(b"123456").await.unwrap();
        stream.write_all(b"xyzuvw").await.unwrap();
        assert_eq!(stream.inner.writes.len(), 6);
        assert_eq!(stream.inner.writes[0], b"abc");
        assert_eq!(stream.inner.writes[5], b"uvw");
    }

    #[cfg(feature = "tls")]
    #[tokio::test]
    async fn tls_handshake_succeeds_through_tlshello_and_packet_range_fragmenters() {
        use std::sync::Arc;
        use tokio::net::{TcpListener, TcpStream};

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
        );
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);

        for frag_cfg in [
            FragmentConfig::new(
                FragmentPackets::TlsHello,
                FragmentRange::parse("10-30").unwrap(),
                FragmentRange::parse("1-2").unwrap(),
                FragmentRange::default(),
            ),
            FragmentConfig::new(
                FragmentPackets::Range { from: 1, to: 3 },
                FragmentRange::parse("15-40").unwrap(),
                FragmentRange::parse("2-4").unwrap(),
                FragmentRange::parse("8").unwrap(),
            ),
            FragmentConfig {
                packets: FragmentPackets::TlsHello,
                lengths: vec![
                    FragmentRange::new(5, 10),
                    FragmentRange::new(20, 40),
                    FragmentRange::new(60, 100),
                ],
                delays: vec![FragmentRange::new(1, 2), FragmentRange::new(3, 5)],
                max_split: FragmentRange::new(5, 8),
            },
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = acceptor.clone();

            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut buf = [0u8; 32];
                let n = tls.read(&mut buf).await.unwrap();
                tls.write_all(&buf[..n]).await.unwrap();
                tls.flush().await.unwrap();
            });

            let tcp = TcpStream::connect(addr).await.unwrap();
            let frag_layer = FragmentLayer::new(frag_cfg).unwrap();
            let mut tls_cfg = crate::tls::TlsConfig::new("localhost");
            tls_cfg.skip_cert_verify = true;
            let tls_layer = crate::tls::TlsLayer::new(&tls_cfg).unwrap();

            let stream: Box<dyn Stream> = Box::new(tcp);
            let stream = frag_layer.connect(stream).await.unwrap();
            let mut stream = tls_layer.connect(stream).await.unwrap();

            stream.write_all(b"ping-fragment").await.unwrap();
            stream.flush().await.unwrap();
            let mut reply = [0u8; 32];
            let n = stream.read(&mut reply).await.unwrap();
            assert_eq!(&reply[..n], b"ping-fragment");
            server.await.unwrap();
        }
    }
}
