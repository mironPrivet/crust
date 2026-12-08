//! XHTTP (SplitHTTP) transport layer (`xhttp` feature).
//!
//! Tunnels bidirectional streams over HTTP/2 using the Xray-core / mihomo
//! `splithttp` (XHTTP) protocol in `stream-one`, `stream-up` and `packet-up`
//! modes (crust: stream-up/packet-up added).
//!
//! upstream: transport/internet/splithttp/dialer.go

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use rand::seq::IndexedRandom as _;
use rand::Rng as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, Semaphore};

use crate::h2_common::{H2Stream, RecvState, SharedH2};
use crate::{Result, Stream, Transport, TransportError};

/// Upper bound for `x-padding-bytes` — the padding becomes a `String` of that
/// length inside a Referer header on every connect, so an unbounded value is
/// a remotely-configurable allocation (a provider/subscription node could
/// request exabytes and abort the process at the first health check or dial).
/// 64 KiB is far beyond any real deployment (Xray ships 100–1000) while still
/// admitting every sane configuration (issue #648).
///
/// Enforced twice, deliberately: `parse_vless_xhttp_config` rejects at config
/// load (fail-fast, per-node vocabulary) and `validate_config` re-checks at
/// `connect()` (backstop for programmatic `XhttpConfig` construction).
pub const MAX_X_PADDING_BYTES: usize = 64 * 1024;

/// Same remotely-configurable memory concern as [`MAX_X_PADDING_BYTES`],
/// much smaller blast radius. Enforced at both layers like the padding cap
/// (issue #648). Defined at the crate root because `httpupgrade` shares the
/// bound and the two features compile independently.
pub use crate::MAX_EXTRA_HEADERS;

// ─── Public types ─────────────────────────────────────────────────────────────

/// Connection-pooling / multiplexing knobs for XHTTP (`xhttp-opts.xmux` /
/// `xhttp-opts.extra.xmux`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct XmuxConfig {
    /// Maximum concurrent streams per pooled H2/H3 connection (`(0, 0)` = unlimited).
    pub max_concurrency: (usize, usize),
    /// Maximum pooled connections to dial before reusing (`(0, 0)` = 1 shared slot).
    pub max_connections: (usize, usize),
    /// Maximum times a pooled connection can be reused (`(0, 0)` = unlimited).
    pub c_max_reuse_times: (usize, usize),
    /// Maximum HTTP requests per pooled H2/H3 connection (`(0, 0)` = unlimited).
    pub h_max_request_times: (usize, usize),
    /// Maximum lifetime of a pooled H2/H3 connection in seconds (`(0, 0)` = default).
    pub h_max_reusable_secs: (u64, u64),
    /// Seconds between HTTP/2 keep-alive PINGs (`0` = default 45s when xmux enabled,
    /// `< 0` = disabled).
    pub h_keep_alive_period: i64,
}

impl XmuxConfig {
    pub fn is_enabled(&self) -> bool {
        self.max_concurrency.1 > 0
            || self.max_connections.1 > 0
            || self.c_max_reuse_times.1 > 0
            || self.h_max_request_times.1 > 0
            || self.h_max_reusable_secs.1 > 0
            || self.h_keep_alive_period != 0
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_concurrency.0 > self.max_concurrency.1 {
            return Err(TransportError::Config(
                "xhttp: xmux.max-concurrency min exceeds max".into(),
            ));
        }
        if self.max_connections.0 > self.max_connections.1 {
            return Err(TransportError::Config(
                "xhttp: xmux.max-connections min exceeds max".into(),
            ));
        }
        if self.max_connections.1 > 0 && self.max_concurrency.1 > 0 {
            return Err(TransportError::Config(
                "xhttp: xmux.max-connections cannot be combined with xmux.max-concurrency".into(),
            ));
        }
        if self.c_max_reuse_times.0 > self.c_max_reuse_times.1 {
            return Err(TransportError::Config(
                "xhttp: xmux.c-max-reuse-times min exceeds max".into(),
            ));
        }
        if self.h_max_request_times.0 > self.h_max_request_times.1 {
            return Err(TransportError::Config(
                "xhttp: xmux.h-max-request-times min exceeds max".into(),
            ));
        }
        if self.h_max_reusable_secs.0 > self.h_max_reusable_secs.1 {
            return Err(TransportError::Config(
                "xhttp: xmux.h-max-reusable-secs min exceeds max".into(),
            ));
        }
        Ok(())
    }

    pub fn keep_alive_interval(&self) -> Option<Duration> {
        if !self.is_enabled() {
            return None;
        }
        match self.h_keep_alive_period {
            p if p < 0 => None,
            0 => Some(Duration::from_secs(45)),
            p => Some(Duration::from_secs(p as u64)),
        }
    }
}

/// Callback used by [`XhttpLayer`] when `download-settings` / `downloadSettings`
/// is configured so `stream-up` and `packet-up` open the `GET <path>/<sid>`
/// download half on a separate server / TLS / REALITY / H2 or H3 endpoint.
#[async_trait]
pub trait XhttpDownloadOpener: Send + Sync {
    async fn open_download(&self, sid: &str) -> Result<Box<dyn Stream>>;
    fn reset(&self) {}
}

/// Configuration for the XHTTP transport layer.
///
/// upstream: `xhttp-opts` YAML key block.
#[derive(Debug, Clone)]
pub struct XhttpConfig {
    /// The `:path` pseudo-header sent with every request.
    ///
    /// upstream: `xhttp-opts.path`; default `"/"`.
    pub path: String,

    /// Candidate `:authority` values. One is chosen uniformly at random per
    /// connection. The config layer resolves an omitted host from the effective
    /// TLS/REALITY server name and then the dial host.
    ///
    /// upstream: `xhttp-opts.host`.
    pub hosts: Vec<String>,

    /// HTTP scheme used for the `:scheme` pseudo-header and generated Referer.
    /// The config layer sets this to `https` when TLS/REALITY wraps XHTTP and
    /// to `http` for h2c.
    pub scheme: String,

    /// Extra custom HTTP headers sent with the request.
    /// Bounded to [`MAX_EXTRA_HEADERS`] entries — `connect()` rejects more.
    ///
    /// upstream: `xhttp-opts.headers`.
    pub extra_headers: Vec<(String, String)>,

    /// XHTTP mode: `stream-one`, `stream-up` or `packet-up` (`auto` is resolved
    /// by the config layer exactly as Xray's dialer does).
    ///
    /// upstream: `xhttp-opts.mode`.
    pub mode: String,

    /// packet-up: range for the maximum body size of one upload POST.
    /// upstream: `xhttp-opts.sc-max-each-post-bytes`; Xray default 1_000_000.
    pub sc_max_each_post_bytes: (usize, usize),

    /// packet-up: minimum pause between two upload POSTs, in milliseconds.
    /// upstream: `xhttp-opts.sc-min-posts-interval-ms`; Xray default 30.
    pub sc_min_posts_interval_ms: (u64, u64),

    /// packet-up: maximum buffered/in-flight upload POSTs (`sc-max-buffered-posts` /
    /// `scMaxBufferedPosts`; Xray default 30).
    pub sc_max_buffered_posts: usize,

    /// If true, suppress setting the `Content-Type: application/grpc` header.
    /// Default is `false` (the header is set by default per Xray-core spec).
    ///
    /// upstream: `xhttp-opts.no-grpc-header`.
    pub no_grpc_header: bool,

    /// If true, suppress SSE response expectations (`no-sse-header` / `noSSEHeader`).
    pub no_sse_header: bool,

    /// Range for random padding bytes `(min, max)`.
    /// When set and `max > 0`, a random padding string of length between `min`
    /// and `max` is generated and sent in the `Referer` header. The generated
    /// Referer replaces any request query with `x_padding=<padding>`, matching
    /// Xray's `queryInHeader` placement.
    ///
    /// upstream: `xhttp-opts.x-padding-bytes`; default `Some((100, 1000))`.
    /// `max` must not exceed [`MAX_X_PADDING_BYTES`].
    pub x_padding_bytes: Option<(usize, usize)>,

    /// Connection multiplexing / pooling configuration (`xmux`).
    pub xmux: XmuxConfig,

    /// Whether HTTP/3 (QUIC) is requested for this XHTTP endpoint.
    pub h3: bool,
}

impl Default for XhttpConfig {
    fn default() -> Self {
        Self {
            path: "/".into(),
            hosts: vec!["localhost".into()],
            scheme: "https".into(),
            extra_headers: Vec::new(),
            mode: "stream-one".into(),
            sc_max_each_post_bytes: (1_000_000, 1_000_000),
            sc_min_posts_interval_ms: (30, 30),
            sc_max_buffered_posts: 30,
            no_grpc_header: false,
            no_sse_header: false,
            x_padding_bytes: Some((100, 1000)),
            xmux: XmuxConfig::default(),
            h3: false,
        }
    }
}

// ─── XmuxPool ─────────────────────────────────────────────────────────────────

fn sample_usize((lo, hi): (usize, usize)) -> usize {
    if lo >= hi {
        lo
    } else {
        rand::rng().random_range(lo..=hi)
    }
}

fn sample_u64((lo, hi): (u64, u64)) -> u64 {
    if lo >= hi {
        lo
    } else {
        rand::rng().random_range(lo..=hi)
    }
}

struct PooledH2 {
    session: SharedH2,
    requests: usize,
    reuses: usize,
    max_requests: usize,
    max_reuses: usize,
    max_concurrency: usize,
    max_reusable_secs: u64,
    keep_alive: Option<tokio::task::JoinHandle<()>>,
}

impl PooledH2 {
    fn is_eligible(&self) -> bool {
        if self.session.is_finished() {
            return false;
        }
        if self.max_requests > 0 && self.requests >= self.max_requests {
            return false;
        }
        if self.max_reuses > 0 && self.reuses >= self.max_reuses {
            return false;
        }
        if self.max_reusable_secs > 0
            && self.session.age() >= Duration::from_secs(self.max_reusable_secs)
        {
            return false;
        }
        if self.max_concurrency > 0 && self.session.open_streams() >= self.max_concurrency {
            return false;
        }
        true
    }
}

impl Drop for PooledH2 {
    fn drop(&mut self) {
        if let Some(handle) = self.keep_alive.take() {
            handle.abort();
        }
    }
}

struct XmuxPool {
    entries: Mutex<Vec<PooledH2>>,
    generation: AtomicU64,
    dial: tokio::sync::Mutex<()>,
    target_connections: usize,
}

impl XmuxPool {
    fn new(xmux: &XmuxConfig) -> Self {
        let target_connections = if xmux.max_connections.1 > 0 {
            sample_usize(xmux.max_connections).max(1)
        } else {
            1
        };
        Self {
            entries: Mutex::new(Vec::new()),
            generation: AtomicU64::new(0),
            dial: tokio::sync::Mutex::new(()),
            target_connections,
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn clear(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }

    fn forget(&self, target: &SharedH2) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.retain(|e| !Arc::ptr_eq(&e.session.ping_handle(), &target.ping_handle()));
        }
    }

    async fn pick_live(&self, xmux: &XmuxConfig) -> Option<SharedH2> {
        loop {
            let candidate = {
                let Ok(mut entries) = self.entries.lock() else {
                    return None;
                };
                // Prune finished or expired/exhausted entries first.
                entries.retain(|e| {
                    !e.session.is_finished()
                        && (e.max_requests == 0 || e.requests < e.max_requests)
                        && (e.max_reuses == 0 || e.reuses < e.max_reuses)
                        && (e.max_reusable_secs == 0
                            || e.session.age() < Duration::from_secs(e.max_reusable_secs))
                });
                // If max_connections requests more connections than we have,
                // let the caller dial a new one until we reach the target.
                if xmux.max_connections.1 > 0 && entries.len() < self.target_connections {
                    return None;
                }
                // Pick the eligible entry with the fewest open streams.
                let best_idx = entries
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.is_eligible())
                    .min_by_key(|(_, e)| e.session.open_streams())
                    .map(|(idx, _)| idx);
                if let Some(idx) = best_idx {
                    let entry = &mut entries[idx];
                    entry.requests = entry.requests.saturating_add(1);
                    entry.reuses = entry.reuses.saturating_add(1);
                    Some(entry.session.clone())
                } else {
                    None
                }
            };
            let session = candidate?;
            if session.is_alive().await {
                return Some(session);
            }
            self.forget(&session);
        }
    }

    fn insert(&self, session: SharedH2, generation: u64, xmux: &XmuxConfig) {
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        let keep_alive = xmux.keep_alive_interval().map(|period| {
            let ping = session.ping_handle();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(period);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let mut guard = ping.lock().await;
                    let Some(pp) = guard.as_mut() else {
                        break;
                    };
                    if pp.ping(h2::Ping::opaque()).await.is_err() {
                        break;
                    }
                }
            })
        });
        let entry = PooledH2 {
            session,
            requests: 1,
            reuses: 0,
            max_requests: sample_usize(xmux.h_max_request_times),
            max_reuses: sample_usize(xmux.c_max_reuse_times),
            max_concurrency: sample_usize(xmux.max_concurrency),
            max_reusable_secs: sample_u64(xmux.h_max_reusable_secs),
            keep_alive,
        };
        if let Ok(mut entries) = self.entries.lock() {
            if self.generation.load(Ordering::Acquire) == generation {
                entries.push(entry);
            }
        }
    }
}

// ─── XhttpLayer ───────────────────────────────────────────────────────────────

/// Transport layer that wraps an inner stream with an XHTTP tunnel.
pub struct XhttpLayer {
    config: XhttpConfig,
    /// Pooled h2 connections managed according to `config.xmux`.
    pool: XmuxPool,
    /// Optional separate download opener for `download-settings` / `downloadSettings`.
    download_opener: Option<Arc<dyn XhttpDownloadOpener>>,
}

impl XhttpLayer {
    /// Create an `XhttpLayer` from the given configuration.
    pub fn new(config: XhttpConfig) -> Self {
        let pool = XmuxPool::new(&config.xmux);
        Self {
            config,
            pool,
            download_opener: None,
        }
    }

    /// Attach a separate download opener (`download-settings` / `downloadSettings`)
    /// used by `stream-up` and `packet-up` for the `GET <path>/<sid>` half.
    pub fn with_download_opener(mut self, opener: Arc<dyn XhttpDownloadOpener>) -> Self {
        self.download_opener = Some(opener);
        self
    }

    /// Access the layer's [`XhttpConfig`].
    pub fn config(&self) -> &XhttpConfig {
        &self.config
    }

    /// Open one tunnel on `session` in the configured mode.
    async fn open(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        validate_config(&self.config)?;
        match parse_mode(&self.config.mode) {
            Some(Mode::StreamOne) => self.open_stream_one(session, wait).await,
            Some(Mode::StreamUp) => self.open_stream_up(session, wait).await,
            Some(Mode::PacketUp) => self.open_packet_up(session, wait).await,
            None => Err(TransportError::Config(format!(
                "xhttp: unsupported mode {:?}",
                self.config.mode
            ))),
        }
    }

    /// stream-one: a single POST carries both directions.
    async fn open_stream_one(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let request = build_request(
            &self.config,
            &ReqSpec {
                method: http::Method::POST,
                sid: None,
                seq: None,
                grpc_ct: true,
                content_length: None,
            },
        )?;
        // `wait` bounds readiness by `h2_common::OPEN_TIMEOUT` (5 s, like
        // H2Layer's and h2mux's); readiness resolves instantly once the
        // peer's SETTINGS arrive, so only a `max_concurrent_streams=0`
        // peer runs it out.
        let (response_future, send_stream) = session
            .send_request(request, wait, TransportError::Xhttp)
            .await?;
        // Do NOT await the response here: upstream's handler reads the
        // client's first DATA frame before it writes response headers.
        // The response is resolved lazily on the first read via RecvState.
        Ok(Box::new(
            H2Stream::new(send_stream, recv_state(response_future))
                .with_shared_driver(session.lease()),
        ))
    }

    /// Open the download half: `GET <path>/<sid>`, request body closed at once.
    async fn open_download(
        &self,
        session: &SharedH2,
        wait: bool,
        sid: &str,
    ) -> Result<(h2::client::ResponseFuture, h2::SendStream<Bytes>)> {
        let request = build_request(
            &self.config,
            &ReqSpec {
                method: http::Method::GET,
                sid: Some(sid),
                seq: None,
                grpc_ct: false,
                content_length: None,
            },
        )?;
        let (response_future, mut send) = session
            .send_request(request, wait, TransportError::Xhttp)
            .await?;
        send.send_data(Bytes::new(), true)
            .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;
        Ok((response_future, send))
    }

    /// stream-up: `GET <path>/<sid>` downloads, a streaming `POST <path>/<sid>`
    /// uploads; uses `download_opener` when `download-settings` is configured,
    /// otherwise both ride the same h2 connection.
    async fn open_stream_up(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let sid = new_session_id();
        let down: Option<Box<dyn Stream>> = match &self.download_opener {
            Some(opener) => Some(opener.open_download(&sid).await?),
            None => None,
        };
        let get_response = if down.is_none() {
            let (resp, _get_send) = self.open_download(session, wait, &sid).await?;
            Some(resp)
        } else {
            None
        };
        let post = build_request(
            &self.config,
            &ReqSpec {
                method: http::Method::POST,
                sid: Some(&sid),
                seq: None,
                grpc_ct: true,
                content_length: None,
            },
        )?;
        let (post_response, post_send) = session
            .send_request(post, true, TransportError::Xhttp)
            .await?;
        // The upload response only ends once the upload does; drain it in the
        // background so its flow-control window returns to the connection.
        let lease = session.lease();
        tokio::spawn(async move {
            if let Ok(response) = post_response.await {
                let mut body = response.into_body();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
            }
            drop(lease);
        });
        if let Some(down) = down {
            // Split download/upload: reads from separate download stream, writes
            // to the upload H2 SendStream.
            Ok(Box::new(SplitStreamUp {
                down,
                up: H2Stream::new(post_send, RecvState::closed())
                    .with_shared_driver(session.lease()),
            }))
        } else {
            Ok(Box::new(
                H2Stream::new(post_send, recv_state(get_response.expect("checked")))
                    .with_shared_driver(session.lease()),
            ))
        }
    }

    /// packet-up: `GET <path>/<sid>` downloads; uploads are ordered
    /// `POST <path>/<sid>/<seq>` requests, batched from the write side.
    async fn open_packet_up(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let sid = new_session_id();
        let down: Box<dyn Stream> = match &self.download_opener {
            Some(opener) => opener.open_download(&sid).await?,
            None => {
                let (get_response, get_send) = self.open_download(session, wait, &sid).await?;
                Box::new(
                    H2Stream::new(get_send, recv_state(get_response))
                        .with_shared_driver(session.lease()),
                )
            }
        };

        let (min_b, max_b) = self.config.sc_max_each_post_bytes;
        let max_each = if min_b >= max_b {
            min_b
        } else {
            rand::rng().random_range(min_b..=max_b)
        }
        .max(1);
        let shared = Arc::new(UpShared {
            state: Mutex::new(UpState::default()),
            notify: Notify::new(),
            cap: max_each.saturating_mul(2).max(64 * 1024),
        });
        tokio::spawn(upload_loop(
            Arc::clone(&shared),
            self.config.clone(),
            session.clone(),
            sid,
            max_each,
        ));
        Ok(Box::new(PacketUpStream { down, up: shared }))
    }

    /// Try to open a download-only `GET <path>/<sid>` stream on a pooled H2
    /// connection (used by `download-settings` endpoints).
    pub async fn reuse_download(&self, sid: &str) -> Option<Box<dyn Stream>> {
        let session = self.pool.pick_live(&self.config.xmux).await?;
        match self.open_download(&session, false, sid).await {
            Ok((resp, send)) => Some(Box::new(
                H2Stream::new(send, recv_state(resp)).with_shared_driver(session.lease()),
            )),
            Err(_) => {
                self.pool.forget(&session);
                None
            }
        }
    }

    /// Open a download-only `GET <path>/<sid>` stream over a fresh inner stream,
    /// pooling the H2 connection for subsequent downloads.
    pub async fn connect_download(
        &self,
        inner: Box<dyn Stream>,
        sid: &str,
    ) -> Result<Box<dyn Stream>> {
        validate_config(&self.config)?;
        let _gate = self.pool.dial.lock().await;
        if let Some(stream) = self.reuse_download(sid).await {
            return Ok(stream);
        }
        let generation = self.pool.generation();
        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, bytes::Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Xhttp("timed out in h2 download handshake".into()))?
        .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;

        let session = SharedH2::spawn(h2, conn);
        let (resp, send) = self.open_download(&session, true, sid).await?;
        let stream: Box<dyn Stream> =
            Box::new(H2Stream::new(send, recv_state(resp)).with_shared_driver(session.lease()));
        self.pool.insert(session, generation, &self.config.xmux);
        Ok(stream)
    }
}

/// Generate a random RFC 4122 v4 UUID string for XHTTP session IDs.
pub fn generate_session_id() -> String {
    new_session_id()
}

/// Build an XHTTP HTTP request (used by both HTTP/2 and HTTP/3 XHTTP clients).
pub fn build_xhttp_request(
    config: &XhttpConfig,
    method: http::Method,
    sid: Option<&str>,
    seq: Option<u64>,
    grpc_ct: bool,
    content_length: Option<usize>,
) -> Result<http::Request<()>> {
    build_request(
        config,
        &ReqSpec {
            method,
            sid,
            seq,
            grpc_ct,
            content_length,
        },
    )
}

fn recv_state(response: h2::client::ResponseFuture) -> RecvState {
    RecvState::with_timeout(
        response,
        Duration::from_secs(15),
        crate::h2_common::StatusPolicy::Success,
        "xhttp",
    )
}

// ─── Modes, request building ──────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    StreamOne,
    StreamUp,
    PacketUp,
}

fn parse_mode(mode: &str) -> Option<Mode> {
    match mode.to_ascii_lowercase().as_str() {
        "stream-one" => Some(Mode::StreamOne),
        "stream-up" => Some(Mode::StreamUp),
        "packet-up" => Some(Mode::PacketUp),
        _ => None,
    }
}

/// A random RFC 4122 v4 UUID string, the session id Xray's client generates.
fn new_session_id() -> String {
    let mut b: [u8; 16] = rand::rng().random();
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

struct ReqSpec<'a> {
    method: http::Method,
    sid: Option<&'a str>,
    seq: Option<u64>,
    /// stream-one / stream-up uploads carry `Content-Type: application/grpc`
    /// unless `no_grpc_header` is set.
    grpc_ct: bool,
    content_length: Option<usize>,
}

/// One request: fresh host pick and padding every time; the session id and
/// the sequence number are appended to the path (Xray's default placement).
fn build_request(config: &XhttpConfig, spec: &ReqSpec<'_>) -> Result<http::Request<()>> {
    validate_config(config)?;

    let host = config
        .hosts
        .choose(&mut rand::rng())
        .cloned()
        .unwrap_or_else(|| "localhost".to_string());
    let authority = format_authority(&host);
    let path_and_query = normalize_path(&config.path);
    let (base_path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (path_and_query.clone(), None),
    };
    let mut path = base_path.clone();
    if let Some(sid) = spec.sid {
        path.push_str(sid);
        if let Some(seq) = spec.seq {
            path.push('/');
            path.push_str(&seq.to_string());
        }
    }
    let uri_tail = match &query {
        Some(q) => format!("{path}?{q}"),
        None => path,
    };

    let mut request_builder = http::Request::builder()
        .method(spec.method.clone())
        .uri(format!("{}://{}{}", config.scheme, authority, uri_tail));

    let has_content_type = config
        .extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"));
    if spec.grpc_ct && !config.no_grpc_header && !has_content_type {
        request_builder = request_builder.header("content-type", "application/grpc");
    }
    if let Some(len) = spec.content_length {
        request_builder = request_builder.header("content-length", len.to_string());
    }

    let has_referer = config
        .extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("referer"));
    for (k, v) in &config.extra_headers {
        request_builder = request_builder.header(k.as_str(), v.as_str());
    }

    // Xray places default padding in a Referer query so it is not exposed
    // as an unusual request-URI query parameter. The Referer carries the
    // base path, never the session id.
    if !has_referer {
        if let Some((min, max)) = config.x_padding_bytes {
            if max > 0 {
                let pad_len = if min >= max {
                    min
                } else {
                    rand::rng().random_range(min..=max)
                };
                if pad_len > 0 {
                    let padding = "X".repeat(pad_len);
                    let referer = format!(
                        "{}://{}{}?x_padding={padding}",
                        config.scheme, authority, base_path
                    );
                    request_builder = request_builder.header("referer", referer);
                }
            }
        }
    }

    request_builder
        .body(())
        .map_err(|e| TransportError::Config(format!("xhttp: invalid request config: {e}")))
}

// ─── packet-up upload side ────────────────────────────────────────────────────

#[derive(Default)]
struct UpState {
    buf: BytesMut,
    closed: bool,
    failed: Option<String>,
    writer: Option<Waker>,
}

struct UpShared {
    state: Mutex<UpState>,
    notify: Notify,
    /// Backpressure bound for bytes waiting for their POST.
    cap: usize,
}

impl UpShared {
    fn fail(&self, message: String) {
        if let Ok(mut st) = self.state.lock() {
            st.failed.get_or_insert(message);
            if let Some(w) = st.writer.take() {
                w.wake();
            }
        }
    }
}

/// Number of upload POSTs allowed in flight at once. Xray's server holds
/// `scMaxBufferedPosts` (default 30) out-of-order posts; staying below that
/// keeps a reordering server from rejecting us.
const MAX_INFLIGHT_POSTS: usize = 16;

async fn upload_loop(
    shared: Arc<UpShared>,
    config: XhttpConfig,
    session: SharedH2,
    sid: String,
    max_each: usize,
) {
    let _lease = session.lease();
    let max_inflight = if config.sc_max_buffered_posts == 0 {
        MAX_INFLIGHT_POSTS
    } else {
        config.sc_max_buffered_posts.clamp(1, 128)
    };
    let inflight = Arc::new(Semaphore::new(max_inflight));
    let mut seq: u64 = 0;
    let mut last: Option<Instant> = None;
    loop {
        let chunk = loop {
            {
                let Ok(mut st) = shared.state.lock() else {
                    return;
                };
                if st.failed.is_some() {
                    return;
                }
                if !st.buf.is_empty() {
                    let take = st.buf.len().min(max_each);
                    let chunk = st.buf.split_to(take).freeze();
                    if let Some(w) = st.writer.take() {
                        w.wake();
                    }
                    break Some(chunk);
                }
                if st.closed {
                    break None;
                }
            }
            shared.notify.notified().await;
        };
        let Some(chunk) = chunk else {
            return;
        };

        let (lo, hi) = config.sc_min_posts_interval_ms;
        let interval_ms = if lo >= hi {
            lo
        } else {
            rand::rng().random_range(lo..=hi)
        };
        if interval_ms > 0 {
            if let Some(prev) = last {
                let due = prev + Duration::from_millis(interval_ms);
                tokio::time::sleep_until(due.into()).await;
            }
        }
        last = Some(Instant::now());

        let Ok(permit) = Arc::clone(&inflight).acquire_owned().await else {
            return;
        };
        let request = match build_request(
            &config,
            &ReqSpec {
                method: http::Method::POST,
                sid: Some(&sid),
                seq: Some(seq),
                grpc_ct: false,
                content_length: Some(chunk.len()),
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                shared.fail(e.to_string());
                return;
            }
        };
        seq += 1;
        let (response, mut send) = match session
            .send_request(request, true, TransportError::Xhttp)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                shared.fail(format!("xhttp upload: {e}"));
                return;
            }
        };
        if let Err(e) = send.send_data(chunk, true) {
            shared.fail(format!("xhttp upload: {e}"));
            return;
        }
        let shared2 = Arc::clone(&shared);
        tokio::spawn(async move {
            match response.await {
                Ok(resp) if resp.status().is_success() => {
                    let mut body = resp.into_body();
                    while let Some(Ok(c)) = body.data().await {
                        let _ = body.flow_control().release_capacity(c.len());
                    }
                }
                Ok(resp) => shared2.fail(format!("xhttp upload: status {}", resp.status())),
                Err(e) => shared2.fail(format!("xhttp upload: {e}")),
            }
            drop(permit);
        });
    }
}

/// Split stream-up tunnel: reads come from a separate download endpoint,
/// writes go to the upload H2 stream.
struct SplitStreamUp {
    down: Box<dyn Stream>,
    up: H2Stream,
}

impl AsyncRead for SplitStreamUp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitStreamUp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.up).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.up).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.up).poll_shutdown(cx)
    }
}

/// packet-up tunnel: reads come from the download GET, writes are batched
/// into numbered upload POSTs by [`upload_loop`].
struct PacketUpStream {
    down: Box<dyn Stream>,
    up: Arc<UpShared>,
}

impl Drop for PacketUpStream {
    fn drop(&mut self) {
        if let Ok(mut st) = self.up.state.lock() {
            st.closed = true;
        }
        self.up.notify.notify_one();
    }
}

impl AsyncRead for PacketUpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for PacketUpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let mut st = this
            .up
            .state
            .lock()
            .map_err(|_| std::io::Error::other("xhttp: upload state poisoned"))?;
        if let Some(msg) = &st.failed {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                msg.clone(),
            )));
        }
        if st.closed {
            return Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let room = this.up.cap.saturating_sub(st.buf.len());
        if room == 0 {
            st.writer = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = room.min(data.len());
        st.buf.extend_from_slice(&data[..n]);
        drop(st);
        this.up.notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if let Ok(mut st) = self.up.state.lock() {
            st.closed = true;
        }
        self.up.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Unpin for PacketUpStream {}

#[async_trait]
impl Transport for XhttpLayer {
    async fn reuse(&self) -> Option<Box<dyn Stream>> {
        let session = self.pool.pick_live(&self.config.xmux).await?;
        match self.open(&session, false).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.pool.forget(&session);
                None
            }
        }
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.dial(inner, false).await
    }

    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Single-flight on a pool miss when building the first shared session.
        let _gate = self.pool.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok(stream);
        }
        self.dial(inner, true).await
    }

    fn reset(&self) {
        self.pool.clear();
        if let Some(opener) = &self.download_opener {
            opener.reset();
        }
    }
}

impl XhttpLayer {
    /// Open the h2 connection and its first stream; `share` keeps the
    /// connection in the xmux pool for [`Transport::reuse`].
    async fn dial(&self, inner: Box<dyn Stream>, share: bool) -> Result<Box<dyn Stream>> {
        // Configuration errors surface before the h2 handshake.
        validate_config(&self.config)?;

        let generation = self.pool.generation();

        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, bytes::Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Xhttp("timed out in h2 handshake".into()))?
        .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;

        let session = SharedH2::spawn(h2, conn);
        let stream = self.open(&session, true).await?;
        if share {
            self.pool.insert(session, generation, &self.config.xmux);
        }
        Ok(stream)
    }
}

// ─── Validation Helpers ───────────────────────────────────────────────────────

// Xray normalizes the base path with a trailing slash before matching it,
// including stream-one requests that carry no session ID in the path.
fn normalize_path(path_and_query: &str) -> String {
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, None), |(path, query)| (path, Some(query)));
    let mut normalized = path.to_string();
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    if let Some(query) = query {
        normalized.push('?');
        normalized.push_str(query);
    }
    normalized
}

fn validate_config(config: &XhttpConfig) -> Result<()> {
    validate_path(&config.path)?;
    if config.hosts.is_empty() {
        return Err(TransportError::Config(
            "xhttp: hosts must not be empty".into(),
        ));
    }
    for host in &config.hosts {
        validate_host(host)?;
    }
    // Structural bound before the per-entry scan — an oversized list bails
    // without paying the O(n) byte checks first.
    if config.extra_headers.len() > MAX_EXTRA_HEADERS {
        return Err(TransportError::Config(format!(
            "xhttp: too many extra headers ({}, max {MAX_EXTRA_HEADERS})",
            config.extra_headers.len()
        )));
    }
    for (name, value) in &config.extra_headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
    }
    if parse_mode(&config.mode).is_none() {
        return Err(TransportError::Config(format!(
            "xhttp: unsupported mode {:?}; expected stream-one, stream-up or packet-up",
            config.mode
        )));
    }
    if config.sc_max_each_post_bytes.0 == 0
        || config.sc_max_each_post_bytes.0 > config.sc_max_each_post_bytes.1
    {
        return Err(TransportError::Config(
            "xhttp: sc-max-each-post-bytes must be a positive min-max range".into(),
        ));
    }
    if config.sc_min_posts_interval_ms.0 > config.sc_min_posts_interval_ms.1 {
        return Err(TransportError::Config(
            "xhttp: sc-min-posts-interval-ms min exceeds max".into(),
        ));
    }
    validate_scheme(&config.scheme)?;
    config.xmux.validate()?;
    if let Some((min, max)) = config.x_padding_bytes {
        if min > max {
            return Err(TransportError::Config(format!(
                "xhttp: invalid x_padding_bytes: min ({min}) cannot exceed max ({max})"
            )));
        }
        if max > MAX_X_PADDING_BYTES {
            return Err(TransportError::Config(format!(
                "xhttp: x_padding_bytes max ({max}) exceeds {MAX_X_PADDING_BYTES}"
            )));
        }
    }
    Ok(())
}

fn validate_scheme(scheme: &str) -> Result<()> {
    if matches!(scheme, "http" | "https") {
        Ok(())
    } else {
        Err(TransportError::Config(format!(
            "xhttp: unsupported scheme {scheme:?}; expected 'http' or 'https'"
        )))
    }
}

fn format_authority(host: &str) -> String {
    if host.starts_with('[') || !host.contains(':') {
        host.to_string()
    } else if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn validate_path(path: &str) -> Result<()> {
    if !path.starts_with('/') {
        return Err(TransportError::Config(
            "xhttp: path must start with '/'".into(),
        ));
    }
    if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(TransportError::Config(
            "xhttp: path contains whitespace or control bytes".into(),
        ));
    }
    Ok(())
}

fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(TransportError::Config(
            "xhttp: host contains whitespace or control bytes".into(),
        ));
    }
    Ok(())
}

fn validate_header_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(is_header_token_byte) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid extra header name {name:?}"
        )));
    }
    Ok(())
}

fn validate_header_value(name: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        return Err(TransportError::Config(format!(
            "xhttp: invalid value for extra header {name:?}"
        )));
    }
    Ok(())
}

fn is_header_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_valid() {
        let config = XhttpConfig::default();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn invalid_path() {
        let config = XhttpConfig {
            path: "no_slash".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            path: "/has space".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn empty_hosts_rejected() {
        let config = XhttpConfig {
            hosts: vec![],
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn invalid_mode() {
        for mode in ["auto", "", "bogus"] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_err(), "mode {mode:?}");
        }

        for mode in ["stream-one", "stream-up", "packet-up"] {
            let config = XhttpConfig {
                mode: mode.into(),
                ..Default::default()
            };
            assert!(validate_config(&config).is_ok(), "mode {mode:?}");
        }
    }

    #[test]
    fn session_id_is_uuid_v4() {
        let id = new_session_id();
        assert_eq!(id.len(), 36);
        assert_eq!(&id[14..15], "4");
        assert!(matches!(&id[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn request_paths_follow_xray_placement() {
        let cfg = XhttpConfig {
            path: "/p".into(),
            hosts: vec!["h.example".into()],
            x_padding_bytes: None,
            ..Default::default()
        };
        let one = build_request(
            &cfg,
            &ReqSpec {
                method: http::Method::POST,
                sid: None,
                seq: None,
                grpc_ct: true,
                content_length: None,
            },
        )
        .unwrap();
        assert_eq!(one.uri().path(), "/p/");
        let up = build_request(
            &cfg,
            &ReqSpec {
                method: http::Method::POST,
                sid: Some("sid"),
                seq: Some(7),
                grpc_ct: false,
                content_length: Some(3),
            },
        )
        .unwrap();
        assert_eq!(up.uri().path(), "/p/sid/7");
        assert_eq!(up.headers()["content-length"], "3");
        assert!(up.headers().get("content-type").is_none());
    }

    #[test]
    fn validates_scheme_and_formats_ipv6_authority() {
        let config = XhttpConfig {
            scheme: "ftp".into(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        assert_eq!(format_authority("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(format_authority("[2001:db8::1]"), "[2001:db8::1]");
        assert_eq!(format_authority("example.com"), "example.com");
    }

    #[test]
    fn invalid_padding_range() {
        let config = XhttpConfig {
            x_padding_bytes: Some((500, 100)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            x_padding_bytes: Some((100, 500)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());
    }
    #[test]
    fn padding_and_header_count_bounded() {
        // An over-cap padding range is a remotely-configurable allocation
        // (issue #648) — reject at validation, before `connect` allocates.
        let config = XhttpConfig {
            x_padding_bytes: Some((0, MAX_X_PADDING_BYTES + 1)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());

        let config = XhttpConfig {
            x_padding_bytes: Some((0, MAX_X_PADDING_BYTES)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());

        // Inverted and disable ranges.
        let config = XhttpConfig {
            x_padding_bytes: Some((200, 100)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
        let config = XhttpConfig {
            x_padding_bytes: Some((0, 0)),
            ..Default::default()
        };
        assert!(validate_config(&config).is_ok());

        let config = XhttpConfig {
            extra_headers: (0..=MAX_EXTRA_HEADERS)
                .map(|i| (format!("X-H{i}"), "v".into()))
                .collect(),
            ..Default::default()
        };
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn invalid_headers() {
        let mut config = XhttpConfig::default();
        config.extra_headers.push(("Bad:Name".into(), "val".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Good-Name".into(), "val\r\nbad".into()));
        assert!(validate_config(&config).is_err());

        config.extra_headers.clear();
        config
            .extra_headers
            .push(("Good-Name".into(), "good-value".into()));
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn xmux_config_validation() {
        let both = XmuxConfig {
            max_connections: (2, 2),
            max_concurrency: (4, 4),
            ..Default::default()
        };
        assert!(both.validate().is_err());

        let inverted = XmuxConfig {
            h_max_request_times: (10, 5),
            ..Default::default()
        };
        assert!(inverted.validate().is_err());

        let ok = XmuxConfig {
            max_connections: (2, 4),
            h_max_request_times: (100, 200),
            h_max_reusable_secs: (60, 120),
            h_keep_alive_period: 30,
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
        assert_eq!(ok.keep_alive_interval(), Some(Duration::from_secs(30)));

        let disabled_ka = XmuxConfig {
            max_connections: (2, 2),
            h_keep_alive_period: -1,
            ..Default::default()
        };
        assert_eq!(disabled_ka.keep_alive_interval(), None);
    }

    /// Spawn a minimal loopback H2 echo server; returns its address and the
    /// number of accepted TCP connections.
    async fn spawn_h2_echo_server() -> (std::net::SocketAddr, Arc<AtomicU64>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicU64::new(0));
        let conns2 = Arc::clone(&conns);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                conns2.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let Ok(mut send) =
                                respond.send_response(http::Response::new(()), false)
                            else {
                                return;
                            };
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            let _ = send.send_data(Bytes::new(), true);
                        });
                    }
                });
            }
        });
        (addr, conns)
    }

    #[tokio::test]
    async fn xmux_pool_max_connections_and_request_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (addr, conns) = spawn_h2_echo_server().await;
        let layer = XhttpLayer::new(XhttpConfig {
            scheme: "http".into(),
            mode: "stream-one".into(),
            xmux: XmuxConfig {
                max_connections: (2, 2),
                h_max_request_times: (2, 2),
                h_keep_alive_period: -1,
                ..Default::default()
            },
            ..Default::default()
        });

        // Dial 1st stream -> conn #1 (requests=1/2).
        let tcp1: Box<dyn Stream> = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let mut s1 = layer.connect_shared(tcp1).await.unwrap();
        s1.write_all(b"one").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut buf = Vec::new();
        s1.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"one");
        assert_eq!(layer.pool.len(), 1);

        // Because max_connections=2, reuse() returns None until 2 conns exist.
        assert!(layer.reuse().await.is_none());
        let tcp2: Box<dyn Stream> = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let mut s2 = layer.connect_shared(tcp2).await.unwrap();
        s2.write_all(b"two").await.unwrap();
        s2.shutdown().await.unwrap();
        buf.clear();
        s2.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"two");
        assert_eq!(layer.pool.len(), 2);
        assert_eq!(conns.load(Ordering::Relaxed), 2);

        // Next stream reuses conn #1 (hits h_max_request_times=2/2 -> retired on next check).
        let mut s3 = layer.reuse().await.expect("should reuse conn #1");
        s3.write_all(b"three").await.unwrap();
        s3.shutdown().await.unwrap();
        buf.clear();
        s3.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"three");

        // Conn #1 retired (pool now 1/2 < max_connections=2), so reuse() asks to dial a replacement.
        assert!(layer.reuse().await.is_none());
        assert_eq!(layer.pool.len(), 1);

        // Dialing replacement conn #3 restores pool to 2/2.
        let tcp3: Box<dyn Stream> = Box::new(tokio::net::TcpStream::connect(addr).await.unwrap());
        let mut s4 = layer.connect_shared(tcp3).await.unwrap();
        s4.write_all(b"four").await.unwrap();
        s4.shutdown().await.unwrap();
        buf.clear();
        s4.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"four");
        assert_eq!(layer.pool.len(), 2);
        assert_eq!(conns.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn download_settings_split_stream_up_and_packet_up() {
        use std::collections::HashMap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::mpsc;

        // Shared session broker between separate upload & download H2 servers.
        // Either side (GET or POST) lazily creates the channel so there is no startup race.
        type Entry = (
            mpsc::UnboundedSender<Bytes>,
            Option<mpsc::UnboundedReceiver<Bytes>>,
        );
        type Sessions = Arc<Mutex<HashMap<String, Entry>>>;
        let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));

        // Download server: accepts GET /dl/<sid> and streams bytes pushed to its channel.
        let dl_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dl_addr = dl_listener.local_addr().unwrap();
        let dl_sessions = Arc::clone(&sessions);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = dl_listener.accept().await {
                let dl_sessions = Arc::clone(&dl_sessions);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let dl_sessions = Arc::clone(&dl_sessions);
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::GET);
                            let sid = req.uri().path().trim_start_matches("/dl/").to_string();
                            let mut rx = {
                                let mut map = dl_sessions.lock().unwrap();
                                let entry = map.entry(sid.clone()).or_insert_with(|| {
                                    let (tx, rx) = mpsc::unbounded_channel();
                                    (tx, Some(rx))
                                });
                                entry.1.take().expect("single download per sid")
                            };
                            let Ok(mut send) =
                                respond.send_response(http::Response::new(()), false)
                            else {
                                return;
                            };
                            while let Some(chunk) = rx.recv().await {
                                if chunk.is_empty() {
                                    break;
                                }
                                let _ = send.send_data(chunk, false);
                            }
                            let _ = send.send_data(Bytes::new(), true);
                            dl_sessions.lock().unwrap().remove(&sid);
                        });
                    }
                });
            }
        });

        // Upload server: accepts POST /up/<sid> (stream-up) or POST /up/<sid>/<seq> (packet-up)
        // and forwards uploaded bytes to the download server's channel for <sid>.
        let up_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = up_listener.local_addr().unwrap();
        let up_sessions = Arc::clone(&sessions);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = up_listener.accept().await {
                let up_sessions = Arc::clone(&up_sessions);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let up_sessions = Arc::clone(&up_sessions);
                        tokio::spawn(async move {
                            assert_eq!(req.method(), http::Method::POST);
                            let tail = req.uri().path().trim_start_matches("/up/");
                            let sid = tail.split('/').next().unwrap().to_string();
                            let tx = {
                                let mut map = up_sessions.lock().unwrap();
                                let entry = map.entry(sid).or_insert_with(|| {
                                    let (tx, rx) = mpsc::unbounded_channel();
                                    (tx, Some(rx))
                                });
                                entry.0.clone()
                            };
                            let mut body = req.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                let _ = tx.send(chunk);
                            }
                            let _ = respond.send_response(http::Response::new(()), true);
                        });
                    }
                });
            }
        });

        struct LoopbackDlOpener {
            addr: std::net::SocketAddr,
            dl_layer: XhttpLayer,
        }
        #[async_trait]
        impl XhttpDownloadOpener for LoopbackDlOpener {
            async fn open_download(&self, sid: &str) -> Result<Box<dyn Stream>> {
                if let Some(s) = self.dl_layer.reuse_download(sid).await {
                    return Ok(s);
                }
                let tcp: Box<dyn Stream> = Box::new(
                    tokio::net::TcpStream::connect(self.addr)
                        .await
                        .map_err(TransportError::Io)?,
                );
                self.dl_layer.connect_download(tcp, sid).await
            }
        }

        let opener = Arc::new(LoopbackDlOpener {
            addr: dl_addr,
            dl_layer: XhttpLayer::new(XhttpConfig {
                path: "/dl".into(),
                scheme: "http".into(),
                ..Default::default()
            }),
        });

        for mode in ["stream-up", "packet-up"] {
            let up_layer = XhttpLayer::new(XhttpConfig {
                path: "/up".into(),
                scheme: "http".into(),
                mode: mode.into(),
                sc_min_posts_interval_ms: (0, 0),
                ..Default::default()
            })
            .with_download_opener(Arc::clone(&opener) as Arc<dyn XhttpDownloadOpener>);

            let tcp: Box<dyn Stream> =
                Box::new(tokio::net::TcpStream::connect(up_addr).await.unwrap());
            let mut stream = up_layer.connect(tcp).await.unwrap();
            let msg = format!("hello-split-{mode}");
            stream.write_all(msg.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            let mut got = vec![0u8; msg.len()];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, msg.as_bytes(), "split roundtrip failed for {mode}");
        }
    }
}
