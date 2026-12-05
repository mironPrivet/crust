//! XHTTP (SplitHTTP) transport layer (`xhttp` feature).
//!
//! Tunnels bidirectional streams over HTTP/2 using the Xray-core / mihomo
//! `splithttp` (XHTTP) protocol in `stream-one`, `stream-up` and `packet-up`
//! modes (crust: stream-up/packet-up added).
//!
//! upstream: transport/internet/splithttp/dialer.go

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, Semaphore};
use rand::seq::IndexedRandom as _;
use rand::Rng as _;

use crate::h2_common::{H2Stream, RecvState, SharedH2, SharedH2Slot};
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

    /// If true, suppress setting the `Content-Type: application/grpc` header.
    /// Default is `false` (the header is set by default per Xray-core spec).
    ///
    /// upstream: `xhttp-opts.no-grpc-header`.
    pub no_grpc_header: bool,

    /// Range for random padding bytes `(min, max)`.
    /// When set and `max > 0`, a random padding string of length between `min`
    /// and `max` is generated and sent in the `Referer` header. The generated
    /// Referer replaces any request query with `x_padding=<padding>`, matching
    /// Xray's `queryInHeader` placement.
    ///
    /// upstream: `xhttp-opts.x-padding-bytes`; default `Some((100, 1000))`.
    /// `max` must not exceed [`MAX_X_PADDING_BYTES`].
    pub x_padding_bytes: Option<(usize, usize)>,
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
            no_grpc_header: false,
            x_padding_bytes: Some((100, 1000)),
        }
    }
}

// ─── XhttpLayer ───────────────────────────────────────────────────────────────

/// Transport layer that wraps an inner stream with an XHTTP tunnel.
pub struct XhttpLayer {
    config: XhttpConfig,
    /// stream-one tunnels share one h2 connection, as Xray's xmux does
    ///: no new TCP + TLS/REALITY handshake per tunnel.
    session: SharedH2Slot,
}

impl XhttpLayer {
    /// Create an `XhttpLayer` from the given configuration.
    pub fn new(config: XhttpConfig) -> Self {
        Self {
            config,
            session: SharedH2Slot::default(),
        }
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
    /// uploads; both ride the same h2 connection.
    async fn open_stream_up(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let sid = new_session_id();
        let (get_response, _get_send) = self.open_download(session, wait, &sid).await?;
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
        Ok(Box::new(
            H2Stream::new(post_send, recv_state(get_response))
                .with_shared_driver(session.lease()),
        ))
    }

    /// packet-up: `GET <path>/<sid>` downloads; uploads are ordered
    /// `POST <path>/<sid>/<seq>` requests, batched from the write side.
    async fn open_packet_up(&self, session: &SharedH2, wait: bool) -> Result<Box<dyn Stream>> {
        let sid = new_session_id();
        let (get_response, get_send) = self.open_download(session, wait, &sid).await?;
        let down = H2Stream::new(get_send, recv_state(get_response))
            .with_shared_driver(session.lease());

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
    let inflight = Arc::new(Semaphore::new(MAX_INFLIGHT_POSTS));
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

/// packet-up tunnel: reads come from the download GET, writes are batched
/// into numbered upload POSTs by [`upload_loop`].
struct PacketUpStream {
    down: H2Stream,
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
        Pin::new(&mut self.down).poll_read(cx, buf)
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
        let session = self.session.live().await?;
        match self.open(&session, false).await {
            Ok(stream) => Some(stream),
            Err(_) => {
                self.session.forget(&session);
                None
            }
        }
    }

    async fn connect(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        self.dial(inner, false).await
    }

    async fn connect_shared(&self, inner: Box<dyn Stream>) -> Result<Box<dyn Stream>> {
        // Single-flight on a slot miss: without the gate two concurrent
        // misses each dial and `set` last-writer-wins, orphaning a conn.
        // The second caller re-checks `reuse` behind the gate and opens a
        // stream on the winner's connection instead (`MuxClient::offer`
        // holds its pool lock across the dial the same way). Held across
        // the dial, so it is a tokio Mutex; plain `connect` never takes it.
        let _gate = self.session.dial.lock().await;
        if let Some(stream) = self.reuse().await {
            return Ok(stream);
        }
        self.dial(inner, true).await
    }

    fn reset(&self) {
        self.session.clear();
    }
}

impl XhttpLayer {
    /// Open the h2 connection and its first stream; `share` keeps the
    /// connection for [`Transport::reuse`].
    async fn dial(&self, inner: Box<dyn Stream>, share: bool) -> Result<Box<dyn Stream>> {
        // Configuration errors surface before the h2 handshake.
        validate_config(&self.config)?;

        // A `reset` landing mid-dial invalidates the connection being set
        // up — its socket may predate a new outbound binding (issue #695)
        // — so `set` discards it when the generation captured here has
        // moved on (`MuxClient::offer_new_locked` drops a straddling
        // session the same way).
        let generation = self.session.generation();

        // Proxy-sized receive windows — see `h2_common::client_builder`.
        // Bounded: `connect_shared` callers hold the slot's dial gate, so
        // the handshake needs its own ceiling independent of the caller's
        // dial deadline.
        let (h2, conn) = tokio::time::timeout(
            crate::h2_common::OPEN_TIMEOUT,
            crate::h2_common::client_builder().handshake::<_, bytes::Bytes>(inner),
        )
        .await
        .map_err(|_| TransportError::Xhttp("timed out in h2 handshake".into()))?
        .map_err(|e| crate::h2_common::h2_to_transport(e, TransportError::Xhttp))?;

        // A failed first stream drops `session`, whose driver aborts
        // (issue #669); only a working connection is offered for reuse.
        let session = SharedH2::spawn(h2, conn);
        let stream = self.open(&session, true).await?;
        if share {
            if let Some(generation) = generation {
                self.session.set(session, generation);
            }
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
            &ReqSpec { method: http::Method::POST, sid: None, seq: None, grpc_ct: true, content_length: None },
        )
        .unwrap();
        assert_eq!(one.uri().path(), "/p/");
        let up = build_request(
            &cfg,
            &ReqSpec { method: http::Method::POST, sid: Some("sid"), seq: Some(7), grpc_ct: false, content_length: Some(3) },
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
}
