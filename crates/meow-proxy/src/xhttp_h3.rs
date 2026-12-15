//! XHTTP over HTTP/3 (QUIC) transport built on `quiche` + `quiche::h3` (BoringSSL).
//!
//! Used when an XHTTP VLESS proxy (or its `download-settings`) requests `h3`
//! ALPN. Supports `stream-one`, `stream-up`, `packet-up`, and standalone
//! `XhttpDownloadOpener` (`GET <path>/<sid>`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use boring::ssl::{SslContextBuilder, SslMethod, SslVerifyMode};
use bytes::{Bytes, BytesMut};
use meow_transport::xhttp::{
    build_xhttp_request, generate_session_id, XhttpConfig, XhttpDownloadOpener,
};
use meow_transport::{Stream, TransportError};
use quiche::h3::{self, NameValue};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Mutex, Notify};

use crate::dialer::TcpDialer;
use crate::hysteria2::obfs::Obfs;
use crate::quic_params::{QuicKnobs, UdpObfs};
use crate::udp_hop::HopSocket;
use xcommon::finalmask::params::UdpHopSettings;

const MAX_UDP_PAYLOAD: usize = 1350;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IDLE_TIMEOUT_MS: u64 = 30_000;

/// Configuration for dialing an XHTTP-over-HTTP/3 endpoint.
#[derive(Clone)]
pub struct XhttpH3Endpoint {
    server: String,
    port: u16,
    sni: String,
    skip_cert_verify: bool,
    config: XhttpConfig,
    _dialer: Arc<dyn TcpDialer>,
    download_opener: Option<Arc<dyn XhttpDownloadOpener>>,
    finalmask_udp: xcommon::finalmask::udp::UdpLayers,
    /// `finalmask.udp[salamander]` (+ Gecko `packetSize`).
    obfs: Option<UdpObfs>,
    /// `finalmask.udp[udphop]`.
    udphop: Option<UdpHopSettings>,
    /// `finalmask.quicParams`.
    quic: QuicKnobs,
    quic_profile: Option<xcommon::quic_fingerprint::QuicProfile>,
    session: Arc<Mutex<Option<(H3SessionHandle, u64)>>>,
    generation: Arc<AtomicU64>,
}

impl XhttpH3Endpoint {
    pub fn new(
        server: String,
        port: u16,
        sni: String,
        skip_cert_verify: bool,
        config: XhttpConfig,
        dialer: Arc<dyn TcpDialer>,
    ) -> Self {
        Self {
            server,
            port,
            sni,
            skip_cert_verify,
            config,
            _dialer: dialer,
            download_opener: None,
            finalmask_udp: xcommon::finalmask::udp::UdpLayers::default(),
            obfs: None,
            udphop: None,
            quic: QuicKnobs::default(),
            quic_profile: Some(xcommon::quic_fingerprint::QuicProfile::Chrome),
            session: Arc::new(Mutex::new(None)),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_quic_profile(
        mut self,
        profile: Option<xcommon::quic_fingerprint::QuicProfile>,
    ) -> Self {
        self.quic_profile = profile;
        self
    }

    /// Resolve a `client-fingerprint` string (e.g. `"chrome"`, `"firefox"`,
    /// `"safari"`, `"edge"`, `"random"`) into a QUIC Initial browser profile.
    pub fn with_client_fingerprint(mut self, fingerprint: Option<&str>) -> Self {
        if let Some(fp) = fingerprint {
            if let Some(profile) =
                xcommon::quic_fingerprint::QuicProfile::resolve(fp, || rand::random::<u8>())
            {
                self.quic_profile = Some(profile);
            }
        }
        self
    }

    pub fn with_download_opener(mut self, opener: Arc<dyn XhttpDownloadOpener>) -> Self {
        self.download_opener = Some(opener);
        self
    }

    pub fn with_finalmask_udp(mut self, layers: xcommon::finalmask::udp::UdpLayers) -> Self {
        self.finalmask_udp = layers;
        self
    }

    /// `finalmask.udp[salamander]`: the outermost UDP obfuscation here.
    pub fn with_obfs(mut self, obfs: Option<UdpObfs>) -> Self {
        self.obfs = obfs;
        self
    }

    /// `finalmask.udp[udphop]`: last, on the socket itself.
    pub fn with_udphop(mut self, hop: Option<UdpHopSettings>) -> Self {
        self.udphop = hop;
        self
    }

    /// `finalmask.quicParams`. `disableChromeParrot` drops the default
    /// browser profile (an explicit `client-fingerprint` set afterwards
    /// still wins).
    pub fn with_quic_params(mut self, mut knobs: QuicKnobs) -> Self {
        knobs.fit_keep_alive();
        if knobs.no_chrome_parrot {
            self.quic_profile = None;
        }
        self.quic = knobs;
        self
    }

    pub fn reset(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.session.try_lock() {
            *guard = None;
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let session = Arc::clone(&self.session);
            let generation = Arc::clone(&self.generation);
            runtime.spawn(async move {
                let mut guard = session.lock().await;
                if guard
                    .as_ref()
                    .is_some_and(|(_, g)| *g != generation.load(Ordering::SeqCst))
                {
                    *guard = None;
                }
            });
        }
        if let Some(dl) = &self.download_opener {
            dl.reset();
        }
    }

    async fn get_session(&self) -> meow_transport::Result<H3SessionHandle> {
        let mut guard = self.session.lock().await;
        let gen_before = self.generation.load(Ordering::SeqCst);
        if let Some((existing, g)) = guard.as_ref() {
            if *g == gen_before && !existing.is_closed() {
                return Ok(existing.clone());
            }
        }
        let fresh = self.connect_h3().await?;
        if self.generation.load(Ordering::SeqCst) == gen_before {
            *guard = Some((fresh.clone(), gen_before));
        }
        Ok(fresh)
    }

    async fn connect_h3(&self) -> meow_transport::Result<H3SessionHandle> {
        let peer: SocketAddr = if let Ok(ip) = self.server.parse::<std::net::IpAddr>() {
            SocketAddr::new(ip, self.port)
        } else {
            tokio::net::lookup_host((self.server.as_str(), self.port))
                .await
                .map_err(|e| TransportError::Xhttp(format!("xhttp h3 dns: {e}")))?
                .next()
                .ok_or_else(|| TransportError::Xhttp("xhttp h3 dns: no addresses".into()))?
        };

        let bind_addr: SocketAddr = if peer.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid ipv4")
        } else {
            "[::]:0".parse().expect("valid ipv6")
        };
        let socket = meow_common::bind_udp(bind_addr)
            .await
            .map_err(TransportError::Io)?;
        let local = socket.local_addr().map_err(TransportError::Io)?;
        let socket = match &self.udphop {
            Some(hop) => HopSocket::hopping(socket, hop.clone(), peer),
            None => HopSocket::plain(socket),
        };
        let obfs = match &self.obfs {
            Some(o) => Some(Obfs::new(&o.to_config().map_err(TransportError::Xhttp)?)),
            None => None,
        };
        let link = UdpLink {
            socket,
            obfs,
            layers: self.finalmask_udp.clone(),
            local,
        };

        let mut qcfg = build_quiche_config(self.skip_cert_verify, self.quic_profile, &self.quic)?;
        let mut scid_bytes = [0u8; quiche::MAX_CONN_ID_LEN];
        rand::fill(&mut scid_bytes);
        let scid = quiche::ConnectionId::from_ref(&scid_bytes);

        let conn = quiche::connect(Some(&self.sni), &scid, local, peer, &mut qcfg)
            .map_err(|e| TransportError::Xhttp(format!("xhttp h3 quiche connect: {e}")))?;

        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (ready_tx, ready_rx) = oneshot::channel();
        tokio::spawn(run_h3_driver(
            link,
            peer,
            conn,
            self.quic.keep_alive_secs.map(Duration::from_secs),
            cmd_rx,
            ready_tx,
        ));

        tokio::time::timeout(HANDSHAKE_TIMEOUT, ready_rx)
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3 handshake timed out".into()))?
            .map_err(|_| TransportError::Xhttp("xhttp h3 driver exited during handshake".into()))?
            .map_err(TransportError::Xhttp)?;

        Ok(H3SessionHandle { cmd_tx })
    }

    /// Open a bidirectional XHTTP stream over HTTP/3 in the configured mode.
    pub async fn open_stream(&self) -> meow_transport::Result<Box<dyn Stream>> {
        let session = self.get_session().await?;
        match self.config.mode.to_ascii_lowercase().as_str() {
            "stream-one" => {
                let req =
                    build_xhttp_request(&self.config, http::Method::POST, None, None, true, None)?;
                let stream = session.open_request(req, false).await?;
                Ok(Box::new(stream))
            }
            "stream-up" => {
                let sid = generate_session_id();
                let down: Box<dyn Stream> = match &self.download_opener {
                    Some(opener) => opener.open_download(&sid).await?,
                    None => {
                        let get_req = build_xhttp_request(
                            &self.config,
                            http::Method::GET,
                            Some(&sid),
                            None,
                            false,
                            None,
                        )?;
                        Box::new(session.open_request(get_req, true).await?)
                    }
                };
                let post_req = build_xhttp_request(
                    &self.config,
                    http::Method::POST,
                    Some(&sid),
                    None,
                    true,
                    None,
                )?;
                let up = session.open_request(post_req, false).await?;
                Ok(Box::new(H3SplitStream { down, up }))
            }
            "packet-up" => {
                let sid = generate_session_id();
                let down: Box<dyn Stream> = match &self.download_opener {
                    Some(opener) => opener.open_download(&sid).await?,
                    None => {
                        let get_req = build_xhttp_request(
                            &self.config,
                            http::Method::GET,
                            Some(&sid),
                            None,
                            false,
                            None,
                        )?;
                        Box::new(session.open_request(get_req, true).await?)
                    }
                };
                let (min_b, max_b) = self.config.sc_max_each_post_bytes;
                let max_each = if min_b >= max_b { min_b } else { min_b }.max(1);
                let shared = Arc::new(H3UpShared {
                    state: std::sync::Mutex::new(H3UpState::default()),
                    notify: Notify::new(),
                    cap: max_each.saturating_mul(2).max(64 * 1024),
                });
                tokio::spawn(h3_packet_up_loop(
                    Arc::clone(&shared),
                    self.config.clone(),
                    session,
                    sid,
                    max_each,
                ));
                Ok(Box::new(H3PacketUpStream { down, up: shared }))
            }
            other => Err(TransportError::Config(format!(
                "xhttp h3: unsupported mode '{other}'"
            ))),
        }
    }
}

#[async_trait]
impl XhttpDownloadOpener for XhttpH3Endpoint {
    async fn open_download(&self, sid: &str) -> meow_transport::Result<Box<dyn Stream>> {
        let session = self.get_session().await?;
        let get_req = build_xhttp_request(
            &self.config,
            http::Method::GET,
            Some(sid),
            None,
            false,
            None,
        )?;
        let stream = session.open_request(get_req, true).await?;
        Ok(Box::new(stream))
    }

    fn reset(&self) {
        XhttpH3Endpoint::reset(self);
    }
}

// ─── quiche TLS / H3 config ───────────────────────────────────────────────────

fn build_quiche_config(
    skip_cert_verify: bool,
    quic_profile: Option<xcommon::quic_fingerprint::QuicProfile>,
    knobs: &QuicKnobs,
) -> meow_transport::Result<quiche::Config> {
    let mut ssl = SslContextBuilder::new(SslMethod::tls())
        .map_err(|e| TransportError::Tls(format!("xhttp h3 ssl init: {e}")))?;
    if skip_cert_verify {
        ssl.set_verify(SslVerifyMode::NONE);
    } else {
        ssl.set_verify_callback(
            SslVerifyMode::PEER,
            meow_transport::tls::distrust::verify_callback,
        );
        let mut store = boring::x509::store::X509StoreBuilder::new()
            .map_err(|e| TransportError::Tls(format!("xhttp h3 store init: {e}")))?;
        for cert in meow_transport::tls::mozilla_roots() {
            let _ = store.add_cert(cert.clone());
        }
        ssl.set_verify_cert_store(store.build())
            .map_err(|e| TransportError::Tls(format!("xhttp h3 set store: {e}")))?;
    }
    let mut qcfg = quiche::Config::with_boring_ssl_ctx_builder(quiche::PROTOCOL_VERSION, ssl)
        .map_err(|e| TransportError::Tls(format!("xhttp h3 quiche cfg: {e}")))?;
    if let Some(profile) = quic_profile {
        crate::hysteria2::tls::apply_quic_profile(&mut qcfg, profile.spec(), false, true)
            .map_err(|e| TransportError::Tls(format!("xhttp h3 quic profile: {e}")))?;
    } else {
        qcfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .map_err(|e| TransportError::Tls(format!("xhttp h3 alpn: {e}")))?;
        qcfg.set_max_idle_timeout(MAX_IDLE_TIMEOUT_MS);
        qcfg.set_max_recv_udp_payload_size(MAX_UDP_PAYLOAD);
        qcfg.set_max_send_udp_payload_size(MAX_UDP_PAYLOAD);
        qcfg.set_initial_max_data(16 * 1024 * 1024);
        qcfg.set_initial_max_stream_data_bidi_local(4 * 1024 * 1024);
        qcfg.set_initial_max_stream_data_bidi_remote(4 * 1024 * 1024);
        qcfg.set_initial_max_stream_data_uni(1024 * 1024);
        qcfg.set_initial_max_streams_bidi(128);
        qcfg.set_initial_max_streams_uni(16);
    }
    // BBRv2 like hysteria2; `reno` / `force-brutal` come from quicParams.
    qcfg.set_cc_algorithm(quiche::CongestionControlAlgorithm::Bbr2Gcongestion);
    knobs.apply(&mut qcfg, true);
    Ok(qcfg)
}

/// The client config as a test sees it (the builder is private).
#[cfg(test)]
pub(crate) fn quiche_config_for_test(
    skip_cert_verify: bool,
    profile: Option<xcommon::quic_fingerprint::QuicProfile>,
    knobs: &QuicKnobs,
) -> quiche::Config {
    build_quiche_config(skip_cert_verify, profile, knobs).expect("quiche config")
}

fn http_request_to_h3_headers(req: &http::Request<()>) -> Vec<h3::Header> {
    let uri = req.uri();
    let scheme = uri.scheme_str().unwrap_or("https");
    let authority = uri
        .authority()
        .map(http::uri::Authority::as_str)
        .unwrap_or("localhost");
    let path = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);

    let mut headers = Vec::with_capacity(4 + req.headers().len());
    headers.push(h3::Header::new(
        b":method",
        req.method().as_str().as_bytes(),
    ));
    headers.push(h3::Header::new(b":scheme", scheme.as_bytes()));
    headers.push(h3::Header::new(b":authority", authority.as_bytes()));
    headers.push(h3::Header::new(b":path", path.as_bytes()));
    for (k, v) in req.headers() {
        headers.push(h3::Header::new(k.as_str().as_bytes(), v.as_bytes()));
    }
    headers
}

// ─── H3 session handle & driver ───────────────────────────────────────────────

#[derive(Clone)]
struct H3SessionHandle {
    cmd_tx: mpsc::Sender<H3Cmd>,
}

impl H3SessionHandle {
    fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    async fn open_request(
        &self,
        req: http::Request<()>,
        fin_immediately: bool,
    ) -> meow_transport::Result<H3Stream> {
        let headers = http_request_to_h3_headers(&req);
        let (write_tx, write_rx) = mpsc::channel::<Option<Bytes>>(64);
        let (read_tx, read_rx) = mpsc::channel::<Result<Bytes, String>>(64);
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(H3Cmd::Open {
                headers,
                fin_immediately,
                write_rx,
                read_tx,
                reply_tx,
            })
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3 session closed".into()))?;
        reply_rx
            .await
            .map_err(|_| TransportError::Xhttp("xhttp h3 driver dropped".into()))?
            .map_err(TransportError::Xhttp)?;
        Ok(H3Stream {
            read_rx,
            read_buf: BytesMut::new(),
            write_tx: if fin_immediately {
                None
            } else {
                Some(write_tx)
            },
            pending_write: None,
        })
    }
}

enum H3Cmd {
    Open {
        headers: Vec<h3::Header>,
        fin_immediately: bool,
        write_rx: mpsc::Receiver<Option<Bytes>>,
        read_tx: mpsc::Sender<Result<Bytes, String>>,
        reply_tx: oneshot::Sender<Result<u64, String>>,
    },
}

struct ActiveH3Stream {
    write_rx: Option<mpsc::Receiver<Option<Bytes>>>,
    write_queue: VecDeque<Bytes>,
    write_fin: bool,
    read_tx: mpsc::Sender<Result<Bytes, String>>,
    status_checked: bool,
}

async fn run_h3_driver(
    mut link: UdpLink,
    peer: SocketAddr,
    mut conn: quiche::Connection,
    keep_alive: Option<Duration>,
    mut cmd_rx: mpsc::Receiver<H3Cmd>,
    ready_tx: oneshot::Sender<Result<(), String>>,
) {
    let mut ready_tx = Some(ready_tx);
    let mut h3_conn: Option<h3::Connection> = None;
    let mut streams: HashMap<u64, ActiveH3Stream> = HashMap::new();
    let mut recv_buf = vec![0u8; 65535];
    let mut send_buf = vec![0u8; MAX_UDP_PAYLOAD];
    let mut body_buf = vec![0u8; 16384];

    let mut last_keep_alive = Instant::now();
    // Send initial QUIC flight.
    flush_quic_writes(&mut link, peer, &mut conn, &mut send_buf).await;

    loop {
        if conn.is_closed() {
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err("quic connection closed before h3 ready".into()));
            }
            for (_, st) in streams.drain() {
                let _ = st.read_tx.try_send(Err("h3 connection closed".into()));
            }
            return;
        }

        // Upgrade to H3 as soon as QUIC handshake completes.
        if h3_conn.is_none() && conn.is_established() {
            let h3_cfg = match h3::Config::new() {
                Ok(c) => c,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(format!("h3 config: {e}")));
                    }
                    return;
                }
            };
            match h3::Connection::with_transport(&mut conn, &h3_cfg) {
                Ok(h3) => {
                    h3_conn = Some(h3);
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(format!("h3 init: {e}")));
                    }
                    return;
                }
            }
        }

        // Pump outbound H3 bodies for all active streams.
        if let Some(h3) = h3_conn.as_mut() {
            for (&sid, st) in &mut streams {
                if let Some(rx) = st.write_rx.as_mut() {
                    while st.write_queue.len() < 16 {
                        match rx.try_recv() {
                            Ok(Some(chunk)) => st.write_queue.push_back(chunk),
                            Ok(None) => {
                                st.write_fin = true;
                                st.write_rx = None;
                                break;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                st.write_fin = true;
                                st.write_rx = None;
                                break;
                            }
                        }
                    }
                }
                while !st.write_queue.is_empty() {
                    let is_last = st.write_fin && st.write_queue.len() == 1;
                    let front = st.write_queue.front_mut().expect("non-empty");
                    match h3.send_body(&mut conn, sid, front, is_last) {
                        Ok(written) => {
                            if written >= front.len() {
                                st.write_queue.pop_front();
                                if is_last {
                                    st.write_fin = false;
                                }
                            } else {
                                let _ = front.split_to(written);
                                break;
                            }
                        }
                        Err(h3::Error::Done) => break,
                        Err(_) => {
                            st.write_queue.clear();
                            st.write_fin = false;
                            break;
                        }
                    }
                }
                if st.write_fin && st.write_queue.is_empty() {
                    if h3.send_body(&mut conn, sid, b"", true).is_ok() {
                        st.write_fin = false;
                    }
                }
            }

            // Poll H3 events.
            loop {
                match h3.poll(&mut conn) {
                    Ok((sid, h3::Event::Headers { list, .. })) => {
                        if let Some(st) = streams.get_mut(&sid) {
                            if !st.status_checked {
                                st.status_checked = true;
                                let status = list
                                    .iter()
                                    .find(|h| h.name() == b":status")
                                    .and_then(|h| std::str::from_utf8(h.value()).ok())
                                    .and_then(|s| s.parse::<u16>().ok())
                                    .unwrap_or(500);
                                if !(200..300).contains(&status) {
                                    let _ = st.read_tx.try_send(Err(format!(
                                        "xhttp h3 rejected with status {status}"
                                    )));
                                }
                            }
                        }
                    }
                    Ok((sid, h3::Event::Data)) => {
                        while let Ok(read) = h3.recv_body(&mut conn, sid, &mut body_buf) {
                            if read == 0 {
                                break;
                            }
                            if let Some(st) = streams.get(&sid) {
                                let _ = st
                                    .read_tx
                                    .try_send(Ok(Bytes::copy_from_slice(&body_buf[..read])));
                            }
                        }
                    }
                    Ok((sid, h3::Event::Finished)) => {
                        streams.remove(&sid);
                    }
                    Ok((sid, h3::Event::Reset(err))) => {
                        if let Some(st) = streams.remove(&sid) {
                            let _ = st
                                .read_tx
                                .try_send(Err(format!("xhttp h3 stream reset: {err}")));
                        }
                    }
                    Ok((_, h3::Event::PriorityUpdate | h3::Event::GoAway)) => {}
                    Err(h3::Error::Done) => break,
                    Err(_) => break,
                }
            }
        }

        // `quicParams.keepAlivePeriod`: an ack-eliciting packet when quiet.
        if let Some(period) = keep_alive {
            if conn.is_established() && last_keep_alive.elapsed() >= period {
                last_keep_alive = Instant::now();
                let _ = conn.send_ack_eliciting();
            }
        }
        // `udphop`: bind a new local socket / re-pick the remote when due.
        link.socket.rotate_if_due().await;
        flush_quic_writes(&mut link, peer, &mut conn, &mut send_buf).await;

        let timeout = conn
            .timeout()
            .unwrap_or(Duration::from_millis(20))
            .min(Duration::from_millis(20));

        tokio::select! {
            recv = link.socket.recv_from(&mut recv_buf) => {
                if let Ok((len, from)) = recv {
                    link.accept(&mut conn, &mut recv_buf[..len], from);
                }
            }
            cmd = cmd_rx.recv(), if h3_conn.is_some() => {
                match cmd {
                    Some(H3Cmd::Open { headers, fin_immediately, write_rx, read_tx, reply_tx }) => {
                        let h3 = h3_conn.as_mut().expect("checked");
                        match h3.send_request(&mut conn, &headers, fin_immediately) {
                            Ok(sid) => {
                                streams.insert(sid, ActiveH3Stream {
                                    write_rx: if fin_immediately { None } else { Some(write_rx) },
                                    write_queue: VecDeque::new(),
                                    write_fin: false,
                                    read_tx,
                                    status_checked: false,
                                });
                                let _ = reply_tx.send(Ok(sid));
                            }
                            Err(e) => {
                                let _ = reply_tx.send(Err(format!("h3 send_request: {e}")));
                            }
                        }
                    }
                    None => {
                        let _ = conn.close(true, 0, b"done");
                        flush_quic_writes(&mut link, peer, &mut conn, &mut send_buf).await;
                        return;
                    }
                }
            }
            () = tokio::time::sleep(timeout) => {
                conn.on_timeout();
            }
        }
    }
}

/// The H3 driver's UDP path, outermost last: `finalmask.udp` layers, then
/// `salamander` / Gecko, then `udphop` (the socket). Receive undoes them in
/// the opposite order.
struct UdpLink {
    socket: HopSocket,
    obfs: Option<Obfs>,
    layers: xcommon::finalmask::udp::UdpLayers,
    local: SocketAddr,
}

impl UdpLink {
    async fn send(&mut self, peer: SocketAddr, packet: &[u8]) {
        let sealed;
        let packet = if self.layers.is_empty() {
            packet
        } else {
            match self.layers.seal(peer, packet) {
                Ok((noise_out, out)) => {
                    for noise in noise_out {
                        let _ = self.socket.send_to(&noise, peer).await;
                    }
                    sealed = out;
                    sealed.as_slice()
                }
                Err(_) => return,
            }
        };
        match self.obfs.as_mut() {
            Some(obfs) => {
                for datagram in obfs.encode(packet).datagrams() {
                    let _ = self.socket.send_to(datagram, peer).await;
                }
            }
            None => {
                let _ = self.socket.send_to(packet, peer).await;
            }
        }
    }

    /// Feeds one received datagram to quiche, undoing obfs and masks.
    fn accept(&mut self, conn: &mut quiche::Connection, pkt: &mut [u8], from: SocketAddr) {
        let info = quiche::RecvInfo {
            from,
            to: self.local,
        };
        let unobfs = match self.obfs.as_mut() {
            Some(obfs) => match obfs.decode(pkt, from) {
                Some(datagram) => Some(datagram),
                None => return,
            },
            None => None,
        };
        if self.layers.is_empty() {
            let _ = match unobfs {
                Some(mut datagram) => conn.recv(&mut datagram, info),
                None => conn.recv(pkt, info),
            };
        } else {
            let wire = unobfs.as_deref().unwrap_or(pkt);
            if let Some(mut inner) = self.layers.open(from, wire) {
                let _ = conn.recv(&mut inner, info);
            }
        }
    }
}

async fn flush_quic_writes(
    link: &mut UdpLink,
    peer: SocketAddr,
    conn: &mut quiche::Connection,
    send_buf: &mut [u8],
) {
    loop {
        match conn.send(send_buf) {
            Ok((written, _info)) => link.send(peer, &send_buf[..written]).await,
            Err(_) => break,
        }
    }
}

// ─── Stream adapters ──────────────────────────────────────────────────────────

struct H3Stream {
    read_rx: mpsc::Receiver<Result<Bytes, String>>,
    read_buf: BytesMut,
    write_tx: Option<mpsc::Sender<Option<Bytes>>>,
    pending_write: Option<Pin<Box<dyn std::future::Future<Output = Result<(), ()>> + Send + Sync>>>,
}

impl AsyncRead for H3Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.read_buf.is_empty() {
            let n = this.read_buf.len().min(buf.remaining());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        match this.read_rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(Err(msg))) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg)))
            }
            Poll::Ready(Some(Ok(chunk))) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf.extend_from_slice(&chunk[n..]);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for H3Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(fut) = this.pending_write.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => this.pending_write = None,
                Poll::Ready(Err(())) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        let Some(tx) = &this.write_tx else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let chunk = Bytes::copy_from_slice(data);
        match tx.try_send(Some(chunk.clone())) {
            Ok(()) => Poll::Ready(Ok(data.len())),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let tx = tx.clone();
                this.pending_write = Some(Box::pin(async move {
                    tx.send(Some(chunk)).await.map_err(|_| ())
                }));
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(fut) = this.pending_write.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) => this.pending_write = None,
                Poll::Ready(Err(())) => {
                    this.pending_write = None;
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(tx) = this.write_tx.take() {
            let _ = tx.try_send(None);
        }
        Poll::Ready(Ok(()))
    }
}

struct H3SplitStream {
    down: Box<dyn Stream>,
    up: H3Stream,
}

impl AsyncRead for H3SplitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3SplitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.up).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.up).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.up).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct H3UpState {
    buf: BytesMut,
    closed: bool,
    failed: Option<String>,
    writer: Option<std::task::Waker>,
}

struct H3UpShared {
    state: std::sync::Mutex<H3UpState>,
    notify: Notify,
    cap: usize,
}

impl H3UpShared {
    fn fail(&self, msg: String) {
        if let Ok(mut st) = self.state.lock() {
            st.failed.get_or_insert(msg);
            if let Some(w) = st.writer.take() {
                w.wake();
            }
        }
    }
}

async fn h3_packet_up_loop(
    shared: Arc<H3UpShared>,
    config: XhttpConfig,
    session: H3SessionHandle,
    sid: String,
    max_each: usize,
) {
    use tokio::io::AsyncWriteExt;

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
        let (lo, _) = config.sc_min_posts_interval_ms;
        if lo > 0 {
            if let Some(prev) = last {
                let due = prev + Duration::from_millis(lo);
                tokio::time::sleep_until(due.into()).await;
            }
        }
        last = Some(Instant::now());
        let req = match build_xhttp_request(
            &config,
            http::Method::POST,
            Some(&sid),
            Some(seq),
            false,
            Some(chunk.len()),
        ) {
            Ok(r) => r,
            Err(e) => {
                shared.fail(e.to_string());
                return;
            }
        };
        seq += 1;
        match session.open_request(req, false).await {
            Ok(mut stream) => {
                if let Err(e) = stream.write_all(&chunk).await {
                    shared.fail(format!("xhttp h3 upload write: {e}"));
                    return;
                }
                let _ = stream.shutdown().await;
            }
            Err(e) => {
                shared.fail(format!("xhttp h3 upload open: {e}"));
                return;
            }
        }
    }
}

struct H3PacketUpStream {
    down: Box<dyn Stream>,
    up: Arc<H3UpShared>,
}

impl Drop for H3PacketUpStream {
    fn drop(&mut self) {
        if let Ok(mut st) = self.up.state.lock() {
            st.closed = true;
        }
        self.up.notify.notify_one();
    }
}

impl AsyncRead for H3PacketUpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.down).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3PacketUpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let mut st = this
            .up
            .state
            .lock()
            .map_err(|_| io::Error::other("xhttp h3 upload poisoned"))?;
        if let Some(msg) = &st.failed {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, msg.clone())));
        }
        if st.closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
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

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Ok(mut st) = self.up.state.lock() {
            st.closed = true;
        }
        self.up.notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dialer::DirectDialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    /// Spawn a minimal loopback quiche HTTP/3 echo server on `127.0.0.1:0`.
    async fn spawn_h3_echo_server() -> SocketAddr {
        spawn_h3_echo_server_with(None, quiche::CongestionControlAlgorithm::CUBIC)
            .await
            .0
    }

    /// The echo server behind `obfs` (the server's view of salamander /
    /// Gecko), also counting the datagrams it received from distinct
    /// sources, so a test can see `udphop` change the client's port.
    async fn spawn_h3_echo_server_with(
        mut obfs: Option<Obfs>,
        _cc: quiche::CongestionControlAlgorithm,
    ) -> (SocketAddr, Arc<std::sync::Mutex<Vec<SocketAddr>>>) {
        let sources: Arc<std::sync::Mutex<Vec<SocketAddr>>> = Default::default();
        let seen = Arc::clone(&sources);
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert_pem).unwrap();
        std::fs::write(&key_path, key_pem).unwrap();

        let mut cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        cfg.load_cert_chain_from_pem_file(cert_path.to_str().unwrap())
            .unwrap();
        cfg.load_priv_key_from_pem_file(key_path.to_str().unwrap())
            .unwrap();
        cfg.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        cfg.set_max_idle_timeout(30_000);
        cfg.set_max_recv_udp_payload_size(MAX_UDP_PAYLOAD);
        cfg.set_max_send_udp_payload_size(MAX_UDP_PAYLOAD);
        cfg.set_initial_max_data(4 * 1024 * 1024);
        cfg.set_initial_max_stream_data_bidi_local(1024 * 1024);
        cfg.set_initial_max_stream_data_bidi_remote(1024 * 1024);
        cfg.set_initial_max_stream_data_uni(1024 * 1024);
        cfg.set_initial_max_streams_bidi(128);
        cfg.set_initial_max_streams_uni(16);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();

        tokio::spawn(async move {
            let _keep_dir = dir;
            let mut buf = vec![0u8; 65535];
            let mut out = vec![0u8; MAX_UDP_PAYLOAD];
            let mut body = vec![0u8; 16384];
            let mut conn: Option<quiche::Connection> = None;
            let mut h3_conn: Option<h3::Connection> = None;
            let mut peer = addr;

            loop {
                tokio::select! {
                    recv = socket.recv_from(&mut buf) => {
                        let Ok((len, from)) = recv else { break };
                        {
                            let mut seen = seen.lock().unwrap();
                            if !seen.contains(&from) {
                                seen.push(from);
                            }
                        }
                        let mut pkt: Vec<u8> = match obfs.as_mut() {
                            Some(o) => match o.decode(&buf[..len], from) {
                                Some(p) => p,
                                None => continue,
                            },
                            None => buf[..len].to_vec(),
                        };
                        let is_new_initial = conn.is_none()
                            || (from != peer
                                && quiche::Header::from_slice(
                                    &mut pkt,
                                    quiche::MAX_CONN_ID_LEN,
                                )
                                .is_ok_and(|h| h.ty == quiche::Type::Initial));
                        if is_new_initial {
                            let scid = quiche::ConnectionId::from_ref(&[0x42; quiche::MAX_CONN_ID_LEN]);
                            conn = Some(quiche::accept(&scid, None, addr, from, &mut cfg).unwrap());
                            h3_conn = None;
                        }
                        peer = from;
                        let c = conn.as_mut().unwrap();
                        let _ = c.recv(&mut pkt, quiche::RecvInfo { from, to: addr });
                    }
                    () = tokio::time::sleep(Duration::from_millis(5)) => {
                        if let Some(c) = conn.as_mut() {
                            c.on_timeout();
                        }
                    }
                }
                if let Some(c) = conn.as_mut() {
                    if h3_conn.is_none() && c.is_established() {
                        h3_conn = Some(
                            h3::Connection::with_transport(c, &h3::Config::new().unwrap()).unwrap(),
                        );
                    }
                    if let Some(h3) = h3_conn.as_mut() {
                        loop {
                            match h3.poll(c) {
                                Ok((sid, h3::Event::Headers { .. })) => {
                                    let _ = h3.send_response(
                                        c,
                                        sid,
                                        &[h3::Header::new(b":status", b"200")],
                                        false,
                                    );
                                }
                                Ok((sid, h3::Event::Data)) => {
                                    while let Ok(n) = h3.recv_body(c, sid, &mut body) {
                                        if n == 0 {
                                            break;
                                        }
                                        let _ = h3.send_body(c, sid, &body[..n], false);
                                    }
                                }
                                Ok((sid, h3::Event::Finished)) => {
                                    let _ = h3.send_body(c, sid, b"", true);
                                }
                                Err(h3::Error::Done) => break,
                                _ => {}
                            }
                        }
                    }
                    while let Ok((n, _)) = c.send(&mut out) {
                        match obfs.as_mut() {
                            Some(o) => {
                                for d in o.encode(&out[..n]).datagrams() {
                                    let _ = socket.send_to(d, peer).await;
                                }
                            }
                            None => {
                                let _ = socket.send_to(&out[..n], peer).await;
                            }
                        }
                    }
                }
            }
        });

        (addr, sources)
    }

    #[tokio::test]
    async fn xhttp_over_h3_stream_one_roundtrip() {
        let addr = spawn_h3_echo_server().await;
        let endpoint = XhttpH3Endpoint::new(
            addr.ip().to_string(),
            addr.port(),
            "localhost".into(),
            true,
            XhttpConfig {
                path: "/xhttp".into(),
                hosts: vec!["localhost".into()],
                scheme: "https".into(),
                mode: "stream-one".into(),
                h3: true,
                ..Default::default()
            },
            Arc::new(DirectDialer),
        );

        let mut stream = endpoint.open_stream().await.expect("open h3 xhttp stream");
        stream.write_all(b"hello-xhttp-h3").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"hello-xhttp-h3");
    }

    #[tokio::test]
    async fn xhttp_over_h3_reset_drops_session_and_reconnects_fast() {
        let addr = spawn_h3_echo_server().await;
        let endpoint = XhttpH3Endpoint::new(
            addr.ip().to_string(),
            addr.port(),
            "localhost".into(),
            true,
            XhttpConfig {
                path: "/xhttp".into(),
                hosts: vec!["localhost".into()],
                scheme: "https".into(),
                mode: "stream-one".into(),
                h3: true,
                ..Default::default()
            },
            Arc::new(DirectDialer),
        );

        let mut s1 = endpoint.open_stream().await.expect("first h3 stream");
        s1.write_all(b"before-reset").await.unwrap();
        s1.shutdown().await.unwrap();
        let mut r1 = Vec::new();
        s1.read_to_end(&mut r1).await.unwrap();
        assert_eq!(r1, b"before-reset");
        assert!(endpoint.session.lock().await.is_some());

        let t0 = Instant::now();
        endpoint.reset();
        assert!(endpoint.session.lock().await.is_none());
        assert_eq!(endpoint.generation.load(Ordering::SeqCst), 1);

        let mut s2 = endpoint
            .open_stream()
            .await
            .expect("second h3 stream after reset");
        s2.write_all(b"after-reset").await.unwrap();
        s2.shutdown().await.unwrap();
        let mut r2 = Vec::new();
        s2.read_to_end(&mut r2).await.unwrap();
        assert_eq!(r2, b"after-reset");
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    fn test_endpoint(addr: SocketAddr) -> XhttpH3Endpoint {
        XhttpH3Endpoint::new(
            addr.ip().to_string(),
            addr.port(),
            "localhost".into(),
            true,
            XhttpConfig {
                path: "/xhttp".into(),
                hosts: vec!["localhost".into()],
                scheme: "https".into(),
                mode: "stream-one".into(),
                h3: true,
                ..Default::default()
            },
            Arc::new(DirectDialer),
        )
    }

    async fn echo_once(endpoint: &XhttpH3Endpoint, payload: &[u8]) {
        let mut stream = tokio::time::timeout(Duration::from_secs(10), endpoint.open_stream())
            .await
            .expect("h3 handshake in time")
            .expect("h3 stream");
        stream.write_all(payload).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test]
    async fn salamander_over_xhttp_h3_loopback_roundtrip() {
        let obfs = UdpObfs {
            password: "salamander-secret".into(),
            gecko: None,
        };
        let server = Obfs::new(&obfs.to_config().unwrap());
        let (addr, _) =
            spawn_h3_echo_server_with(Some(server), quiche::CongestionControlAlgorithm::CUBIC)
                .await;
        let endpoint = test_endpoint(addr).with_obfs(Some(obfs));
        echo_once(&endpoint, b"through-salamander").await;
    }

    /// Without the server speaking salamander the handshake cannot complete:
    /// proves the client really wraps its datagrams.
    #[tokio::test]
    async fn salamander_client_is_not_plain_quic() {
        let addr = spawn_h3_echo_server().await;
        let endpoint = test_endpoint(addr).with_obfs(Some(UdpObfs {
            password: "salamander-secret".into(),
            gecko: None,
        }));
        let res = tokio::time::timeout(Duration::from_secs(12), endpoint.open_stream()).await;
        assert!(
            matches!(res, Ok(Err(_)) | Err(_)),
            "plain server must not answer"
        );
    }

    #[tokio::test]
    async fn gecko_over_xhttp_h3_loopback_roundtrip() {
        let obfs = UdpObfs {
            password: "gecko-secret".into(),
            gecko: Some((600, 1200)),
        };
        let server = Obfs::new(&obfs.to_config().unwrap());
        let (addr, _) =
            spawn_h3_echo_server_with(Some(server), quiche::CongestionControlAlgorithm::CUBIC)
                .await;
        let endpoint = test_endpoint(addr).with_obfs(Some(obfs));
        echo_once(&endpoint, b"through-gecko").await;
    }

    /// `intervalLocal`: the server sees the client from a second source port
    /// while the same QUIC connection keeps working (a NAT rebind to it).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn udphop_interval_local_changes_the_client_port() {
        let (addr, sources) =
            spawn_h3_echo_server_with(None, quiche::CongestionControlAlgorithm::CUBIC).await;
        let hop = UdpHopSettings::from_value(&serde_json::json!({
            "mode": "intervalLocal", "interval": 5
        }))
        .unwrap();
        let endpoint = test_endpoint(addr).with_udphop(Some(hop));
        echo_once(&endpoint, b"before-hop").await;
        let first = sources.lock().unwrap().len();
        assert_eq!(first, 1);
        // The interval is at least 5 s (Xray's floor); wait it out.
        tokio::time::sleep(Duration::from_millis(5600)).await;
        echo_once(&endpoint, b"after-hop").await;
        assert!(
            sources.lock().unwrap().len() >= 2,
            "server never saw a second client port: {:?}",
            sources.lock().unwrap()
        );
    }
}
