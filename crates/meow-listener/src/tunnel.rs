//! Static TCP/UDP port-forwarding listener (`tunnels:` config section).
//!
//! Forwards connections arriving at a local bind address to a fixed target
//! `host:port`, optionally pinned to a named proxy/group via `special_route`
//! (or routed through the normal rule engine when no proxy is specified).

use crate::{monotonic_ms, AbortOnDrop};
use meow_common::atomic::AtomicU;
use meow_common::metadata::Metadata;
use meow_common::{ConnType, LanAcl, Network, TcpKeepaliveConfig};
use meow_tunnel::tcp::route_inbound_tcp;
use meow_tunnel::{MatchedRule, ResolvedTarget, Tunnel, TunnelInner, UsingProxy};
use smallvec::SmallVec;
use smol_str::SmolStr;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tokio::time::{sleep_until, Instant};
use tracing::{debug, error, info, warn};

/// Default cap on in-flight TCP connections (matches `MixedListener`). `0` = unlimited.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const UDP_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const UDP_SESSION_QUEUE: usize = 64;
const UDP_MAX_SESSIONS: usize = 512;

/// Resolved specification for a single `tunnels:` entry.
#[derive(Debug, Clone)]
pub struct TunnelForwardListener {
    pub tcp: bool,
    pub udp: bool,
    pub address: SocketAddr,
    pub target_host: String,
    pub target_ip: Option<IpAddr>,
    pub target_port: u16,
    pub proxy: Option<String>,
    pub name: String,
    pub max_connections: usize,
    pub tcp_keepalive: TcpKeepaliveConfig,
    pub lan_acl: Option<Arc<LanAcl>>,
    pub udp_timeout: Duration,
}

impl TunnelForwardListener {
    /// Construct a new tunnel forwarder with default limits, keepalive, and UDP timeout.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors the resolved `tunnels:` config entry fields"
    )]
    pub fn new(
        tcp: bool,
        udp: bool,
        address: SocketAddr,
        target_host: String,
        target_ip: Option<IpAddr>,
        target_port: u16,
        proxy: Option<String>,
        name: String,
    ) -> Self {
        Self {
            tcp,
            udp,
            address,
            target_host,
            target_ip,
            target_port,
            proxy,
            name,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            lan_acl: None,
            udp_timeout: UDP_IDLE_TIMEOUT,
        }
    }

    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    pub fn with_lan_acl(mut self, acl: Arc<LanAcl>) -> Self {
        self.lan_acl = Some(acl);
        self
    }

    pub fn with_udp_timeout(mut self, timeout: Duration) -> Self {
        self.udp_timeout = timeout;
        self
    }

    fn build_metadata(&self, network: Network, src: SocketAddr, in_port: u16) -> Metadata {
        let mut metadata = Metadata {
            network,
            conn_type: ConnType::Tunnel,
            src_ip: Some(src.ip()),
            src_port: src.port(),
            dst_ip: self.target_ip,
            dst_port: self.target_port,
            host: if self.target_ip.is_some() {
                SmolStr::default()
            } else {
                Metadata::lower_host(&self.target_host)
            },
            in_name: self.name.as_str().into(),
            in_port,
            dscp: Some(0),
            ..Default::default()
        };
        if let Some(proxy) = &self.proxy {
            metadata.set_special_route(Some(proxy), None);
        }
        metadata
    }

    /// Run the TCP port-forwarding accept loop on an already-bound listener.
    ///
    /// Supervises all spawned connection tasks in a `JoinSet` so cancelling or
    /// dropping this future aborts every live relay cleanly with zero leaks.
    pub async fn run_tcp(self, listener: TcpListener, tunnel: Tunnel) {
        let in_port = listener
            .local_addr()
            .map_or(self.address.port(), |a| a.port());
        let conn_limit: Option<Arc<Semaphore>> =
            (self.max_connections > 0).then(|| Arc::new(Semaphore::new(self.max_connections)));
        let spec = Arc::new(self);
        let mut conns = tokio::task::JoinSet::new();
        let mut warned_saturated = false;
        let mut accept_backoff = meow_common::ErrorBackoff::new();

        loop {
            while let Some(res) = conns.try_join_next() {
                if let Err(e) = res {
                    if e.is_panic() {
                        error!("tunnel '{}' TCP connection task panicked: {e}", spec.name);
                    }
                }
            }

            let permit = if let Some(sem) = &conn_limit {
                let sem = Arc::clone(sem);
                if sem.available_permits() == 0 && !warned_saturated {
                    warn!(
                        "tunnel '{}' TCP saturated at {} concurrent connections; new clients will queue",
                        spec.name, spec.max_connections
                    );
                    warned_saturated = true;
                }
                let acquire = sem.acquire_owned();
                tokio::pin!(acquire);
                loop {
                    tokio::select! {
                        reaped = conns.join_next(), if !conns.is_empty() => {
                            if let Some(Err(e)) = reaped {
                                if e.is_panic() {
                                    error!("tunnel '{}' TCP connection task panicked: {e}", spec.name);
                                }
                            }
                        }
                        res = &mut acquire => {
                            match res {
                                Ok(p) => {
                                    if warned_saturated {
                                        debug!("tunnel '{}' TCP has free capacity again", spec.name);
                                        warned_saturated = false;
                                    }
                                    break Some(p);
                                }
                                Err(_) => return,
                            }
                        }
                    }
                }
            } else {
                None
            };

            let accepted = loop {
                tokio::select! {
                    reaped = conns.join_next(), if !conns.is_empty() => {
                        if let Some(Err(e)) = reaped {
                            if e.is_panic() {
                                error!("tunnel '{}' TCP connection task panicked: {e}", spec.name);
                            }
                        }
                    }
                    res = listener.accept() => break res,
                }
            };
            let (mut stream, src_addr) = match accepted {
                Ok(v) => {
                    accept_backoff.succeeded();
                    v
                }
                Err(e) => {
                    drop(permit);
                    if accept_backoff.failed(&e).await {
                        error!("tunnel '{}' TCP accept error: {e}", spec.name);
                    } else {
                        debug!("tunnel '{}' TCP accept error: {e}", spec.name);
                    }
                    continue;
                }
            };

            if let Some(acl) = &spec.lan_acl {
                if !acl.allows(src_addr.ip()) {
                    debug!(
                        "tunnel '{}' TCP dropped {src_addr}: outside lan-allowed-ips",
                        spec.name
                    );
                    continue;
                }
            }

            crate::tcp_posture::apply(&stream, spec.tcp_keepalive, &spec.name);
            let tunnel = tunnel.clone();
            let spec = Arc::clone(&spec);
            conns.spawn(async move {
                let metadata = spec.build_metadata(Network::Tcp, src_addr, in_port);
                let inner = tunnel.inner();
                route_inbound_tcp(inner, &mut stream, metadata, &[]).await;
                drop(permit);
            });
        }
    }

    /// Run the UDP port-forwarding receive loop on an already-bound socket.
    pub async fn run_udp(self, socket: UdpSocket, tunnel: Tunnel) {
        let in_port = socket
            .local_addr()
            .map_or(self.address.port(), |a| a.port());
        let socket = Arc::new(socket);
        let udp_timeout = self.udp_timeout;
        let max_sessions = if self.max_connections > 0 {
            self.max_connections.min(UDP_MAX_SESSIONS)
        } else {
            UDP_MAX_SESSIONS
        };
        let spec = Arc::new(self);
        let inner = Arc::clone(tunnel.inner());
        let mut sessions: HashMap<SocketAddr, UdpTunnelSession> = HashMap::new();
        let mut buf = vec![0u8; 65535];
        let mut recv_backoff = meow_common::ErrorBackoff::new();
        let mut sweeper = tokio::time::interval(UDP_SWEEP_INTERVAL);
        sweeper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                r = socket.recv_from(&mut buf) => {
                    let (n, client) = match r {
                        Ok(v) => {
                            recv_backoff.succeeded();
                            v
                        }
                        Err(e) => {
                            if recv_backoff.failed(&e).await {
                                warn!("tunnel '{}' UDP recv error: {e}", spec.name);
                            } else {
                                debug!("tunnel '{}' UDP recv error: {e}", spec.name);
                            }
                            continue;
                        }
                    };

                    if let Some(acl) = &spec.lan_acl {
                        if !acl.allows(client.ip()) {
                            debug!(
                                "tunnel '{}' UDP dropped {client}: outside lan-allowed-ips",
                                spec.name
                            );
                            continue;
                        }
                    }

                    let payload = &buf[..n];

                    // Deliver to existing live session without heap allocation on full queue.
                    if let Some(sess) = sessions.get(&client) {
                        if sess.dead.load(Ordering::Relaxed) {
                            sessions.remove(&client);
                        } else if sess.tx.capacity() == 0 {
                            debug!(
                                "tunnel '{}' UDP queue full for {client}; dropping datagram",
                                spec.name
                            );
                            continue;
                        } else {
                            match sess.tx.try_send(SmallVec::from_slice(payload)) {
                                Ok(()) => {
                                    sess.last_activity_ms.store(
                                        monotonic_ms() as meow_common::atomic::Uint,
                                        Ordering::Relaxed,
                                    );
                                    continue;
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    debug!(
                                        "tunnel '{}' UDP queue full for {client}; dropping datagram",
                                        spec.name
                                    );
                                    continue;
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    sessions.remove(&client);
                                }
                            }
                        }
                    }

                    if sessions.len() >= max_sessions {
                        evict_for_admission(&mut sessions, max_sessions);
                    }

                    let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
                    if tx.try_send(SmallVec::from_slice(payload)).is_err() {
                        continue;
                    }
                    let last_activity_ms = Arc::new(AtomicU::new(
                        monotonic_ms() as meow_common::atomic::Uint,
                    ));
                    let dead = Arc::new(AtomicBool::new(false));
                    let metadata = spec.build_metadata(Network::Udp, client, in_port);
                    let task = AbortOnDrop(
                        tokio::spawn(run_udp_session(
                            Arc::clone(&inner),
                            Arc::clone(&socket),
                            client,
                            metadata,
                            udp_timeout,
                            rx,
                            Arc::clone(&last_activity_ms),
                            Arc::clone(&dead),
                        ))
                        .abort_handle(),
                    );

                    sessions.insert(
                        client,
                        UdpTunnelSession {
                            tx,
                            last_activity_ms,
                            dead,
                            _task: task,
                        },
                    );
                }
                _ = sweeper.tick() => {
                    let idle_ms = udp_timeout.as_millis() as u64;
                    sessions.retain(|_, s| {
                        if s.dead.load(Ordering::Relaxed) {
                            return false;
                        }
                        let now = monotonic_ms() as meow_common::atomic::Uint;
                        let last = s.last_activity_ms.load(Ordering::Relaxed);
                        #[allow(
                            clippy::useless_conversion,
                            reason = "identity on 64-bit; u32→u64 widening on mips32"
                        )]
                        let elapsed = u64::from(now.wrapping_sub(last));
                        elapsed < idle_ms
                    });
                }
            }
        }
    }
}

struct UdpTunnelSession {
    tx: mpsc::Sender<SmallVec<[u8; 1500]>>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
    _task: AbortOnDrop,
}

/// Reclaim dead sessions first; if still at `max_sessions`, evict the
/// least-recently-active session (LRU) instead of an arbitrary map bucket.
fn evict_for_admission(sessions: &mut HashMap<SocketAddr, UdpTunnelSession>, max_sessions: usize) {
    sessions.retain(|_, s| !s.dead.load(Ordering::Relaxed));
    if sessions.len() >= max_sessions {
        if let Some(oldest) = sessions
            .iter()
            .min_by_key(|(_, s)| s.last_activity_ms.load(Ordering::Relaxed))
            .map(|(k, _)| *k)
        {
            sessions.remove(&oldest);
        }
    }
}

fn next_deadline(udp_timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(udp_timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(86400 * 30))
}

#[allow(
    clippy::too_many_arguments,
    reason = "session state moved into the spawned UDP forwarding task"
)]
async fn run_udp_session(
    inner: Arc<TunnelInner>,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    mut metadata: Metadata,
    udp_timeout: Duration,
    mut rx: mpsc::Receiver<SmallVec<[u8; 1500]>>,
    last_activity_ms: Arc<AtomicU>,
    dead: Arc<AtomicBool>,
) {
    struct DeadOnExit(Arc<AtomicBool>);
    impl Drop for DeadOnExit {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let _guard = DeadOnExit(dead);

    if matches!(
        inner.pre_handle_metadata(&mut metadata),
        meow_tunnel::PreHandleVerdict::Drop
    ) {
        return;
    }
    inner.pre_resolve(&mut metadata).await;
    let probed = inner.resolve_udp_dst(&mut metadata).await;
    let resolved = match probed {
        Some(target) => Some(target),
        None => inner.resolve_proxy_flow(&mut metadata).await,
    };
    let Some(ResolvedTarget {
        adapter: proxy,
        rule_name,
        rule_payload,
        route: _route,
    }) = resolved
    else {
        debug!(
            "tunnel UDP: no matching rule for {}",
            metadata.remote_address()
        );
        return;
    };

    let Some(dst_ip) = metadata.dst_ip else {
        debug!(
            "tunnel UDP: dst_ip not resolved for {}",
            metadata.remote_address()
        );
        return;
    };
    let dst_addr = SocketAddr::new(dst_ip, metadata.dst_port);

    info!(
        "UDP {} --> {} match {} using {}",
        client,
        metadata.remote_address(),
        MatchedRule::new(&rule_name, &rule_payload, proxy.name()),
        UsingProxy::new(proxy.as_ref(), &metadata)
    );

    // Subscribe to flush before dial so a flush landing mid-dial still ends
    // the session.
    let mut flush = inner.udp_flush_watch();
    let conn: Arc<dyn meow_common::ProxyPacketConn> = match inner
        .dial_udp_tracked(proxy.as_ref(), &metadata, &rule_name, &rule_payload)
        .await
    {
        Ok(c) => Arc::from(c),
        Err(e) => {
            debug!("tunnel UDP dial_udp via {} failed: {e}", proxy.name());
            return;
        }
    };
    drop(_route);

    // Dedicated reply reader task (cancel-safe `#514` pattern for stream-framed
    // UDP transports like UoT/XUDP/SS); guarded by `AbortOnDrop` so aborting
    // this session never leaks the reader task.
    let mut reply_task = tokio::spawn({
        let conn = Arc::clone(&conn);
        let socket = Arc::clone(&socket);
        let last_activity_ms = Arc::clone(&last_activity_ms);
        async move {
            let mut recv_buf = vec![0u8; 65535];
            loop {
                match conn.read_packet(&mut recv_buf).await {
                    Ok((n, _from)) => {
                        if let Err(e) = socket.send_to(&recv_buf[..n], client).await {
                            debug!("tunnel UDP send_to client {client} error: {e}");
                            return;
                        }
                        last_activity_ms.store(
                            monotonic_ms() as meow_common::atomic::Uint,
                            Ordering::Relaxed,
                        );
                    }
                    Err(e) => {
                        debug!("tunnel UDP read_packet error: {e}");
                        return;
                    }
                }
            }
        }
    });
    let _reply_guard = AbortOnDrop(reply_task.abort_handle());

    let idle = sleep_until(next_deadline(udp_timeout));
    tokio::pin!(idle);

    loop {
        tokio::select! {
            () = &mut idle => break,
            () = flush.flushed() => break,
            _ = &mut reply_task => break,
            pkt = rx.recv() => {
                match pkt {
                    Some(data) => {
                        let write_res = tokio::select! {
                            () = &mut idle => break,
                            () = flush.flushed() => break,
                            _ = &mut reply_task => break,
                            r = conn.write_packet(&data, &dst_addr) => r,
                        };
                        match write_res {
                            Ok(_) => {
                                last_activity_ms.store(
                                    monotonic_ms() as meow_common::atomic::Uint,
                                    Ordering::Relaxed,
                                );
                                idle.as_mut().reset(next_deadline(udp_timeout));
                            }
                            Err(e) => {
                                debug!("tunnel UDP write_packet error: {e}");
                                break;
                            }
                        }
                    }
                    None => break,
                }
            }
        }
    }

    reply_task.abort();
    let _ = conn.close();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    fn test_tunnel() -> Tunnel {
        let resolver = Arc::new(meow_dns::Resolver::new(
            vec![],
            vec![],
            meow_common::DnsMode::Normal,
            meow_trie::DomainTrie::new(),
            false,
            true,
        ));
        Tunnel::new(resolver)
    }

    #[tokio::test]
    async fn evict_for_admission_prefers_dead_then_lru() {
        let mut sessions = HashMap::new();
        let make_session = |ts: meow_common::atomic::Uint, dead: bool| {
            let (tx, _rx) = mpsc::channel(1);
            let task = AbortOnDrop(
                tokio::spawn(async {
                    std::future::pending::<()>().await;
                })
                .abort_handle(),
            );
            UdpTunnelSession {
                tx,
                last_activity_ms: Arc::new(AtomicU::new(ts)),
                dead: Arc::new(AtomicBool::new(dead)),
                _task: task,
            }
        };

        let a: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:1002".parse().unwrap();
        let c: SocketAddr = "127.0.0.1:1003".parse().unwrap();
        sessions.insert(a, make_session(300, false));
        sessions.insert(b, make_session(100, false)); // oldest live (LRU)
        sessions.insert(c, make_session(200, false));

        evict_for_admission(&mut sessions, 3);
        assert_eq!(sessions.len(), 2);
        assert!(!sessions.contains_key(&b), "LRU session b must be evicted");
        assert!(sessions.contains_key(&a));
        assert!(sessions.contains_key(&c));

        // Dead entry is reclaimed first even if its timestamp is newer.
        let d: SocketAddr = "127.0.0.1:1004".parse().unwrap();
        sessions.insert(d, make_session(999, true));
        evict_for_admission(&mut sessions, 3);
        assert_eq!(sessions.len(), 2);
        assert!(
            !sessions.contains_key(&d),
            "dead session d must be reclaimed"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnel_tcp_enforces_lan_acl_and_aborts_cleanly() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = listener.local_addr().unwrap();

        // Deny loopback via lan_acl: connection must be dropped immediately.
        let acl = Arc::new(LanAcl::new(vec![], vec!["127.0.0.0/8".parse().unwrap()]));
        let spec = TunnelForwardListener::new(
            true,
            false,
            bound,
            "127.0.0.1".into(),
            Some("127.0.0.1".parse().unwrap()),
            9,
            None,
            "acl-test".into(),
        )
        .with_max_connections(4)
        .with_lan_acl(acl);

        let server = tokio::spawn(spec.run_tcp(listener, test_tunnel()));

        let mut client = TcpStream::connect(bound).await.unwrap();
        let mut buf = [0u8; 8];
        let res = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("denied client should be closed promptly");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected EOF/reset for ACL-denied client, got {res:?}"
        );

        server.abort();
        let _ = server.await;
    }
}
