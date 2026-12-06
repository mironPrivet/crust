//! Static TCP/UDP port-forwarding listener (`tunnels:` config section).
//!
//! Forwards connections arriving at a local bind address to a fixed target
//! `host:port`, optionally pinned to a named proxy/group via `special_route`
//! (or routed through the normal rule engine when no proxy is specified).

use meow_common::metadata::Metadata;
use meow_common::{ConnType, Network};
use meow_tunnel::tcp::route_inbound_tcp;
use meow_tunnel::{MatchedRule, ResolvedTarget, Tunnel, TunnelInner, UsingProxy};
use smol_str::SmolStr;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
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
}

impl TunnelForwardListener {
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
    pub async fn run_tcp(self, listener: TcpListener, tunnel: Tunnel) {
        let in_port = listener.local_addr().map_or(self.address.port(), |a| a.port());
        let spec = Arc::new(self);
        loop {
            let (mut stream, src_addr) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("tunnel '{}' TCP accept error: {e}", spec.name);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let tunnel = tunnel.clone();
            let spec = Arc::clone(&spec);
            tokio::spawn(async move {
                let metadata = spec.build_metadata(Network::Tcp, src_addr, in_port);
                let inner = tunnel.inner();
                route_inbound_tcp(inner, &mut stream, metadata, &[]).await;
            });
        }
    }

    /// Run the UDP port-forwarding receive loop on an already-bound socket.
    pub async fn run_udp(self, socket: UdpSocket, tunnel: Tunnel) {
        let in_port = socket.local_addr().map_or(self.address.port(), |a| a.port());
        let socket = Arc::new(socket);
        let spec = Arc::new(self);
        let inner = Arc::clone(tunnel.inner());
        let mut sessions: HashMap<SocketAddr, UdpTunnelSession> = HashMap::new();
        let mut buf = vec![0u8; 65535];

        loop {
            let (n, client) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    warn!("tunnel '{}' UDP recv error: {e}", spec.name);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let payload = buf[..n].to_vec();

            // Reclaim dead sessions opportunistically.
            if let Some(sess) = sessions.get(&client) {
                if sess.dead.load(Ordering::Relaxed) {
                    sessions.remove(&client);
                } else if sess.tx.try_send(payload).is_ok() {
                    continue;
                } else {
                    debug!("tunnel '{}' UDP queue full for {client}; dropping datagram", spec.name);
                    continue;
                }
            }

            if sessions.len() >= UDP_MAX_SESSIONS {
                sessions.retain(|_, s| !s.dead.load(Ordering::Relaxed));
                if sessions.len() >= UDP_MAX_SESSIONS {
                    if let Some(oldest) = sessions.keys().next().copied() {
                        if let Some(old) = sessions.remove(&oldest) {
                            old.task.abort();
                        }
                    }
                }
            }

            let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
            if tx.try_send(payload).is_err() {
                continue;
            }
            let dead = Arc::new(AtomicBool::new(false));
            let metadata = spec.build_metadata(Network::Udp, client, in_port);
            let task = tokio::spawn(run_udp_session(
                Arc::clone(&inner),
                Arc::clone(&socket),
                client,
                metadata,
                rx,
                Arc::clone(&dead),
            ))
            .abort_handle();

            sessions.insert(client, UdpTunnelSession { tx, dead, task });
        }
    }
}

struct UdpTunnelSession {
    tx: mpsc::Sender<Vec<u8>>,
    dead: Arc<AtomicBool>,
    task: tokio::task::AbortHandle,
}

impl Drop for UdpTunnelSession {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn run_udp_session(
    inner: Arc<TunnelInner>,
    socket: Arc<UdpSocket>,
    client: SocketAddr,
    mut metadata: Metadata,
    mut rx: mpsc::Receiver<Vec<u8>>,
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
        debug!("tunnel UDP: no matching rule for {}", metadata.remote_address());
        return;
    };

    let Some(dst_ip) = metadata.dst_ip else {
        debug!("tunnel UDP: dst_ip not resolved for {}", metadata.remote_address());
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

    let conn: Arc<dyn meow_common::ProxyPacketConn> = match inner.dial_udp(proxy.as_ref(), &metadata).await {
        Ok(c) => Arc::from(c),
        Err(e) => {
            debug!("tunnel UDP dial_udp via {} failed: {e}", proxy.name());
            return;
        }
    };

    let mut flush = inner.udp_flush_watch();
    let mut recv_buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            () = flush.flushed() => break,
            pkt = tokio::time::timeout(UDP_IDLE_TIMEOUT, rx.recv()) => {
                match pkt {
                    Ok(Some(data)) => {
                        if let Err(e) = conn.write_packet(&data, &dst_addr).await {
                            debug!("tunnel UDP write_packet error: {e}");
                            break;
                        }
                    }
                    _ => break,
                }
            }
            res = conn.read_packet(&mut recv_buf) => {
                match res {
                    Ok((n, _from)) => {
                        if let Err(e) = socket.send_to(&recv_buf[..n], client).await {
                            debug!("tunnel UDP send_to client {client} error: {e}");
                            break;
                        }
                    }
                    Err(e) => {
                        debug!("tunnel UDP read_packet error: {e}");
                        break;
                    }
                }
            }
        }
    }
}
