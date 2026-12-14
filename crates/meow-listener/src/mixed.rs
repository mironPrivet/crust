use crate::http_proxy;
use crate::sniffer::SnifferRuntime;
use crate::socks5;
use meow_common::{AuthConfig, Credentials, InboundRouteOverride, LanAcl, TcpKeepaliveConfig};
use meow_tunnel::Tunnel;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};

/// Default cap on in-flight inbound connections per listener.
/// `0` explicitly disables the cap. Set a positive value (via the
/// `max-connections` config key, top-level or per-listener) to back-pressure
/// the TCP listen queue and bound RSS under burst load: each live
/// VLESS+WS+TLS+ECH tunnel costs ~90 KB of userland memory, so a cap of 256
/// holds RSS to ~50 MB on top of an ~18 MB idle baseline.
pub const DEFAULT_MAX_CONNECTIONS: usize = 256;

#[cfg(test)]
type AcceptedSocketInspector = Arc<dyn Fn(&tokio::net::TcpStream) + Send + Sync>;

/// Which protocols a [`MixedListener`] accepts (mihomo's `type: mixed`,
/// `http` and `socks` listeners share the accept loop, not the dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenerProtocols {
    /// SOCKS4/4a, SOCKS5 and HTTP, told apart by the first byte.
    #[default]
    Mixed,
    /// HTTP proxy only: every connection is an HTTP request, a SOCKS
    /// greeting is garbage and gets the HTTP parser's silence.
    Http,
    /// SOCKS4/4a and SOCKS5 only: any other first byte closes the socket.
    Socks,
}

pub struct MixedListener {
    protocols: ListenerProtocols,
    tunnel: Tunnel,
    listen_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    auth: Option<Arc<AuthConfig>>,
    /// `listeners[].users` was given: the listener owns its credential
    /// store, so the global `authentication:` store, `skip-auth-prefixes`
    /// and `lan-allowed-ips` do not apply (upstream only applies those to
    /// listeners on the default store).
    own_auth_store: bool,
    max_connections: usize,
    /// Keepalive knobs applied to every accepted socket (see
    /// [`crate::tcp_posture`]); `enabled: false` writes no keepalive
    /// sockopts. `TCP_NODELAY` is unconditional.
    tcp_keepalive: TcpKeepaliveConfig,
    /// `lan-allowed-ips`/`lan-disallowed-ips` — the shared inbound ACL
    /// checked against the remote IP right after `accept` (upstream's
    /// `ipfilter` gate). `None` = no ACL configured (e.g. tests that
    /// build the listener directly).
    lan_acl: Option<Arc<LanAcl>>,
    /// `listeners[].proxy`/`rule` — the named-listener route override
    /// stamped onto every flow's `Metadata` (upstream `BaseOption`
    /// Additions). `None` = plain routing.
    route_override: Option<InboundRouteOverride>,
    /// `listeners[].routing-mark` — carried to the SOCKS5 UDP-associate
    /// relay socket this listener binds per association (the TCP listen
    /// socket itself is marked by the caller at bind; accepted sockets
    /// inherit it, the separately bound UDP relay does not). Linux only.
    routing_mark: Option<u32>,
    /// Unit-test observer invoked after accept-time socket posture is
    /// applied and before the stream moves into its protocol task.
    #[cfg(test)]
    accepted_socket_inspector: Option<AcceptedSocketInspector>,
}

impl MixedListener {
    pub fn new(tunnel: Tunnel, listen_addr: SocketAddr, name: String) -> Self {
        Self {
            protocols: ListenerProtocols::Mixed,
            tunnel,
            listen_addr,
            sniffer: None,
            name,
            auth: None,
            own_auth_store: false,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            tcp_keepalive: TcpKeepaliveConfig::default(),
            lan_acl: None,
            route_override: None,
            routing_mark: None,
            #[cfg(test)]
            accepted_socket_inspector: None,
        }
    }

    #[cfg(test)]
    fn with_accepted_socket_inspector(mut self, inspector: AcceptedSocketInspector) -> Self {
        self.accepted_socket_inspector = Some(inspector);
        self
    }

    /// Restrict the listener to one protocol family (`type: http` /
    /// `type: socks`); the default accepts all of them.
    pub fn with_protocols(mut self, protocols: ListenerProtocols) -> Self {
        self.protocols = protocols;
        self
    }

    /// Override the cap on in-flight inbound connections (default
    /// [`DEFAULT_MAX_CONNECTIONS`]). `0` disables the cap.
    pub fn with_max_connections(mut self, max: usize) -> Self {
        self.max_connections = max;
        self
    }

    /// Override the TCP keepalive posture applied to every accepted socket
    /// (default [`TcpKeepaliveConfig::default`]). `enabled: false` performs
    /// no keepalive `setsockopt` at all.
    pub fn with_tcp_keepalive(mut self, cfg: TcpKeepaliveConfig) -> Self {
        self.tcp_keepalive = cfg;
        self
    }

    pub fn with_sniffer(mut self, sniffer: Arc<SnifferRuntime>) -> Self {
        if sniffer.is_enabled() {
            self.sniffer = Some(sniffer);
        }
        self
    }

    pub fn with_auth(mut self, auth: Arc<AuthConfig>) -> Self {
        if self.own_auth_store {
            return self;
        }
        if !auth.credentials.is_empty() {
            self.auth = Some(auth);
        }
        self
    }

    /// Install the named listener's own `users:` store (upstream
    /// `AuthUsers.GetAuthStore`). `None` keeps the default (global
    /// `authentication:`) store; `Some(empty)` (`users: []`) turns
    /// authentication off for this listener; a non-empty store REPLACES the
    /// global one and exempts the listener from `skip-auth-prefixes` and the
    /// LAN ACL, exactly like upstream. Order-independent w.r.t.
    /// [`Self::with_auth`].
    pub fn with_users(mut self, users: Option<Arc<Credentials>>) -> Self {
        if let Some(creds) = users {
            self.own_auth_store = true;
            self.auth = if creds.is_empty() {
                None
            } else {
                Some(Arc::new(AuthConfig::new(creds, Vec::new())))
            };
        }
        self
    }

    /// Install the shared LAN CIDR ACL (top-level
    /// `lan-allowed-ips`/`lan-disallowed-ips`). Deliberately independent
    /// of [`Self::with_auth`]: the check runs whether or not the global
    /// credential store holds any credentials.
    pub fn with_lan_acl(mut self, acl: Arc<LanAcl>) -> Self {
        self.lan_acl = Some(acl);
        self
    }

    /// Install the named listener's `proxy:`/`rule:` route override —
    /// stamped onto every accepted flow's `Metadata` before routing.
    pub fn with_route_override(mut self, ov: Option<InboundRouteOverride>) -> Self {
        self.route_override = ov;
        self
    }

    /// `listeners[].routing-mark` for the UDP-associate relay socket —
    /// the only socket this listener binds itself (the caller marks the
    /// TCP listen socket). Linux only; `None` writes no sockopt.
    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    pub async fn run(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = TcpListener::bind(self.listen_addr).await?;
        self.run_on(listener).await
    }

    /// Serve on an already-bound socket. Lets the caller bind first (e.g. to
    /// resolve a `port: 0` ephemeral listener to its OS-assigned port before
    /// the API snapshot is taken) and hand the socket over.
    pub async fn run_on(
        &self,
        listener: TcpListener,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bound_addr = listener.local_addr().unwrap_or(self.listen_addr);
        if self.max_connections == 0 {
            info!(
                "Mixed listener '{}' on {} (max_connections=unlimited)",
                self.name, bound_addr
            );
        } else {
            info!(
                "Mixed listener '{}' on {} (max_connections={})",
                self.name, bound_addr, self.max_connections
            );
        }

        // Bound the number of in-flight connection-handler tasks so RSS stays
        // capped under burst load. The semaphore is None when max=0
        // (cap disabled).
        let conn_limit: Option<Arc<Semaphore>> = if self.max_connections > 0 {
            Some(Arc::new(Semaphore::new(self.max_connections)))
        } else {
            None
        };
        // Supervise every connection task in a `JoinSet`: dropping or
        // aborting `run_on` (shutdown / hot-reload) aborts all in-flight
        // HTTP/SOCKS5/UDP-associate tasks with zero leaked Tokio tasks.
        let mut conns = tokio::task::JoinSet::new();
        // mihomo serves SOCKS5 UDP ASSOCIATE on the listener's own port
        // (`socks.NewUDP` next to the TCP listener), so the associate reply
        // carries `BND.PORT` = the listener port. A UDP socket that cannot
        // take that port falls back to one socket per association.
        let udp_hub = if matches!(self.protocols, ListenerProtocols::Http) {
            None
        } else {
            match crate::socks5_udp::UdpHub::bind(bound_addr, self.routing_mark).await {
                Ok(hub) => {
                    conns.spawn(Arc::clone(&hub).run());
                    Some(hub)
                }
                Err(e) => {
                    warn!(
                        "Mixed listener '{}': UDP bind on {bound_addr} failed ({e}); \
                         UDP ASSOCIATE falls back to per-association ports",
                        self.name
                    );
                    None
                }
            }
        };
        let mut warned_saturated = false;
        // A persistent accept failure (fd exhaustion) must not spin the loop
        // or flood the log; a transient one must not be delayed meaningfully.
        let mut accept_backoff = meow_common::ErrorBackoff::new();

        loop {
            // Drain any finished connection tasks before acquiring a slot so
            // join handles never accumulate under high churn.
            while let Some(res) = conns.try_join_next() {
                if let Err(e) = res {
                    if e.is_panic() {
                        error!(
                            "Mixed listener '{}' connection task panicked: {e}",
                            self.name
                        );
                    }
                }
            }

            // Acquire a slot before accepting — back-pressures the TCP listen
            // queue when the cap is reached rather than spawning unbounded
            // tasks and bloating RSS.
            let permit = if let Some(sem) = &conn_limit {
                let sem = Arc::clone(sem);
                if sem.available_permits() == 0 && !warned_saturated {
                    warn!(
                        "Mixed listener '{}' saturated at {} concurrent connections; new clients will queue",
                        self.name, self.max_connections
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
                                    error!("Mixed listener '{}' connection task panicked: {e}", self.name);
                                }
                            }
                        }
                        res = &mut acquire => {
                            match res {
                                Ok(p) => {
                                    if warned_saturated {
                                        debug!("Mixed listener '{}' has free capacity again", self.name);
                                        warned_saturated = false;
                                    }
                                    break Some(p);
                                }
                                Err(_) => return Ok(()), // semaphore closed → shutdown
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
                                error!("Mixed listener '{}' connection task panicked: {e}", self.name);
                            }
                        }
                    }
                    res = listener.accept() => break res,
                }
            };
            let (stream, src_addr) = match accepted {
                Ok(v) => {
                    accept_backoff.succeeded();
                    v
                }
                Err(e) => {
                    drop(permit);
                    // Loud only when the backoff engaged — per-connection
                    // errors (a reset embryo, a pending network error) are
                    // queue progress and stay at debug!.
                    if accept_backoff.failed(&e).await {
                        error!("Mixed listener '{}' accept error: {}", self.name, e);
                    } else {
                        debug!("Mixed listener '{}' accept error: {}", self.name, e);
                    }
                    continue;
                }
            };

            // `lan-allowed-ips`/`lan-disallowed-ips` (upstream
            // `IsRemoteAddrDisAllowed`): the ACL runs inside the accept
            // loop — before keepalive, sniffing, auth, protocol peek and
            // the spawn — and only against the real remote IP. A denied
            // peer gets no protocol response; the socket and permit drop
            // with the iteration.
            if let Some(acl) = self.lan_acl.as_ref().filter(|_| !self.own_auth_store) {
                if !acl.allows(src_addr.ip()) {
                    debug!(
                        "Mixed listener '{}' dropped {src_addr}: outside lan-allowed-ips",
                        self.name
                    );
                    continue;
                }
            }

            // Earliest point in the accepted socket's life: posture must be
            // set before protocol peek/handshake/relay so nodelay covers the
            // first bytes and a dead peer is reaped even mid-handshake.
            crate::tcp_posture::apply(&stream, self.tcp_keepalive, &self.name);
            #[cfg(test)]
            if let Some(inspector) = &self.accepted_socket_inspector {
                inspector(&stream);
            }

            let tunnel = self.tunnel.clone();
            let sniffer = self.sniffer.clone();
            let name = self.name.clone();
            let port = bound_addr.port();
            let auth = self.auth.clone();
            let route_override = self.route_override.clone();
            let routing_mark = self.routing_mark;
            let protocols = self.protocols;
            let udp_hub = udp_hub.clone();
            conns.spawn(async move {
                handle_connection(
                    protocols,
                    tunnel,
                    stream,
                    src_addr,
                    sniffer,
                    name,
                    port,
                    auth,
                    route_override,
                    routing_mark,
                    udp_hub,
                )
                .await;
                drop(permit);
            });
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_connection(
    protocols: ListenerProtocols,
    tunnel: Tunnel,
    stream: tokio::net::TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<Arc<SnifferRuntime>>,
    name: String,
    port: u16,
    auth: Option<Arc<AuthConfig>>,
    route_override: Option<InboundRouteOverride>,
    routing_mark: Option<u32>,
    udp_hub: Option<Arc<crate::socks5_udp::UdpHub>>,
) {
    // Peek the first byte to determine protocol
    let mut peek = [0u8; 1];
    match tokio::time::timeout(crate::DEFAULT_HANDSHAKE_TIMEOUT, stream.peek(&mut peek)).await {
        Err(_) => {
            debug!("Protocol detection timed out for {src_addr}");
            return;
        }
        Ok(Ok(0)) => return,
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            debug!("Peek error: {}", e);
            return;
        }
    }

    let (socks, http) = match protocols {
        ListenerProtocols::Mixed => (true, true),
        ListenerProtocols::Http => (false, true),
        ListenerProtocols::Socks => (true, false),
    };
    if !http && !matches!(peek[0], 0x04 | 0x05) {
        // mihomo's `type: socks` closes on any other first byte.
        socks5::close_like_go(&stream);
        return;
    }
    if socks && peek[0] == 0x04 {
        // SOCKS4 / SOCKS4a (upstream mixed `socks4.Version` arm)
        socks5::handle_socks4(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            route_override.as_ref(),
        )
        .await;
    } else if socks && peek[0] == 0x05 {
        // SOCKS5
        socks5::handle_socks5_with_hub(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            route_override.as_ref(),
            routing_mark,
            udp_hub.as_ref(),
        )
        .await;
    } else {
        // HTTP proxy
        http_proxy::handle_http(
            &tunnel,
            stream,
            src_addr,
            sniffer.as_deref(),
            auth.as_deref(),
            &name,
            port,
            route_override.as_ref(),
        )
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn accepted_socket_has_tcp_nodelay_enabled() {
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = socket.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
        let inspector: AcceptedSocketInspector = Arc::new(move |stream| {
            if let Some(tx) = tx.lock().unwrap().take() {
                let _ = tx.send(stream.nodelay().unwrap_or(false));
            }
        });
        let listener = MixedListener::new(test_tunnel(), bound, "nodelay-test".into())
            .with_accepted_socket_inspector(inspector);
        let server = tokio::spawn(async move {
            let _ = listener.run_on(socket).await;
        });

        let client = TcpStream::connect(bound).await.unwrap();
        let nodelay = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("mixed listener did not accept the probe connection")
            .expect("accept observer channel closed");
        assert!(
            nodelay,
            "mixed listener accepted socket must carry TCP_NODELAY"
        );

        drop(client);
        server.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborting_listener_cancels_in_flight_connections() {
        use tokio::io::AsyncReadExt;

        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bound = socket.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let accepted_tx = Arc::new(std::sync::Mutex::new(Some(accepted_tx)));
        let inspector: AcceptedSocketInspector = Arc::new(move |_| {
            if let Some(tx) = accepted_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        });
        let listener = MixedListener::new(test_tunnel(), bound, "shutdown-test".into())
            .with_accepted_socket_inspector(inspector);
        let server = tokio::spawn(async move {
            let _ = listener.run_on(socket).await;
        });

        // Connect and stay silent (parked in handshake peek).
        let mut client = TcpStream::connect(bound).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), accepted_rx)
            .await
            .expect("listener did not accept connection")
            .unwrap();

        // Abort the listener; its JoinSet must immediately abort the in-flight
        // connection task, closing the peer socket.
        server.abort();
        let _ = server.await;

        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("in-flight connection was not closed after listener abort");
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "expected EOF or reset after listener abort, got {res:?}"
        );
    }
}
