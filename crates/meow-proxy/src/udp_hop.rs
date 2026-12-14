//! Xray `finalmask.udp[type=udphop]` for the quiche transports.
//!
//! What each mode does here (client side):
//!
//! | mode | behaviour |
//! |---|---|
//! | `intervalLocal` | every interval a fresh local UDP socket is bound and used for sends; the previous one is still read until the next hop. quiche keeps seeing one path (the original local address), the server sees a NAT rebind |
//! | `intervalRemote` | every interval the destination IP/port is re-picked from `remoteIPs` / `remotePorts` (the server must redirect that range, nftables/iptables, as for hysteria2 `ports`); replies from any of them are mapped back to the dialled address |
//! | `perConnRemote` | the same pick, made once when the connection is dialled |
//!
//! Scheduling ([`Schedule`]) is pure: the caller passes `now` and a random
//! source, so tests drive it with a fake clock. [`HopSocket`] owns the sockets.
//!
//! hysteria2's mihomo `ports` / `hop-interval` keep their own implementation
//! (`hysteria2::obfs::HopState`); when they are set they win over a udphop
//! remote mode, and a udphop `intervalLocal` still composes with them.

use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use xcommon::finalmask::params::UdpHopSettings;

/// What one hop changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rotation {
    /// Bind a new local socket.
    pub local: bool,
    /// The remote address changed to this one.
    pub remote: Option<SocketAddr>,
}

/// The pure part of a hop: when to hop and where to.
#[derive(Debug, Clone)]
pub struct Schedule {
    settings: UdpHopSettings,
    canonical: SocketAddr,
    remote: SocketAddr,
    next: Option<Instant>,
}

impl Schedule {
    /// `canonical` is the dialled server address. `rng` yields random `u64`s.
    /// `perConnRemote` (and the first pick of `intervalRemote`) is made here.
    pub fn new(
        settings: UdpHopSettings,
        canonical: SocketAddr,
        now: Instant,
        rng: &mut impl FnMut() -> u64,
    ) -> Self {
        let mut s = Self {
            settings,
            canonical,
            remote: canonical,
            next: None,
        };
        if s.settings.rewrites_remote() {
            s.remote = s.pick_remote(rng);
        }
        if s.interval_driven() {
            s.next = Some(now + s.interval(rng));
        }
        s
    }

    fn interval_driven(&self) -> bool {
        self.settings.local || self.settings.remote
    }

    fn interval(&self, rng: &mut impl FnMut() -> u64) -> Duration {
        Duration::from_secs(self.settings.next_interval_secs(rng()))
    }

    fn pick_remote(&self, rng: &mut impl FnMut() -> u64) -> SocketAddr {
        let mut to = self.canonical;
        if let Some(port) = self.settings.pick_port(rng()) {
            to.set_port(port);
        }
        let select = rng();
        let host = (u128::from(rng()) << 64) | u128::from(rng());
        if let Some(ip) = self.settings.pick_ip(select, host) {
            // A v6 pick cannot be reached over a v4 socket and vice versa.
            if ip.is_ipv4() == self.canonical.is_ipv4() {
                to.set_ip(ip);
            }
        }
        to
    }

    /// The address to send to now.
    pub fn remote(&self) -> SocketAddr {
        self.remote
    }

    /// When the next hop is due (`None` for `perConnRemote` only).
    pub fn deadline(&self) -> Option<Instant> {
        self.next
    }

    pub fn is_due(&self, now: Instant) -> bool {
        self.next.is_some_and(|at| now >= at)
    }

    /// Hops if due, scheduling the next one.
    pub fn rotate(
        &mut self,
        now: Instant,
        rng: &mut impl FnMut() -> u64,
    ) -> Option<Rotation> {
        if !self.is_due(now) {
            return None;
        }
        let mut out = Rotation {
            local: self.settings.local,
            remote: None,
        };
        if self.settings.remote {
            self.remote = self.pick_remote(rng);
            out.remote = Some(self.remote);
        }
        self.next = Some(now + self.interval(rng));
        Some(out)
    }

    /// Maps a reply's source back to the dialled address when it came from the
    /// hop set, so quiche keeps one peer.
    pub fn normalize_source(&self, from: SocketAddr) -> SocketAddr {
        if !self.settings.rewrites_remote() {
            return from;
        }
        let ports = &self.settings.remote_ports;
        let port_ok = from.port() == self.canonical.port()
            || (!ports.is_empty() && ports.contains(from.port()));
        let ip_ok = from.ip() == self.canonical.ip()
            || self.settings.remote_ips.iter().any(|n| n.contains(&from.ip()));
        if port_ok && ip_ok {
            self.canonical
        } else {
            from
        }
    }
}

/// The driver's raw UDP socket: a plain socket, or one that hops.
pub struct HopSocket {
    cur: UdpSocket,
    prev: Option<UdpSocket>,
    hop: Option<Schedule>,
}

impl HopSocket {
    /// A plain socket (no hopping).
    pub fn plain(socket: UdpSocket) -> Self {
        Self {
            cur: socket,
            prev: None,
            hop: None,
        }
    }

    /// A socket that follows `settings` towards `canonical`.
    pub fn hopping(socket: UdpSocket, settings: UdpHopSettings, canonical: SocketAddr) -> Self {
        let hop = Schedule::new(settings, canonical, Instant::now(), &mut rand::random::<u64>);
        Self {
            cur: socket,
            prev: None,
            hop: Some(hop),
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.cur.local_addr()
    }

    /// When the driver should wake to hop.
    pub fn hop_deadline(&self) -> Option<tokio::time::Instant> {
        self.hop
            .as_ref()
            .and_then(Schedule::deadline)
            .map(tokio::time::Instant::from_std)
    }

    fn map_source(&self, from: SocketAddr) -> SocketAddr {
        self.hop.as_ref().map_or(from, |h| h.normalize_source(from))
    }

    pub async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            match &self.prev {
                None => {
                    let (n, from) = self.cur.recv_from(buf).await?;
                    return Ok((n, self.map_source(from)));
                }
                Some(prev) => {
                    // One buffer, two sockets: whichever is readable first.
                    tokio::select! {
                        r = self.cur.readable() => r?,
                        r = prev.readable() => r?,
                    }
                    if let Some(got) = self.try_recv_from(buf)? {
                        return Ok(got);
                    }
                }
            }
        }
    }

    pub fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        for socket in std::iter::once(&self.cur).chain(self.prev.as_ref()) {
            match socket.try_recv_from(buf) {
                Ok((n, from)) => return Ok(Some((n, self.map_source(from)))),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    pub async fn send_to(&mut self, buf: &[u8], dest: SocketAddr) -> io::Result<usize> {
        let dest = match &self.hop {
            Some(h) if h.settings.rewrites_remote() => {
                let mut to = h.remote();
                // The caller may already have retargeted the port (mihomo
                // `ports`); only an unchanged destination follows the hop.
                if dest != h.canonical {
                    to = dest;
                }
                to
            }
            _ => dest,
        };
        self.cur.send_to(buf, dest).await
    }

    /// Hops if due. Call after every wakeup; cheap when not due.
    pub async fn rotate_if_due(&mut self) {
        let Some(hop) = self.hop.as_mut() else {
            return;
        };
        let Some(rotation) = hop.rotate(Instant::now(), &mut rand::random::<u64>) else {
            return;
        };
        if rotation.local {
            let peer = hop.canonical.ip();
            match meow_common::bind_udp_for_peer(peer).await {
                Ok(fresh) => {
                    meow_common::enlarge_udp_recv_buffer(&fresh);
                    self.prev = Some(std::mem::replace(&mut self.cur, fresh));
                }
                Err(e) => tracing::warn!("udphop: could not bind a new local socket: {e}"),
            }
        }
    }
}
