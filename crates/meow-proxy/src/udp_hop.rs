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
    pub fn rotate(&mut self, now: Instant, rng: &mut impl FnMut() -> u64) -> Option<Rotation> {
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
            || self
                .settings
                .remote_ips
                .iter()
                .any(|n| n.contains(&from.ip()));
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
        let hop = Schedule::new(
            settings,
            canonical,
            Instant::now(),
            &mut rand::random::<u64>,
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[allow(
        clippy::needless_pass_by_value,
        reason = "test helper takes the json! literal"
    )]
    fn settings(v: serde_json::Value) -> UdpHopSettings {
        UdpHopSettings::from_value(&v).unwrap()
    }

    /// A scripted RNG: yields `values` in order, then 0.
    fn script(values: &[u64]) -> impl FnMut() -> u64 + '_ {
        let mut it = values.iter().copied();
        move || it.next().unwrap_or(0)
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn interval_is_drawn_from_the_range_and_gates_rotation() {
        let t0 = Instant::now();
        let cfg = settings(json!({"mode": "intervalLocal", "interval": "5-10"}));
        // First interval: 5 + 3 % 6 = 8 s.
        let mut rng = script(&[3, 9]);
        let mut hop = Schedule::new(cfg, addr("203.0.113.1:443"), t0, &mut rng);
        assert_eq!(hop.deadline(), Some(t0 + Duration::from_secs(8)));
        assert!(!hop.is_due(t0 + Duration::from_millis(7_999)));
        assert!(hop.rotate(t0 + Duration::from_secs(7), &mut rng).is_none());
        // Due: rotates the local socket only, next draw 5 + 9 % 6 = 8.
        let now = t0 + Duration::from_secs(8);
        let r = hop.rotate(now, &mut script(&[9])).expect("due");
        assert_eq!(
            r,
            Rotation {
                local: true,
                remote: None
            }
        );
        assert_eq!(hop.deadline(), Some(now + Duration::from_secs(8)));
        assert_eq!(hop.remote(), addr("203.0.113.1:443"));
    }

    #[test]
    fn interval_remote_picks_ports_in_list_order() {
        let t0 = Instant::now();
        let cfg = settings(json!({
            "mode": "intervalRemote", "interval": 5, "remotePorts": "20000-20002,443"
        }));
        // PortList::ports() is [20000, 20001, 20002, 443]; draws pick 2 then 3.
        let mut hop = Schedule::new(
            cfg,
            addr("203.0.113.1:8443"),
            t0,
            &mut script(&[2, 0, 0, 0, 0]),
        );
        assert_eq!(hop.remote(), addr("203.0.113.1:20002"));
        let now = t0 + Duration::from_secs(5);
        let r = hop.rotate(now, &mut script(&[3, 0, 0, 0, 0])).unwrap();
        assert!(!r.local);
        assert_eq!(r.remote, Some(addr("203.0.113.1:443")));
        assert_eq!(hop.remote().port(), 443);
    }

    #[test]
    fn per_conn_remote_picks_once_and_never_rotates() {
        let t0 = Instant::now();
        let cfg = settings(json!({
            "mode": "perConnRemote", "remotePorts": "30000-30009"
        }));
        let mut hop = Schedule::new(cfg, addr("203.0.113.1:443"), t0, &mut script(&[4]));
        assert_eq!(hop.remote(), addr("203.0.113.1:30004"));
        assert_eq!(hop.deadline(), None);
        assert!(hop
            .rotate(t0 + Duration::from_secs(3600), &mut script(&[7]))
            .is_none());
        assert_eq!(hop.remote().port(), 30004);
    }

    #[test]
    fn remote_ips_pick_inside_the_prefix_and_keep_the_family() {
        let t0 = Instant::now();
        let cfg = settings(json!({
            "mode": "perConnRemote", "remoteIPs": ["198.51.100.0/24", "2001:db8::/32"]
        }));
        // select 0 -> the /24; host bits from the last draw (0x2a).
        let hop = Schedule::new(
            cfg.clone(),
            addr("203.0.113.1:443"),
            t0,
            &mut script(&[0, 0, 0, 0x2a]),
        );
        assert_eq!(hop.remote(), addr("198.51.100.42:443"));
        // select 1 -> the v6 prefix, unusable over a v4 socket: dialled IP stays.
        let hop = Schedule::new(cfg, addr("203.0.113.1:443"), t0, &mut script(&[0, 1, 0, 1]));
        assert_eq!(hop.remote().ip(), addr("203.0.113.1:1").ip());
    }

    #[test]
    fn replies_from_the_hop_set_map_back_to_the_dialled_address() {
        let t0 = Instant::now();
        let canonical = addr("203.0.113.1:443");
        let cfg = settings(json!({
            "mode": "intervalRemote", "interval": 5, "remotePorts": "20000-20010"
        }));
        let hop = Schedule::new(cfg, canonical, t0, &mut script(&[0]));
        assert_eq!(hop.normalize_source(addr("203.0.113.1:20005")), canonical);
        assert_eq!(hop.normalize_source(addr("203.0.113.1:443")), canonical);
        // Another host, or a port outside the set, is passed through.
        assert_eq!(
            hop.normalize_source(addr("198.51.100.9:20005")),
            addr("198.51.100.9:20005")
        );
        assert_eq!(
            hop.normalize_source(addr("203.0.113.1:9999")),
            addr("203.0.113.1:9999")
        );
        // intervalLocal never rewrites sources.
        let local = Schedule::new(
            settings(json!({"mode": "intervalLocal", "interval": 5})),
            canonical,
            t0,
            &mut script(&[0]),
        );
        assert_eq!(
            local.normalize_source(addr("203.0.113.1:20005")),
            addr("203.0.113.1:20005")
        );
    }

    #[test]
    fn interval_below_five_seconds_is_rejected() {
        let e = UdpHopSettings::from_value(&json!({"mode": "intervalLocal", "interval": 4}));
        assert!(e.unwrap_err().contains("at least 5"));
        let e = UdpHopSettings::from_value(&json!({"mode": "bogus", "interval": 5}));
        assert!(e.is_err());
    }
}
