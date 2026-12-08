//! Network-change notifications for Fast Rebind.
//!
//! When the host moves to another network (Wi-Fi ↔ LTE, one Wi-Fi access
//! point to another, a new local IP or gateway) every socket opened on the
//! old network is dead: its source address is gone or its NAT mapping is.
//! Waiting for TCP keepalive or a QUIC idle timeout to notice takes 15–30 s.
//! This module tells the rest of the engine the moment the network changes,
//! so pools, QUIC/WireGuard sessions, DNS upstreams and stranded relays can
//! be dropped and redialled at once.
//!
//! # Subscribing
//!
//! [`subscribe`] returns a `tokio::sync::watch` receiver of
//! [`NetworkChange`]. Each change bumps [`NetworkChange::generation`]; a
//! subscriber that falls behind sees only the latest value (changes
//! coalesce, nothing queues up):
//!
//! ```no_run
//! # async fn demo() {
//! let mut rx = meow_common::net_change::subscribe();
//! while rx.changed().await.is_ok() {
//!     let change = *rx.borrow_and_update();
//!     // e.g. re-read the system/DHCP resolvers
//!     let _ = change.generation;
//! }
//! # }
//! ```
//!
//! # Sources
//!
//! - [`notify`] — explicit hook for embedders that get the platform's own
//!   callback (Android `ConnectivityManager.NetworkCallback`, iOS
//!   `NWPathMonitor`), exposed over the REST API as
//!   `POST /network/changed`. Fires immediately (0 ms).
//! - [`spawn_monitor`] — native OS network-change monitor:
//!   - **Linux / Android**: rtnetlink listener (link, address and route groups,
//!     IPv4 and IPv6). Event bursts are coalesced with a trailing-edge debounce
//!     ([`DEFAULT_DEBOUNCE`], capped at [`DEFAULT_MAX_DEBOUNCE`]), then a
//!     fingerprint of the network the host actually uses — main-table default
//!     routes (interface, index, gateway) and the addresses of those interfaces
//!     — is compared with the previous one. Only a different fingerprint, or a
//!     default-route interface whose link went down inside the window (a flap to
//!     another access point that restored identical addresses), counts as a
//!     change. Unrelated churn (a Docker veth, the engine's own TUN device and
//!     its policy-table or split `/1` routes) does not.
//!   - **Windows**: IP Helper API callbacks (`NotifyIpInterfaceChange` and
//!     `NotifyRouteChange2`, cancelled via `CancelMibChangeNotify2` on drop),
//!     coalesced with the same trailing-edge debounce.
//!   - **macOS**: non-blocking `PF_ROUTE` raw routing socket via Tokio's
//!     `AsyncFd`, coalesced with the same trailing-edge debounce.
//!   - Elsewhere the monitor is unsupported and [`notify`] is the only source.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::watch;

/// Quiet time after the last OS event before a burst is evaluated.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(75);
/// Longest a burst can delay evaluation, however chatty the OS is.
pub const DEFAULT_MAX_DEBOUNCE: Duration = Duration::from_millis(150);

/// Who reported the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeSource {
    /// The OS monitor ([`spawn_monitor`]).
    Os,
    /// An explicit [`notify`] (embedder callback, REST API).
    Manual,
}

/// One network change. `generation` 0 is the initial value a fresh
/// subscriber sees before any change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkChange {
    /// Strictly increasing per change.
    pub generation: u64,
    pub source: ChangeSource,
}

static GENERATION: AtomicU64 = AtomicU64::new(0);

fn bus() -> &'static watch::Sender<NetworkChange> {
    static BUS: OnceLock<watch::Sender<NetworkChange>> = OnceLock::new();
    BUS.get_or_init(|| {
        watch::Sender::new(NetworkChange {
            generation: 0,
            source: ChangeSource::Manual,
        })
    })
}

/// Subscribe to network changes. The receiver starts with the current
/// value marked as seen, so `changed().await` waits for the next change.
pub fn subscribe() -> watch::Receiver<NetworkChange> {
    bus().subscribe()
}

/// The generation of the latest change (0 = none yet).
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

/// Report a network change now: every subscriber wakes immediately. Cheap,
/// non-blocking, callable from any thread (no runtime needed). Returns the
/// new generation.
pub fn notify(source: ChangeSource) -> u64 {
    let generation = GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    bus().send_modify(|current| {
        // Concurrent notifiers may land out of order; keep the newest.
        if generation > current.generation {
            *current = NetworkChange { generation, source };
        }
    });
    tracing::debug!(generation, ?source, "network change");
    generation
}

/// Running OS monitor; dropping it stops the monitor task and closes its
/// socket.
#[derive(Debug)]
pub struct MonitorHandle {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start the OS network monitor on the current Tokio runtime with the
/// default debounce. Supported on Linux/Android (`rtnetlink`), Windows
/// (`NotifyIpInterfaceChange` / `NotifyRouteChange2`), and macOS (`PF_ROUTE`).
/// Errors with `Unsupported` on other platforms, or with the OS error when
/// registration is not permitted (e.g. an Android app sandbox) — callers then
/// rely on [`notify`].
pub fn spawn_monitor() -> std::io::Result<MonitorHandle> {
    spawn_monitor_with(DEFAULT_DEBOUNCE, DEFAULT_MAX_DEBOUNCE)
}

/// [`spawn_monitor`] with explicit debounce timings.
pub fn spawn_monitor_with(
    debounce: Duration,
    max_debounce: Duration,
) -> std::io::Result<MonitorHandle> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let monitor = linux::Monitor::open()?;
        let task = tokio::spawn(monitor.run(debounce, max_debounce));
        Ok(MonitorHandle { task })
    }
    #[cfg(target_os = "windows")]
    {
        let monitor = windows::Monitor::open()?;
        let task = tokio::spawn(monitor.run(debounce, max_debounce));
        Ok(MonitorHandle { task })
    }
    #[cfg(target_os = "macos")]
    {
        let monitor = macos::Monitor::open()?;
        let task = tokio::spawn(monitor.run(debounce, max_debounce));
        Ok(MonitorHandle { task })
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "windows",
        target_os = "macos"
    )))]
    {
        let _ = (debounce, max_debounce);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "network change monitor is not implemented on this OS; use notify()",
        ))
    }
}

/// Fingerprint of the network the host uses: what has to differ for the
/// sockets opened on the old network to be dead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fingerprint {
    /// Main-table default routes: (interface, index, gateway).
    pub defaults: std::collections::BTreeSet<(String, u32, Option<std::net::IpAddr>)>,
    /// Addresses of the default-route interfaces (IPv6 link-local excluded).
    pub addrs: std::collections::BTreeSet<(String, std::net::IpAddr)>,
}

impl Fingerprint {
    /// Interface indices carrying a default route.
    pub fn default_indices(&self) -> std::collections::BTreeSet<u32> {
        self.defaults.iter().map(|(_, idx, _)| *idx).collect()
    }
}

/// Default routes in `/proc/net/route` (main table, IPv4): `(iface, gw)`.
/// Rejects non-up and reject routes; a zero gateway means on-link.
pub fn parse_proc_route_v4(table: &str) -> Vec<(String, Option<std::net::IpAddr>)> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;
    let mut out = Vec::new();
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 {
            continue;
        }
        let (Ok(dst), Ok(gw), Ok(flags), Ok(mask)) = (
            u32::from_str_radix(f[1], 16),
            u32::from_str_radix(f[2], 16),
            u32::from_str_radix(f[3], 16),
            u32::from_str_radix(f[7], 16),
        ) else {
            continue;
        };
        if dst != 0 || mask != 0 || flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
            continue;
        }
        // The file prints the in-memory (network-order) address as a
        // host-order u32, so its native bytes are the address octets.
        let gw =
            (gw != 0).then(|| std::net::IpAddr::V4(std::net::Ipv4Addr::from(gw.to_ne_bytes())));
        out.push((f[0].to_owned(), gw));
    }
    out
}

/// Default routes in `/proc/net/ipv6_route` (main table): `(iface, gw)`.
pub fn parse_proc_route_v6(table: &str) -> Vec<(String, Option<std::net::IpAddr>)> {
    const RTF_UP: u32 = 0x1;
    const RTF_REJECT: u32 = 0x200;
    let mut out = Vec::new();
    for line in table.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(f[8], 16) else {
            continue;
        };
        let zero = "00000000000000000000000000000000";
        if f[0] != zero || f[1] != "00" || flags & RTF_UP == 0 || flags & RTF_REJECT != 0 {
            continue;
        }
        if f[9] == "lo" {
            continue;
        }
        let gw = u128::from_str_radix(f[4], 16)
            .ok()
            .filter(|g| *g != 0)
            .map(|g| std::net::IpAddr::V6(std::net::Ipv6Addr::from(g)));
        out.push((f[9].to_owned(), gw));
    }
    out
}

/// What one batch of rtnetlink messages says, beyond "something changed".
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EventSummary {
    /// Number of messages seen.
    pub messages: usize,
    /// Interfaces reported down or deleted (`RTM_NEWLINK` without
    /// `IFF_RUNNING`, `RTM_DELLINK`).
    pub link_down: std::collections::BTreeSet<u32>,
}

/// Parse one datagram of rtnetlink messages into `summary`.
pub fn parse_rtnetlink(buf: &[u8], summary: &mut EventSummary) {
    const NLMSG_HDRLEN: usize = 16;
    const RTM_NEWLINK: u16 = 16;
    const RTM_DELLINK: u16 = 17;
    const IFF_RUNNING: u32 = 0x40;
    let mut off = 0;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let ty = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            break;
        }
        summary.messages += 1;
        if ty == RTM_NEWLINK || ty == RTM_DELLINK {
            // struct ifinfomsg: family u8, pad u8, type u16, index i32,
            // flags u32, change u32.
            let body = &buf[off + NLMSG_HDRLEN..off + len];
            if body.len() >= 12 {
                let index = i32::from_ne_bytes(body[4..8].try_into().unwrap());
                let flags = u32::from_ne_bytes(body[8..12].try_into().unwrap());
                if let Ok(index) = u32::try_from(index) {
                    if ty == RTM_DELLINK || flags & IFF_RUNNING == 0 {
                        summary.link_down.insert(index);
                    }
                }
            }
        }
        off += (len + 3) & !3;
    }
}

/// Parse one buffer of BSD `PF_ROUTE` messages (`rt_msghdr` / `if_msghdr` /
/// `ifa_msghdr`) and count network-relevant events (route, address, link).
pub fn parse_bsd_route(buf: &[u8]) -> usize {
    const RTM_ADD: u8 = 0x1;
    const RTM_DELETE: u8 = 0x2;
    const RTM_CHANGE: u8 = 0x3;
    const RTM_REDIRECT: u8 = 0x6;
    const RTM_NEWADDR: u8 = 0xc;
    const RTM_DELADDR: u8 = 0xd;
    const RTM_IFINFO: u8 = 0xe;
    const RTM_IFANNOUNCE: u8 = 0x11;

    let mut off = 0usize;
    let mut relevant = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = buf[off + 3];
        if len < 4 || off.saturating_add(len) > buf.len() {
            break;
        }
        if matches!(
            ty,
            RTM_ADD
                | RTM_DELETE
                | RTM_CHANGE
                | RTM_REDIRECT
                | RTM_NEWADDR
                | RTM_DELADDR
                | RTM_IFINFO
                | RTM_IFANNOUNCE
        ) {
            relevant += 1;
        }
        off = off.saturating_add(len);
    }
    relevant
}

/// Whether a debounced burst is a real network change.
pub fn is_change(
    before: Option<&Fingerprint>,
    after: Option<&Fingerprint>,
    events: &EventSummary,
) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => {
            before != after
                || before
                    .default_indices()
                    .iter()
                    .any(|idx| events.link_down.contains(idx))
        }
        // No fingerprint (procfs unreadable): every burst counts.
        _ => events.messages > 0,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux {
    use super::{is_change, notify, parse_rtnetlink, ChangeSource, EventSummary, Fingerprint};
    use std::io;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;
    use tokio::time::Instant;

    const RTMGRP_LINK: u32 = 0x1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;

    pub(super) struct Monitor {
        fd: AsyncFd<OwnedFd>,
    }

    impl Monitor {
        pub(super) fn open() -> io::Result<Self> {
            // SAFETY: plain socket(2) call; the result is checked.
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a fresh descriptor we own.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: zeroed sockaddr_nl is valid; fields set below.
            let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = RTMGRP_LINK
                | RTMGRP_IPV4_IFADDR
                | RTMGRP_IPV4_ROUTE
                | RTMGRP_IPV6_IFADDR
                | RTMGRP_IPV6_ROUTE;
            // SAFETY: `addr` is a valid sockaddr_nl for the call's length.
            let rc = unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    std::ptr::addr_of!(addr).cast(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is an owned, open descriptor that lives exactly
            // as long as the AsyncFd wrapping it.
            let fd = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
            Ok(Self { fd })
        }

        /// Read every queued datagram into `summary`. `Ok(true)` when the
        /// kernel dropped messages (ENOBUFS): the burst is then evaluated
        /// on the fingerprint alone.
        fn drain(&self, buf: &mut [u8], summary: &mut EventSummary) -> io::Result<bool> {
            let mut overflow = false;
            loop {
                // SAFETY: `buf` is valid for `buf.len()` writable bytes.
                let n = unsafe {
                    libc::recv(
                        self.fd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    match e.raw_os_error() {
                        Some(libc::EAGAIN) => return Ok(overflow),
                        Some(libc::EINTR) => continue,
                        Some(libc::ENOBUFS) => {
                            overflow = true;
                            summary.messages += 1;
                            continue;
                        }
                        _ => return Err(e),
                    }
                }
                #[allow(clippy::cast_sign_loss, reason = "n >= 0 checked above")]
                parse_rtnetlink(&buf[..n as usize], summary);
            }
        }

        async fn wait_and_drain(
            &self,
            buf: &mut [u8],
            summary: &mut EventSummary,
        ) -> io::Result<()> {
            let mut guard = self.fd.readable().await?;
            let r = self.drain(buf, summary);
            guard.clear_ready();
            r.map(|_| ())
        }

        pub(super) async fn run(self, debounce: Duration, max_debounce: Duration) {
            let mut buf = vec![0u8; 64 * 1024];
            let mut baseline = snapshot();
            tracing::debug!(?baseline, "network monitor started");
            loop {
                let mut events = EventSummary::default();
                if let Err(e) = self.wait_and_drain(&mut buf, &mut events).await {
                    tracing::warn!("network monitor stopped: {e}");
                    return;
                }
                // Trailing-edge debounce, capped.
                let start = Instant::now();
                loop {
                    let deadline = (Instant::now() + debounce).min(start + max_debounce);
                    match tokio::time::timeout_at(
                        deadline,
                        self.wait_and_drain(&mut buf, &mut events),
                    )
                    .await
                    {
                        Ok(Ok(())) => {
                            if Instant::now() >= start + max_debounce {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!("network monitor stopped: {e}");
                            return;
                        }
                        Err(_) => break,
                    }
                }
                let current = snapshot();
                if is_change(baseline.as_ref(), current.as_ref(), &events) {
                    tracing::info!(
                        "network changed ({} rtnetlink events): defaults {:?} addrs {:?} -> defaults {:?} addrs {:?}",
                        events.messages,
                        baseline.as_ref().map(|f| &f.defaults),
                        baseline.as_ref().map(|f| &f.addrs),
                        current.as_ref().map(|f| &f.defaults),
                        current.as_ref().map(|f| &f.addrs),
                    );
                    notify(ChangeSource::Os);
                }
                baseline = current;
            }
        }
    }

    /// Current fingerprint; `None` when procfs routes cannot be read.
    pub(super) fn snapshot() -> Option<Fingerprint> {
        let v4 = std::fs::read_to_string("/proc/self/net/route").ok();
        let v6 = std::fs::read_to_string("/proc/self/net/ipv6_route").ok();
        if v4.is_none() && v6.is_none() {
            return None;
        }
        let mut fp = Fingerprint::default();
        let routes = v4
            .as_deref()
            .map(super::parse_proc_route_v4)
            .unwrap_or_default()
            .into_iter()
            .chain(
                v6.as_deref()
                    .map(super::parse_proc_route_v6)
                    .unwrap_or_default(),
            );
        for (iface, gw) in routes {
            let index = if_index(&iface);
            fp.defaults.insert((iface, index, gw));
        }
        let ifaces: std::collections::BTreeSet<&str> = fp
            .defaults
            .iter()
            .map(|(name, _, _)| name.as_str())
            .collect();
        fp.addrs = interface_addrs(&ifaces);
        Some(fp)
    }

    fn if_index(name: &str) -> u32 {
        std::ffi::CString::new(name).map_or(0, |c| {
            // SAFETY: valid NUL-terminated string.
            unsafe { libc::if_nametoindex(c.as_ptr()) }
        })
    }

    fn interface_addrs(
        ifaces: &std::collections::BTreeSet<&str>,
    ) -> std::collections::BTreeSet<(String, IpAddr)> {
        let mut out = std::collections::BTreeSet::new();
        if ifaces.is_empty() {
            return out;
        }
        let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs fills `head`; freed below.
        if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            // SAFETY: `cur` walks the list getifaddrs returned.
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }
            // SAFETY: NUL-terminated name owned by the list.
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if !ifaces.contains(name.as_ref()) {
                continue;
            }
            // SAFETY: family read from a valid sockaddr; casts follow it.
            let ip = unsafe {
                match i32::from((*ifa.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let sin = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
                        Some(IpAddr::from(
                            u32::from_be(sin.sin_addr.s_addr).to_be_bytes(),
                        ))
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*ifa.ifa_addr.cast::<libc::sockaddr_in6>();
                        Some(IpAddr::from(sin6.sin6_addr.s6_addr))
                    }
                    _ => None,
                }
            };
            let Some(ip) = ip else { continue };
            if let IpAddr::V6(v6) = ip {
                if v6.segments()[0] & 0xffc0 == 0xfe80 {
                    continue;
                }
            }
            out.insert((name.into_owned(), ip));
        }
        // SAFETY: `head` came from getifaddrs.
        unsafe { libc::freeifaddrs(head) };
        out
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use super::{notify, ChangeSource};
    use std::ffi::c_void;
    use std::io;
    use std::ptr;
    use std::time::Duration;
    use tokio::sync::mpsc;
    use tokio::time::Instant;
    use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    struct CallbackCtx {
        tx: mpsc::Sender<()>,
    }

    unsafe extern "system" fn on_ip_interface_change(
        caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_context.is_null() {
            return;
        }
        // SAFETY: `caller_context` points to a heap-allocated `CallbackCtx`
        // kept alive until `CancelMibChangeNotify2` completes in `NotifyGuard::drop`.
        let ctx = unsafe { &*caller_context.cast::<CallbackCtx>() };
        let _ = ctx.tx.try_send(());
    }

    unsafe extern "system" fn on_route_change(
        caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if caller_context.is_null() {
            return;
        }
        // SAFETY: `caller_context` points to a heap-allocated `CallbackCtx`
        // kept alive until `CancelMibChangeNotify2` completes in `NotifyGuard::drop`.
        let ctx = unsafe { &*caller_context.cast::<CallbackCtx>() };
        let _ = ctx.tx.try_send(());
    }

    struct NotifyGuard {
        iface_handle: HANDLE,
        route_handle: HANDLE,
        ctx_ptr: *mut CallbackCtx,
    }

    // SAFETY: Handles are OS notification tokens cancelled via `CancelMibChangeNotify2`;
    // `CallbackCtx` holds only `mpsc::Sender<()>` which is `Send + Sync`.
    unsafe impl Send for NotifyGuard {}

    impl Drop for NotifyGuard {
        fn drop(&mut self) {
            // Cancel both notifications FIRST; MSDN guarantees `CancelMibChangeNotify2`
            // waits for any in-flight callback to return before returning.
            if !self.iface_handle.is_null() {
                // SAFETY: valid handle returned by `NotifyIpInterfaceChange`.
                unsafe {
                    CancelMibChangeNotify2(self.iface_handle);
                }
                self.iface_handle = ptr::null_mut();
            }
            if !self.route_handle.is_null() {
                // SAFETY: valid handle returned by `NotifyRouteChange2`.
                unsafe {
                    CancelMibChangeNotify2(self.route_handle);
                }
                self.route_handle = ptr::null_mut();
            }
            if !self.ctx_ptr.is_null() {
                // SAFETY: all callbacks referencing `ctx_ptr` have been cancelled above.
                unsafe {
                    drop(Box::from_raw(self.ctx_ptr));
                }
                self.ctx_ptr = ptr::null_mut();
            }
        }
    }

    pub(super) struct Monitor {
        rx: mpsc::Receiver<()>,
        _guard: NotifyGuard,
    }

    impl Monitor {
        pub(super) fn open() -> io::Result<Self> {
            let (tx, rx) = mpsc::channel::<()>(32);
            let ctx_ptr = Box::into_raw(Box::new(CallbackCtx { tx }));
            let mut guard = NotifyGuard {
                iface_handle: ptr::null_mut(),
                route_handle: ptr::null_mut(),
                ctx_ptr,
            };

            // SAFETY: valid callback and heap-allocated `ctx_ptr`; `guard`
            // cancels handles before freeing `ctx_ptr` even on early error.
            let rc_iface = unsafe {
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(on_ip_interface_change),
                    ctx_ptr.cast::<c_void>(),
                    false,
                    &raw mut guard.iface_handle,
                )
            };
            // SAFETY: same as above.
            let rc_route = unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(on_route_change),
                    ctx_ptr.cast::<c_void>(),
                    false,
                    &raw mut guard.route_handle,
                )
            };

            if rc_iface != NO_ERROR && rc_route != NO_ERROR {
                return Err(io::Error::from_raw_os_error(rc_iface as i32));
            }
            if rc_iface != NO_ERROR {
                tracing::warn!(
                    rc_iface,
                    "NotifyIpInterfaceChange failed; relying on route notifications"
                );
            }
            if rc_route != NO_ERROR {
                tracing::warn!(
                    rc_route,
                    "NotifyRouteChange2 failed; relying on interface notifications"
                );
            }

            Ok(Self { rx, _guard: guard })
        }

        pub(super) async fn run(mut self, debounce: Duration, max_debounce: Duration) {
            tracing::debug!("Windows IP Helper network monitor started");
            while self.rx.recv().await.is_some() {
                let mut count = 1usize;
                let start = Instant::now();
                loop {
                    let deadline = (Instant::now() + debounce).min(start + max_debounce);
                    match tokio::time::timeout_at(deadline, self.rx.recv()).await {
                        Ok(Some(())) => {
                            count += 1;
                            if Instant::now() >= start + max_debounce {
                                break;
                            }
                        }
                        Ok(None) => return,
                        Err(_) => break,
                    }
                }
                tracing::info!("network changed ({count} Windows IP Helper events)");
                notify(ChangeSource::Os);
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{notify, parse_bsd_route, ChangeSource};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;
    use tokio::time::Instant;

    pub(super) struct Monitor {
        fd: AsyncFd<OwnedFd>,
    }

    impl Monitor {
        pub(super) fn open() -> io::Result<Self> {
            // SAFETY: plain socket(2) call; the result is checked.
            let raw = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `raw` is a fresh descriptor we own.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: valid fcntl calls on our owned descriptor.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            if fd_flags >= 0 {
                let _ = unsafe {
                    libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC)
                };
            }
            // SAFETY: `fd` is an owned, open non-blocking descriptor that lives
            // as long as the AsyncFd wrapping it.
            let fd = unsafe { AsyncFd::register(fd) }.map_err(io::Error::from)?;
            Ok(Self { fd })
        }

        fn drain(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut relevant = 0usize;
            loop {
                // SAFETY: `buf` is valid for `buf.len()` writable bytes.
                let n = unsafe {
                    libc::read(
                        self.fd.get_ref().as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let e = io::Error::last_os_error();
                    match e.raw_os_error() {
                        Some(libc::EAGAIN) => return Ok(relevant),
                        Some(libc::EINTR) => continue,
                        Some(libc::ENOBUFS) => {
                            relevant += 1;
                            continue;
                        }
                        _ => return Err(e),
                    }
                }
                if n == 0 {
                    return Ok(relevant);
                }
                #[allow(clippy::cast_sign_loss, reason = "n > 0 checked above")]
                {
                    relevant += parse_bsd_route(&buf[..n as usize]);
                }
            }
        }

        async fn wait_and_drain(&self, buf: &mut [u8]) -> io::Result<usize> {
            let mut guard = self.fd.readable().await?;
            let r = self.drain(buf);
            guard.clear_ready();
            r
        }

        pub(super) async fn run(self, debounce: Duration, max_debounce: Duration) {
            let mut buf = vec![0u8; 64 * 1024];
            tracing::debug!("macOS PF_ROUTE network monitor started");
            loop {
                let mut count = match self.wait_and_drain(&mut buf).await {
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!("macOS network monitor stopped: {e}");
                        return;
                    }
                };
                if count == 0 {
                    continue;
                }
                let start = Instant::now();
                loop {
                    let deadline = (Instant::now() + debounce).min(start + max_debounce);
                    match tokio::time::timeout_at(deadline, self.wait_and_drain(&mut buf)).await {
                        Ok(Ok(n)) => {
                            count += n;
                            if Instant::now() >= start + max_debounce {
                                break;
                            }
                        }
                        Ok(Err(e)) => {
                            tracing::warn!("macOS network monitor stopped: {e}");
                            return;
                        }
                        Err(_) => break,
                    }
                }
                tracing::info!("network changed ({count} PF_ROUTE events)");
                notify(ChangeSource::Os);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn proc_route_v4_finds_defaults_only() {
        let table =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0\n\
eth9\t00000000\t00000000\t0200\t0\t0\t0\t00000000\t0\t0\t0\n";
        let got = parse_proc_route_v4(table);
        let expect_gw = IpAddr::from(0x0101_A8C0u32.to_ne_bytes());
        assert_eq!(got, vec![("wlan0".to_owned(), Some(expect_gw))]);
    }

    #[test]
    fn proc_route_v6_skips_lo_and_reject() {
        let table = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 rmnet0\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n\
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 rmnet0\n";
        let got = parse_proc_route_v6(table);
        assert_eq!(
            got,
            vec![("rmnet0".to_owned(), Some("fe80::1".parse().unwrap()))]
        );
    }

    fn nlmsg(ty: u16, index: i32, flags: u32) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&32u32.to_ne_bytes());
        m.extend_from_slice(&ty.to_ne_bytes());
        m.extend_from_slice(&[0; 10]);
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&index.to_ne_bytes());
        m.extend_from_slice(&flags.to_ne_bytes());
        m.extend_from_slice(&0u32.to_ne_bytes());
        m
    }

    #[test]
    fn rtnetlink_link_down_is_tracked() {
        let mut buf = nlmsg(16, 3, 0x41); // up + running
        buf.extend(nlmsg(16, 4, 0x1)); // up, not running
        buf.extend(nlmsg(17, 5, 0x41)); // deleted
        let mut s = EventSummary::default();
        parse_rtnetlink(&buf, &mut s);
        assert_eq!(s.messages, 3);
        assert_eq!(s.link_down.into_iter().collect::<Vec<_>>(), vec![4, 5]);
        // Truncated tail is ignored, not panicked on.
        let mut s = EventSummary::default();
        parse_rtnetlink(&nlmsg(20, 1, 0)[..20], &mut s);
        assert_eq!(s.messages, 0);
    }

    fn fp(default: (&str, u32), addr: &str) -> Fingerprint {
        let mut f = Fingerprint::default();
        f.defaults.insert((default.0.to_owned(), default.1, None));
        f.addrs
            .insert((default.0.to_owned(), addr.parse().unwrap()));
        f
    }

    #[test]
    fn change_rules() {
        let wifi = fp(("wlan0", 3), "192.168.1.10");
        let lte = fp(("rmnet0", 7), "10.20.30.40");
        let quiet = EventSummary {
            messages: 4,
            ..EventSummary::default()
        };
        // Unrelated churn (docker veth): same fingerprint, no flap.
        assert!(!is_change(Some(&wifi), Some(&wifi.clone()), &quiet));
        // Wi-Fi -> LTE.
        assert!(is_change(Some(&wifi), Some(&lte), &quiet));
        // New DHCP address on the same interface.
        assert!(is_change(
            Some(&wifi),
            Some(&fp(("wlan0", 3), "192.168.1.11")),
            &quiet
        ));
        // AP flap restoring identical addresses inside the window.
        let mut flap = quiet.clone();
        flap.link_down.insert(3);
        assert!(is_change(Some(&wifi), Some(&wifi.clone()), &flap));
        // A down event of a non-default interface (veth) is not a change.
        let mut veth = quiet.clone();
        veth.link_down.insert(42);
        assert!(!is_change(Some(&wifi), Some(&wifi.clone()), &veth));
        // Without procfs every burst counts.
        assert!(is_change(None, None, &quiet));
    }

    #[tokio::test]
    async fn notify_wakes_subscribers_immediately() {
        let mut rx = subscribe();
        let before = generation();
        let g = notify(ChangeSource::Manual);
        assert!(g > before);
        tokio::time::timeout(std::time::Duration::from_millis(50), rx.changed())
            .await
            .expect("woken at once")
            .unwrap();
        let seen = *rx.borrow_and_update();
        assert!(seen.generation >= g);
        assert_eq!(seen.source, ChangeSource::Manual);
    }

    /// Real interface/IP switches, inside a throwaway network namespace
    /// only (never the host's): run the test binary as
    /// `CRUST_NETNS_TEST=1 unshare -rn <test-bin> --ignored net_change`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs a private network namespace (unshare -rn) and CRUST_NETNS_TEST=1"]
    async fn monitor_detects_network_switch_in_netns() {
        use std::time::{Duration, Instant};
        assert_eq!(
            std::env::var("CRUST_NETNS_TEST").as_deref(),
            Ok("1"),
            "refusing to touch interfaces outside a test namespace"
        );
        fn ip(args: &str) {
            let ok = std::process::Command::new("ip")
                .args(args.split_whitespace())
                .status()
                .expect("ip")
                .success();
            assert!(ok, "ip {args}");
        }
        // "Wi-Fi" d0 carries the default route; "LTE" d1 is up, unused.
        ip("link add d0 type dummy");
        ip("link set d0 up");
        ip("addr add 10.1.0.2/24 dev d0");
        ip("route add default via 10.1.0.1 dev d0");
        ip("link add d1 type dummy");
        ip("link set d1 up");
        ip("addr add 10.2.0.2/24 dev d1");

        let _monitor = spawn_monitor().expect("monitor");
        let mut rx = subscribe();
        tokio::time::sleep(Duration::from_millis(50)).await;

        async fn expect_change(rx: &mut watch::Receiver<NetworkChange>, what: &str) -> Duration {
            let t = Instant::now();
            tokio::time::timeout(Duration::from_secs(1), rx.changed())
                .await
                .unwrap_or_else(|_| panic!("{what}: no change within 1 s"))
                .unwrap();
            assert_eq!(rx.borrow_and_update().source, ChangeSource::Os, "{what}");
            t.elapsed()
        }
        async fn expect_quiet(rx: &mut watch::Receiver<NetworkChange>, what: &str) {
            let r = tokio::time::timeout(Duration::from_millis(400), rx.changed()).await;
            assert!(r.is_err(), "{what}: spurious change");
        }

        // Unrelated churn: a new interface with an address, no default.
        ip("link add veth9 type dummy");
        ip("link set veth9 up");
        ip("addr add 172.30.0.1/16 dev veth9");
        ip("link set veth9 down");
        expect_quiet(&mut rx, "unrelated interface").await;

        // Wi-Fi -> LTE: default route moves to d1.
        ip("route replace default via 10.2.0.1 dev d1");
        let wifi_to_lte = expect_change(&mut rx, "wifi->lte").await;

        // New IP on the default interface (DHCP renumbering).
        ip("addr add 10.2.0.3/24 dev d1");
        let renumber = expect_change(&mut rx, "new address").await;

        // Access-point flap that restores identical addresses and routes
        // inside the debounce window.
        ip("link set d1 down");
        ip("link set d1 up");
        ip("route add default via 10.2.0.1 dev d1");
        let flap = expect_change(&mut rx, "link flap").await;

        // LTE -> Wi-Fi.
        ip("route replace default via 10.1.0.1 dev d0");
        let lte_to_wifi = expect_change(&mut rx, "lte->wifi").await;
        expect_quiet(&mut rx, "settled").await;
        eprintln!(
            "detection latency: wifi->lte {wifi_to_lte:?}, renumber {renumber:?}, \
             flap {flap:?}, lte->wifi {lte_to_wifi:?}"
        );
    }

    #[test]
    fn bsd_route_parser_counts_relevant_messages() {
        fn bsd_msg(ty: u8, len: u16) -> Vec<u8> {
            let mut b = vec![0u8; len as usize];
            b[..2].copy_from_slice(&len.to_ne_bytes());
            b[2] = 5;
            b[3] = ty;
            b
        }

        assert_eq!(parse_bsd_route(&bsd_msg(0x4, 16)), 0); // RTM_GET ignored
        assert_eq!(parse_bsd_route(&[4, 0]), 0); // truncated
        let mut batch = bsd_msg(0x1, 24); // RTM_ADD
        batch.extend_from_slice(&bsd_msg(0x4, 16)); // RTM_GET (ignored)
        batch.extend_from_slice(&bsd_msg(0xc, 20)); // RTM_NEWADDR
        batch.extend_from_slice(&bsd_msg(0xe, 20)); // RTM_IFINFO
        assert_eq!(parse_bsd_route(&batch), 3);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn monitor_starts_and_stops_cleanly() {
        let handle = spawn_monitor().expect("rtnetlink socket");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        drop(handle);
    }
}
