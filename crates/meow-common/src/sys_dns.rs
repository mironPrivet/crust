//! OS-level DNS server discovery for `system` and `dhcp://<iface>` upstreams
//!.
//!
//! - [`discover_system_dns`]: reads the OS system resolvers:
//!   - Linux: `/etc/resolv.conf`, falling through to
//!     `/run/systemd/resolve/resolv.conf` when `/etc/resolv.conf` only lists
//!     the `systemd-resolved` stub (`127.0.0.53` / `127.0.0.54`) or is missing.
//!   - macOS: `scutil --dns` primary (non-scoped) resolvers, with
//!     `/etc/resolv.conf` fallback.
//!   - Windows: IP Helper `GetAdaptersAddresses` (`FirstDnsServerAddress` on
//!     active non-loopback adapters).
//! - [`discover_interface_dns`]: reads per-interface DNS servers for
//!   `dhcp://<iface>` (plus `dhcp://system` / `dhcp://auto` resolved via the
//!   default route):
//!   - Linux: `systemd-networkd` lease files, NetworkManager lease/state files,
//!     `dhclient` lease files, `resolvconf` interface files, `resolvectl dns`,
//!     and a live RFC 2131 §4.4.3 DHCPv4 `DHCPINFORM` probe as fallback.
//!   - macOS: `scutil --dns` filtered by interface name.
//!   - Windows: `GetAdaptersAddresses` filtered by `FriendlyName` or
//!     `AdapterName`.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// Default timeout for a live DHCPv4 `DHCPINFORM` probe.
pub const DHCP_INFORM_TIMEOUT: Duration = Duration::from_millis(1500);

/// DHCPv4 magic cookie (RFC 2131 §3).
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

/// Well-known fallback resolvers used when OS discovery returns nothing.
pub fn fallback_public_dns() -> Vec<SocketAddr> {
    vec![
        SocketAddr::from(([1, 1, 1, 1], 53)),
        SocketAddr::from(([8, 8, 8, 8], 53)),
    ]
}

/// Discover the OS's configured system DNS servers (port 53).
///
/// Returns an empty `Vec` if no servers could be determined from the OS;
/// callers that want a guaranteed non-empty list can fall back to
/// [`fallback_public_dns`].
pub async fn discover_system_dns() -> Vec<SocketAddr> {
    #[cfg(target_os = "macos")]
    {
        let servers = discover_macos_dns(None).await;
        if !servers.is_empty() {
            return servers;
        }
        return read_resolv_conf_file("/etc/resolv.conf").await;
    }

    #[cfg(target_os = "windows")]
    {
        return tokio::task::spawn_blocking(|| discover_windows_dns(None))
            .await
            .unwrap_or_default();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let resolv = read_resolv_conf_file("/etc/resolv.conf").await;
        #[cfg(target_os = "linux")]
        {
            if resolv.is_empty() || is_only_systemd_stub(&resolv) {
                let upstream = read_resolv_conf_file("/run/systemd/resolve/resolv.conf").await;
                if !upstream.is_empty() {
                    return upstream;
                }
            }
        }
        resolv
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        Vec::new()
    }
}

/// Discover DNS servers associated with a specific network interface
/// (`dhcp://<iface>`).
///
/// Special interface names `"system"` and `"auto"` (mihomo parity) resolve to
/// the current default-route interface when available, falling back to
/// [`discover_system_dns`].
pub async fn discover_interface_dns(iface: &str) -> Vec<SocketAddr> {
    let iface = iface.trim();
    if iface.is_empty() {
        return Vec::new();
    }

    let resolved_iface =
        if iface.eq_ignore_ascii_case("system") || iface.eq_ignore_ascii_case("auto") {
            match default_route_interface().await {
                Some(name) => name,
                None => return discover_system_dns().await,
            }
        } else {
            iface.to_string()
        };

    #[cfg(target_os = "macos")]
    {
        return discover_macos_dns(Some(&resolved_iface)).await;
    }

    #[cfg(target_os = "windows")]
    {
        let name = resolved_iface;
        return tokio::task::spawn_blocking(move || discover_windows_dns(Some(&name)))
            .await
            .unwrap_or_default();
    }

    #[cfg(target_os = "linux")]
    {
        discover_linux_interface_dns(&resolved_iface).await
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = resolved_iface;
        Vec::new()
    }
}

/// Resolve the interface name for `dhcp://<iface>`, expanding `"system"` /
/// `"auto"` to the current default-route interface when possible.
pub async fn resolve_dhcp_interface_name(iface: &str) -> Option<String> {
    let iface = iface.trim();
    if iface.is_empty() {
        return None;
    }
    if iface.eq_ignore_ascii_case("system") || iface.eq_ignore_ascii_case("auto") {
        default_route_interface().await
    } else {
        Some(iface.to_string())
    }
}

/// Determine the current default-route interface name from the OS.
pub async fn default_route_interface() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = tokio::fs::read_to_string("/proc/self/net/route").await {
            if let Some(iface) = parse_linux_default_route_iface(&contents) {
                return Some(iface);
            }
        }
        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

// ─── Pure parsers (platform-independent, unit-tested everywhere) ──────────────

/// Parse `nameserver <ip>` lines from a `/etc/resolv.conf`-formatted file.
///
/// Strips `%zone` IPv6 scope suffixes and deduplicates while preserving order.
pub fn parse_resolv_conf(contents: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some(rest) = line.strip_prefix("nameserver") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let token = rest.split_whitespace().next().unwrap_or("");
        if let Some(addr) = parse_ip_token(token) {
            if seen.insert(addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// True when every discovered server is a `systemd-resolved` local stub
/// (`127.0.0.53` or `127.0.0.54`).
pub fn is_only_systemd_stub(addrs: &[SocketAddr]) -> bool {
    !addrs.is_empty()
        && addrs.iter().all(|a| {
            matches!(
                a.ip(),
                IpAddr::V4(ip) if ip == Ipv4Addr::new(127, 0, 0, 53)
                    || ip == Ipv4Addr::new(127, 0, 0, 54)
            )
        })
}

/// Parse `/proc/self/net/route` and return the interface name of the lowest-metric
/// IPv4 default route (`Destination == 00000000`, `RTF_UP` set).
pub fn parse_linux_default_route_iface(contents: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in contents.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let Some(iface) = fields.next() else { continue };
        let Some(dest) = fields.next() else { continue };
        let _gateway = fields.next();
        let Some(flags_hex) = fields.next() else {
            continue;
        };
        let _refcnt = fields.next();
        let _use = fields.next();
        let Some(metric_str) = fields.next() else {
            continue;
        };
        let dest_val = u32::from_str_radix(dest, 16).ok()?;
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        // RTF_UP = 0x1
        if dest_val != 0 || (flags & 0x1) == 0 {
            continue;
        }
        let metric = metric_str.parse::<u32>().unwrap_or(u32::MAX);
        match &best {
            Some((best_metric, _)) if metric >= *best_metric => {}
            _ => best = Some((metric, iface.to_string())),
        }
    }
    best.map(|(_, iface)| iface)
}

/// Parse a `systemd-networkd` lease file (`/run/systemd/netif/leases/<ifindex>`)
/// or NetworkManager key-value state file containing `DNS=ip1 ip2 ...`.
pub fn parse_systemd_netif_lease(contents: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rest = line
            .strip_prefix("DNS=")
            .or_else(|| line.strip_prefix("SERVERS="));
        let Some(rest) = rest else {
            continue;
        };
        for token in rest.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
            if let Some(addr) = parse_ip_token(token) {
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Parse `resolvectl dns <iface>` output, e.g.
/// `Link 2 (eth0): 192.168.1.1 8.8.8.8 fe80::1%2`.
pub fn parse_resolvectl_dns(output: &str) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in output.lines() {
        let Some((_, rhs)) = line.split_once(':') else {
            continue;
        };
        for token in rhs.split_whitespace() {
            // resolvectl can append `#sni` for DoT or `%ifindex` for link-local IPv6
            let token = token.split('#').next().unwrap_or(token);
            if let Some(addr) = parse_ip_token(token) {
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

/// Parse ISC `dhclient` lease files (`/var/lib/dhcp/dhclient.*.leases`),
/// returning the `option domain-name-servers` list from the **last** matching
/// `lease { ... }` block for `iface`.
pub fn parse_dhclient_leases(contents: &str, iface: &str) -> Vec<SocketAddr> {
    let mut best: Vec<SocketAddr> = Vec::new();
    let mut in_lease = false;
    let mut block_iface: Option<String> = None;
    let mut block_dns: Vec<SocketAddr> = Vec::new();

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.starts_with("lease ") && line.contains('{') {
            in_lease = true;
            block_iface = None;
            block_dns.clear();
            continue;
        }
        if !in_lease {
            continue;
        }
        if line == "}" {
            if block_iface.as_deref() == Some(iface) && !block_dns.is_empty() {
                best = block_dns.clone();
            }
            in_lease = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("interface ") {
            let name = rest
                .trim_end_matches(';')
                .trim()
                .trim_matches('"')
                .to_string();
            block_iface = Some(name);
            continue;
        }
        if let Some(rest) = line.strip_prefix("option domain-name-servers ") {
            let rest = rest.trim_end_matches(';').trim();
            let mut seen = HashSet::new();
            block_dns.clear();
            for token in rest.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                if let Some(addr) = parse_ip_token(token) {
                    if seen.insert(addr) {
                        block_dns.push(addr);
                    }
                }
            }
        }
    }
    best
}

/// Parse macOS `scutil --dns` output.
///
/// - When `iface_filter` is `None`: returns nameservers from the primary
///   (non-scoped, non-supplemental) `DNS configuration` section.
/// - When `iface_filter` is `Some(name)`: returns nameservers from resolver
///   blocks whose `if_index : <N> (<name>)` matches `name` (in either the
///   primary or `DNS configuration (for scoped queries)` sections).
pub fn parse_scutil_dns(output: &str, iface_filter: Option<&str>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut in_scoped_section = false;
    let mut in_resolver = false;
    let mut block_nameservers: Vec<SocketAddr> = Vec::new();
    let mut block_iface: Option<String> = None;
    let mut block_has_domain = false;

    let flush = |out: &mut Vec<SocketAddr>,
                 seen: &mut HashSet<SocketAddr>,
                 block_nameservers: &mut Vec<SocketAddr>,
                 block_iface: &mut Option<String>,
                 block_has_domain: &mut bool,
                 in_scoped: bool| {
        let matched = match iface_filter {
            Some(want) => block_iface.as_deref() == Some(want),
            None => !in_scoped && !*block_has_domain,
        };
        if matched {
            for addr in block_nameservers.iter().copied() {
                if seen.insert(addr) {
                    out.push(addr);
                }
            }
        }
        block_nameservers.clear();
        *block_iface = None;
        *block_has_domain = false;
    };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.starts_with("DNS configuration (for scoped queries)") {
            if in_resolver {
                flush(
                    &mut out,
                    &mut seen,
                    &mut block_nameservers,
                    &mut block_iface,
                    &mut block_has_domain,
                    in_scoped_section,
                );
                in_resolver = false;
            }
            in_scoped_section = true;
            continue;
        }
        if line.starts_with("resolver #") {
            if in_resolver {
                flush(
                    &mut out,
                    &mut seen,
                    &mut block_nameservers,
                    &mut block_iface,
                    &mut block_has_domain,
                    in_scoped_section,
                );
            }
            in_resolver = true;
            continue;
        }
        if !in_resolver {
            continue;
        }
        if line.starts_with("nameserver[") {
            if let Some((_, rhs)) = line.split_once(':') {
                if let Some(addr) = parse_ip_token(rhs.trim()) {
                    block_nameservers.push(addr);
                }
            }
        } else if line.starts_with("if_index") {
            // Format: `if_index : 4 (en0)`
            if let (Some(open), Some(close)) = (line.find('('), line.rfind(')')) {
                if close > open + 1 {
                    block_iface = Some(line[open + 1..close].trim().to_string());
                }
            }
        } else if line.starts_with("domain") && line.contains(':') {
            // Domain-specific resolvers (e.g. `domain : local`) are mDNS / split-DNS,
            // not the global system resolver.
            block_has_domain = true;
        }
    }
    if in_resolver {
        flush(
            &mut out,
            &mut seen,
            &mut block_nameservers,
            &mut block_iface,
            &mut block_has_domain,
            in_scoped_section,
        );
    }
    out
}

/// Build an RFC 2131 §4.4.3 DHCPv4 `DHCPINFORM` packet requesting Option 6
/// (Domain Name Server).
pub fn build_dhcpv4_inform(xid: u32, ciaddr: Ipv4Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC length
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    // secs = 0, flags = 0x8000 (Broadcast) when ciaddr is unspecified, else 0x0000 (unicast)
    if ciaddr.is_unspecified() {
        pkt[10] = 0x80;
    }
    pkt[12..16].copy_from_slice(&ciaddr.octets());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type = 8 (DHCPINFORM)
    pkt.extend_from_slice(&[53, 1, 8]);
    // Option 55: Parameter Request List = [6 (Domain Name Server)]
    pkt.extend_from_slice(&[55, 1, 6]);
    // Option 255: End
    pkt.push(255);
    // Pad to 300 bytes (BOOTP minimum payload size expected by some servers)
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    pkt
}

/// Parse a DHCPv4 `DHCPACK` packet matching `expected_xid`, extracting Option 6
/// (Domain Name Server) IPv4 addresses on port 53.
pub fn parse_dhcpv4_ack_dns(packet: &[u8], expected_xid: u32) -> Option<Vec<SocketAddr>> {
    if packet.len() < 240 {
        return None;
    }
    if packet[0] != 2 {
        // Must be BOOTREPLY
        return None;
    }
    let xid = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if xid != expected_xid {
        return None;
    }
    if packet[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    let mut is_ack = false;
    let mut dns = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 240;
    while i < packet.len() {
        let code = packet[i];
        i += 1;
        if code == 0 {
            // Pad
            continue;
        }
        if code == 255 {
            // End
            break;
        }
        if i >= packet.len() {
            break;
        }
        let len = packet[i] as usize;
        i += 1;
        if i + len > packet.len() {
            break;
        }
        let val = &packet[i..i + len];
        i += len;

        match code {
            53 if len == 1 && val[0] == 5 => {
                // DHCPACK
                is_ack = true;
            }
            6 if len >= 4 && len.is_multiple_of(4) => {
                for chunk in val.as_chunks::<4>().0 {
                    let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                    if !ip.is_unspecified() {
                        let addr = SocketAddr::new(IpAddr::V4(ip), 53);
                        if seen.insert(addr) {
                            dns.push(addr);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if is_ack && !dns.is_empty() {
        Some(dns)
    } else {
        None
    }
}

fn parse_ip_token(token: &str) -> Option<SocketAddr> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    // Strip optional IPv6 zone identifier (`fe80::1%eth0`).
    let addr_str = token.split('%').next().unwrap_or(token);
    let ip = addr_str.parse::<IpAddr>().ok()?;
    if ip.is_unspecified() {
        return None;
    }
    Some(SocketAddr::new(ip, 53))
}

fn next_dhcp_xid() -> u32 {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u32(c);
    (hasher.finish() as u32).max(1)
}

// ─── Live DHCPv4 DHCPINFORM probe ─────────────────────────────────────────────

/// Send an RFC 2131 §4.4.3 `DHCPINFORM` on `iface` to `server_addr` (normally
/// `255.255.255.255:67`) from `client_port` (normally `68`, or `0` in tests)
/// and return the Option 6 DNS servers from the `DHCPACK` reply.
pub async fn dhcp_inform_probe(
    iface: &str,
    server_addr: SocketAddr,
    client_port: u16,
    timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    let (ciaddr, mac) = interface_ipv4_and_mac(iface);
    let xid = next_dhcp_xid();
    let packet = build_dhcpv4_inform(xid, ciaddr, mac);

    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), client_port);
    let opts = crate::socket_protect::DialerOpts {
        interface_name: Some(std::sync::Arc::from(iface)),
        ..Default::default()
    };
    let sock =
        crate::socket_protect::dialer_opts_scope(opts, crate::socket_protect::bind_udp(local))
            .await?;

    if matches!(server_addr.ip(), IpAddr::V4(ip) if ip.is_broadcast()) {
        let _ = sock.set_broadcast(true);
    }

    sock.send_to(&packet, server_addr).await?;

    let mut buf = vec![0u8; 1500];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DHCPINFORM timed out on interface '{iface}'"),
            ));
        }
        match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _peer))) => {
                if let Some(dns) = parse_dhcpv4_ack_dns(&buf[..n], xid) {
                    return Ok(dns);
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("DHCPINFORM timed out on interface '{iface}'"),
                ));
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn interface_ipv4_and_mac(iface: &str) -> (Ipv4Addr, [u8; 6]) {
    let mac = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))
        .ok()
        .and_then(|s| parse_mac(&s))
        .unwrap_or([0; 6]);
    let ip = linux_interface_ipv4(iface).unwrap_or(Ipv4Addr::UNSPECIFIED);
    (ip, mac)
}

#[cfg(not(target_os = "linux"))]
fn interface_ipv4_and_mac(_iface: &str) -> (Ipv4Addr, [u8; 6]) {
    (Ipv4Addr::UNSPECIFIED, [0; 6])
}

#[cfg(any(target_os = "linux", test))]
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = s.trim().split(':');
    for slot in &mut mac {
        let hex = parts.next()?;
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(mac)
}

#[cfg(target_os = "linux")]
fn linux_interface_ipv4(iface: &str) -> Option<Ipv4Addr> {
    use std::ffi::CStr;
    let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `getifaddrs` initializes `addrs` on return 0; freed via `freeifaddrs`.
    if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
        return None;
    }
    let mut found = None;
    let mut cur = addrs;
    while !cur.is_null() {
        // SAFETY: `cur` is a valid node from `getifaddrs` until null.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            // SAFETY: `ifa_name` is a NUL-terminated C string.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }.to_str().ok();
            // SAFETY: `ifa_addr` is a valid `sockaddr`.
            let sa_family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            if name == Some(iface) && sa_family == libc::AF_INET {
                // SAFETY: `sa_family == AF_INET` guarantees `sockaddr_in`.
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                break;
            }
        }
        cur = ifa.ifa_next;
    }
    // SAFETY: `addrs` came from `getifaddrs`.
    unsafe { libc::freeifaddrs(addrs) };
    found
}

// ─── Platform-specific readers ────────────────────────────────────────────────

#[cfg(unix)]
async fn read_resolv_conf_file(path: &str) -> Vec<SocketAddr> {
    match tokio::fs::read_to_string(path).await {
        Ok(contents) => parse_resolv_conf(&contents),
        Err(_) => Vec::new(),
    }
}

#[cfg(target_os = "linux")]
async fn discover_linux_interface_dns(iface: &str) -> Vec<SocketAddr> {
    // 1. systemd-networkd lease file (/run/systemd/netif/leases/<ifindex>)
    if let Ok(idx_str) = tokio::fs::read_to_string(format!("/sys/class/net/{iface}/ifindex")).await
    {
        let idx = idx_str.trim();
        if !idx.is_empty() {
            if let Ok(lease) =
                tokio::fs::read_to_string(format!("/run/systemd/netif/leases/{idx}")).await
            {
                let dns = parse_systemd_netif_lease(&lease);
                if !dns.is_empty() {
                    return dns;
                }
            }
            // NetworkManager per-device runtime state (/run/NetworkManager/devices/<ifindex>)
            if let Ok(state) =
                tokio::fs::read_to_string(format!("/run/NetworkManager/devices/{idx}")).await
            {
                let dns = parse_systemd_netif_lease(&state);
                if !dns.is_empty() {
                    return dns;
                }
            }
        }
    }

    // 2. NetworkManager internal DHCP lease files (/var/lib/NetworkManager/internal-*-<iface>.lease)
    if let Ok(mut rd) = tokio::fs::read_dir("/var/lib/NetworkManager").await {
        let suffix = format!("-{iface}.lease");
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.ends_with(&suffix) {
                if let Ok(contents) = tokio::fs::read_to_string(entry.path()).await {
                    let dns = parse_systemd_netif_lease(&contents);
                    if !dns.is_empty() {
                        return dns;
                    }
                }
            }
        }
    }

    // 3. ISC dhclient lease files
    for path in [
        format!("/var/lib/dhcp/dhclient.{iface}.leases"),
        format!("/var/lib/dhclient/dhclient-{iface}.leases"),
        "/var/lib/dhcp/dhclient.leases".to_string(),
    ] {
        if let Ok(contents) = tokio::fs::read_to_string(&path).await {
            let dns = parse_dhclient_leases(&contents, iface);
            if !dns.is_empty() {
                return dns;
            }
        }
    }

    // 4. resolvconf per-interface files (/run/resolvconf/interface/<iface>.*)
    if let Ok(mut rd) = tokio::fs::read_dir("/run/resolvconf/interface").await {
        let prefix = format!("{iface}.");
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str == iface || name_str.starts_with(&prefix) {
                if let Ok(contents) = tokio::fs::read_to_string(entry.path()).await {
                    let dns = parse_resolv_conf(&contents);
                    if !dns.is_empty() {
                        return dns;
                    }
                }
            }
        }
    }

    // 5. systemd-resolved via `resolvectl dns <iface>`
    if let Ok(Ok(output)) = tokio::time::timeout(
        Duration::from_secs(1),
        tokio::process::Command::new("resolvectl")
            .args(["dns", iface])
            .output(),
    )
    .await
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let dns = parse_resolvectl_dns(&text);
            if !dns.is_empty() {
                return dns;
            }
        }
    }

    // 6. Live DHCPv4 DHCPINFORM probe on the interface
    if let Ok(dns) = dhcp_inform_probe(
        iface,
        SocketAddr::from(([255, 255, 255, 255], 67)),
        68,
        DHCP_INFORM_TIMEOUT,
    )
    .await
    {
        if !dns.is_empty() {
            return dns;
        }
    }

    Vec::new()
}

#[cfg(target_os = "macos")]
async fn discover_macos_dns(iface: Option<&str>) -> Vec<SocketAddr> {
    let Ok(Ok(output)) = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::process::Command::new("scutil").arg("--dns").output(),
    )
    .await
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_scutil_dns(&text, iface)
}

#[cfg(target_os = "windows")]
fn discover_windows_dns(iface_filter: Option<&str>) -> Vec<SocketAddr> {
    use std::ffi::CStr;
    use std::net::Ipv6Addr;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; size as usize];

    for _ in 0..3 {
        // SAFETY: `buf` is valid for `size` bytes; `GetAdaptersAddresses` writes into it.
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>(),
                &mut size,
            )
        };
        if ret == ERROR_SUCCESS {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut adapter = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();

    while !adapter.is_null() {
        // SAFETY: `adapter` points into `buf`, valid until `Next` is null.
        let a = unsafe { &*adapter };
        let up = a.OperStatus == IfOperStatusUp;
        let not_loopback = a.IfType != IF_TYPE_SOFTWARE_LOOPBACK;

        let name_matches = match iface_filter {
            None => up && not_loopback,
            Some(want) => {
                let friendly = wide_ptr_to_string(a.FriendlyName);
                let adapter_name = if a.AdapterName.is_null() {
                    String::new()
                } else {
                    // SAFETY: `AdapterName` is a NUL-terminated ANSI string.
                    unsafe { CStr::from_ptr(a.AdapterName.cast()) }
                        .to_string_lossy()
                        .into_owned()
                };
                friendly.eq_ignore_ascii_case(want) || adapter_name.eq_ignore_ascii_case(want)
            }
        };

        if name_matches {
            let mut dns_ptr = a.FirstDnsServerAddress;
            while !dns_ptr.is_null() {
                // SAFETY: `dns_ptr` is part of the `GetAdaptersAddresses` buffer.
                let dns = unsafe { &*dns_ptr };
                let sa = dns.Address.lpSockaddr;
                if !sa.is_null() {
                    // SAFETY: `sa` is a valid SOCKADDR.
                    let family = unsafe { (*sa).sa_family };
                    let ip = if family == AF_INET {
                        // SAFETY: `sa_family == AF_INET`.
                        let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                        let raw = unsafe { sin.sin_addr.S_un.S_addr };
                        Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))))
                    } else if family == AF_INET6 {
                        // SAFETY: `sa_family == AF_INET6`.
                        let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                        let octets = unsafe { sin6.sin6_addr.u.Byte };
                        let v6 = Ipv6Addr::from(octets);
                        // Skip legacy Windows site-local default DNS placeholders (`fec0:0:0:ffff::*`)
                        let segs = v6.segments();
                        if segs[0] == 0xfec0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0xffff {
                            None
                        } else {
                            Some(IpAddr::V6(v6))
                        }
                    } else {
                        None
                    };
                    if let Some(ip) = ip {
                        if !ip.is_unspecified() {
                            let addr = SocketAddr::new(ip, 53);
                            if seen.insert(addr) {
                                out.push(addr);
                            }
                        }
                    }
                }
                dns_ptr = dns.Next;
            }
        }
        adapter = a.Next;
    }
    out
}

#[cfg(target_os = "windows")]
fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: `ptr` is a NUL-terminated UTF-16 string from Windows API.
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` elements are valid UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn parse_resolv_conf_handles_comments_ipv6_zones_and_dedup() {
        let input = "\
# Generated by NetworkManager
; comment
search example.local
nameserver 192.168.1.1
nameserver   8.8.8.8  # trailing
nameserver 192.168.1.1
nameserver fe80::1%eth0
nameserver 2001:4860:4860::8888
nameserver 0.0.0.0
nameserver_bogus 9.9.9.9
";
        let got = parse_resolv_conf(input);
        assert_eq!(
            got,
            vec![
                SocketAddr::from(([192, 168, 1, 1], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
                SocketAddr::new(IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()), 53),
                SocketAddr::new(
                    IpAddr::V6("2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()),
                    53
                ),
            ]
        );
    }

    #[test]
    fn systemd_stub_detection() {
        assert!(is_only_systemd_stub(&[SocketAddr::from((
            [127, 0, 0, 53],
            53
        ))]));
        assert!(is_only_systemd_stub(&[
            SocketAddr::from(([127, 0, 0, 53], 53)),
            SocketAddr::from(([127, 0, 0, 54], 53)),
        ]));
        assert!(!is_only_systemd_stub(&[
            SocketAddr::from(([127, 0, 0, 53], 53)),
            SocketAddr::from(([1, 1, 1, 1], 53)),
        ]));
        assert!(!is_only_systemd_stub(&[]));
    }

    #[test]
    fn parse_linux_default_route_picks_lowest_metric() {
        let table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
wlan0\t00000000\t0100A8C0\t0003\t0\t0\t50\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            parse_linux_default_route_iface(table),
            Some("wlan0".to_string())
        );
    }

    #[test]
    fn parse_systemd_netif_lease_extracts_dns() {
        let lease = "\
# This is private data. Do not parse.
ADDRESS=192.168.1.42
NETMASK=255.255.255.0
ROUTER=192.168.1.1
DNS=192.168.1.1 1.1.1.1
";
        assert_eq!(
            parse_systemd_netif_lease(lease),
            vec![
                SocketAddr::from(([192, 168, 1, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );
    }

    #[test]
    fn parse_resolvectl_dns_handles_sni_and_ipv6_zone() {
        let out = "Link 2 (eth0): 10.0.0.1 1.1.1.1#cloudflare-dns.com fe80::1%2\n";
        assert_eq!(
            parse_resolvectl_dns(out),
            vec![
                SocketAddr::from(([10, 0, 0, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
                SocketAddr::new(IpAddr::V6("fe80::1".parse::<Ipv6Addr>().unwrap()), 53),
            ]
        );
    }

    #[test]
    fn parse_dhclient_leases_uses_latest_matching_interface() {
        let leases = r#"
lease {
  interface "eth0";
  fixed-address 10.0.0.10;
  option domain-name-servers 10.0.0.1;
}
lease {
  interface "wlan0";
  fixed-address 192.168.0.20;
  option domain-name-servers 192.168.0.1;
}
lease {
  interface "eth0";
  fixed-address 10.0.0.11;
  option domain-name-servers 10.0.0.2, 8.8.8.8;
}
"#;
        assert_eq!(
            parse_dhclient_leases(leases, "eth0"),
            vec![
                SocketAddr::from(([10, 0, 0, 2], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ]
        );
        assert_eq!(
            parse_dhclient_leases(leases, "wlan0"),
            vec![SocketAddr::from(([192, 168, 0, 1], 53))]
        );
        assert!(parse_dhclient_leases(leases, "en9").is_empty());
    }

    #[test]
    fn parse_scutil_dns_system_and_scoped_interface() {
        let out = "\
DNS configuration

resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
  nameserver[1] : 1.1.1.1
  if_index : 4 (en0)
  flags    : Request A records

resolver #2
  domain   : local
  nameserver[0] : 10.0.0.53
  options  : mdns

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 192.168.1.1
  if_index : 4 (en0)
  flags    : Scoped, Request A records

resolver #2
  nameserver[0] : 172.16.0.1
  nameserver[1] : 8.8.4.4
  if_index : 7 (en1)
  flags    : Scoped, Request A records
";
        assert_eq!(
            parse_scutil_dns(out, None),
            vec![
                SocketAddr::from(([192, 168, 1, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );
        assert_eq!(
            parse_scutil_dns(out, Some("en1")),
            vec![
                SocketAddr::from(([172, 16, 0, 1], 53)),
                SocketAddr::from(([8, 8, 4, 4], 53)),
            ]
        );
        assert_eq!(
            parse_scutil_dns(out, Some("en0")),
            vec![
                SocketAddr::from(([192, 168, 1, 1], 53)),
                SocketAddr::from(([1, 1, 1, 1], 53)),
            ]
        );
    }

    #[test]
    fn dhcpv4_inform_and_ack_roundtrip() {
        let xid = 0x1234_5678;
        let inform = build_dhcpv4_inform(
            xid,
            Ipv4Addr::new(10, 20, 0, 2),
            [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        assert!(inform.len() >= 300);
        assert_eq!(inform[0], 1); // BOOTREQUEST
        assert_eq!(&inform[4..8], &xid.to_be_bytes());
        assert_eq!(&inform[12..16], &[10, 20, 0, 2]);
        assert_eq!(&inform[236..240], &DHCP_MAGIC_COOKIE);

        // Construct a synthetic DHCPACK with Option 53 = 5 and Option 6 = [10.20.0.1, 8.8.8.8]
        let mut ack = vec![0u8; 240];
        ack[0] = 2; // BOOTREPLY
        ack[4..8].copy_from_slice(&xid.to_be_bytes());
        ack[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        ack.extend_from_slice(&[53, 1, 5]); // DHCPACK
        ack.extend_from_slice(&[6, 8, 10, 20, 0, 1, 8, 8, 8, 8]);
        ack.push(255);

        assert_eq!(
            parse_dhcpv4_ack_dns(&ack, xid),
            Some(vec![
                SocketAddr::from(([10, 20, 0, 1], 53)),
                SocketAddr::from(([8, 8, 8, 8], 53)),
            ])
        );
        assert_eq!(parse_dhcpv4_ack_dns(&ack, xid + 1), None);
    }

    #[test]
    fn parse_mac_valid_and_invalid() {
        assert_eq!(
            parse_mac("02:aa:bb:cc:dd:ee\n"),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee])
        );
        assert_eq!(parse_mac("not-a-mac"), None);
    }
}
