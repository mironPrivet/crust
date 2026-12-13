use crate::sniffer::SnifferRuntime;
use meow_common::{AuthConfig, ConnType, InboundRouteOverride, Metadata, Network};
use meow_tunnel::{route_inbound_tcp, Tunnel};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

const SOCKS5_VERSION: u8 = 0x05;
const NO_AUTH: u8 = 0x00;
const USER_PASS_AUTH: u8 = 0x02;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const REP_SUCCESS: u8 = 0x00;
/// RFC 1928 `X'01'` general SOCKS server failure.
const REP_GENERAL_FAILURE: u8 = 0x01;

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
pub async fn handle_socks5(
    tunnel: &Tunnel,
    stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
    routing_mark: Option<u32>,
) {
    handle_socks5_with_hub(
        tunnel,
        stream,
        src_addr,
        sniffer,
        auth,
        in_name,
        in_port,
        route_override,
        routing_mark,
        None,
    )
    .await;
}

/// [`handle_socks5`] behind a listener that owns a UDP socket on its own
/// port: an UDP ASSOCIATE is then served on that socket and the reply's
/// `BND.PORT` is the listener's port, as in mihomo.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
pub(crate) async fn handle_socks5_with_hub(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
    routing_mark: Option<u32>,
    hub: Option<&std::sync::Arc<crate::socks5_udp::UdpHub>>,
) {
    match handle_socks5_inner(
        tunnel,
        &mut stream,
        src_addr,
        sniffer,
        auth,
        in_name,
        in_port,
        route_override,
    )
    .await
    {
        Ok(PostHandshake::Done) => {}
        Ok(PostHandshake::UdpAssociate {
            requested_ip,
            requested_port,
            in_user,
        }) => {
            // The handshake (auth + request) is consumed; the control conn is
            // now ours for the association's lifetime.
            if let Err(e) = crate::socks5_udp::handle_udp_associate(
                tunnel,
                stream,
                src_addr,
                requested_ip,
                requested_port,
                &{
                    // The named listener's `proxy:`/`rule:` override rides
                    // the inbound tag into every association flow — the
                    // UDP session metadata clones it below.
                    let mut inbound = Metadata {
                        in_name: in_name.into(),
                        in_port,
                        in_user: in_user.as_deref().map(Into::into),
                        ..Default::default()
                    };
                    if let Some(ov) = route_override {
                        ov.apply(&mut inbound);
                    }
                    inbound
                },
                routing_mark,
                hub,
            )
            .await
            {
                debug!("SOCKS5 UDP ASSOCIATE error from {}: {}", src_addr, e);
            }
        }
        Err(e) => {
            debug!("SOCKS5 error from {}: {}", src_addr, e);
            close_like_go(&stream);
        }
    }
}

/// Discard whatever the client already sent before the connection closes.
/// mihomo reads through a 4 KiB `bufio.Reader`, so a client that pipelined
/// its handshake has nothing left in the kernel buffer when mihomo closes
/// and sees a clean FIN; closing a socket with unread bytes would send an
/// RST instead.
pub(crate) fn close_like_go(stream: &TcpStream) {
    let mut sink = [0u8; 4096];
    while matches!(stream.try_read(&mut sink), Ok(n) if n > 0) {}
}

/// Outcome of the SOCKS5 handshake: a CONNECT was fully relayed, or the client
/// requested UDP ASSOCIATE and the (owned) control connection must be handed to
/// the UDP relay.
enum PostHandshake {
    Done,
    UdpAssociate {
        requested_ip: Option<IpAddr>,
        requested_port: u16,
        in_user: Option<String>,
    },
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_socks5_inner(
    tunnel: &Tunnel,
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
) -> Result<PostHandshake, Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + crate::DEFAULT_HANDSHAKE_TIMEOUT;
    // 1. Version/method negotiation
    let mut header = [0u8; 2];
    read_exact_before(stream, &mut header, deadline).await?;
    if header[0] != SOCKS5_VERSION {
        return Err("invalid SOCKS version".into());
    }
    let nmethods = header[1] as usize;
    let mut methods_buf = [0u8; 255];
    read_exact_before(stream, &mut methods_buf[..nmethods], deadline).await?;
    let methods = &methods_buf[..nmethods];

    // mihomo `ServerHandshake` ignores the method list (RT-07/LS-02): with an
    // authenticator it always selects USER/PASS (`05 02`), otherwise NO AUTH
    // (`05 00`). The one list it reads: a lone `0x02` offered to an
    // unauthenticated listener switches on an accept-everything
    // authenticator (`auth.AlwaysValid`), so the client still gets the
    // sub-negotiation and `IN-USER` is filled with the name it sent.
    let configured = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()));
    let always_valid = configured.is_none() && methods == [USER_PASS_AUTH];
    let in_user: Option<String> = if configured.is_some() || always_valid {
        stream.write_all(&[SOCKS5_VERSION, USER_PASS_AUTH]).await?;

        // RFC 1929 sub-negotiation, read like mihomo: the version byte is not
        // checked, a zero-length username or password is `01 01` (so a user
        // with an empty password can never log in over SOCKS5), and the
        // password length is only read once the username has been.
        let mut sub = [0u8; 2];
        read_exact_before(stream, &mut sub, deadline).await?;
        let ulen = sub[1] as usize;
        if ulen == 0 {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("SOCKS5 auth failed: empty username".into());
        }
        // Borrow username/password from stack buffers; the username is only
        // copied to the heap after a successful verify (audit #182 — the
        // failure/empty path previously allocated two Strings regardless).
        let mut user_buf = [0u8; 255];
        read_exact_before(stream, &mut user_buf[..ulen], deadline).await?;
        let mut plen = [0u8; 1];
        read_exact_before(stream, &mut plen, deadline).await?;
        if plen[0] == 0 {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("SOCKS5 auth failed: empty password".into());
        }
        let mut pass_buf = [0u8; 255];
        read_exact_before(stream, &mut pass_buf[..plen[0] as usize], deadline).await?;
        let Ok(username) = std::str::from_utf8(&user_buf[..ulen]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 username encoding".into());
        };
        let Ok(password) = std::str::from_utf8(&pass_buf[..plen[0] as usize]) else {
            stream.write_all(&[0x01, 0x01]).await?;
            return Err("invalid SOCKS5 password encoding".into());
        };

        if let Some(auth) = configured {
            if !auth.credentials.verify(username, password) {
                stream.write_all(&[0x01, 0x01]).await?;
                return Err(format!("SOCKS5 auth failed for user {username:?}").into());
            }
        }
        stream.write_all(&[0x01, 0x00]).await?;
        Some(username.to_string())
    } else {
        stream.write_all(&[SOCKS5_VERSION, NO_AUTH]).await?;
        None
    };

    // 2. Request
    // mihomo reads `VER CMD RSV` as three opaque bytes: neither VER nor RSV
    // is checked (LS-05), the address is read before CMD is looked at.
    let mut req = [0u8; 4];
    read_exact_before(stream, &mut req, deadline).await?;

    let cmd = req[1];
    let atyp = req[3];

    // Parse address (for UDP ASSOCIATE this is the client's advertised source).
    let (host, dst_ip, dst_port) = parse_socks5_address(stream, atyp, deadline).await?;

    if cmd == CMD_UDP_ASSOCIATE {
        // Hand the control connection to the UDP relay; it writes its own reply.
        return Ok(PostHandshake::UdpAssociate {
            requested_ip: dst_ip,
            requested_port: dst_port,
            in_user,
        });
    }

    if cmd != CMD_CONNECT {
        // mihomo answers BIND and unknown commands with nothing at all: the
        // connection just closes (`ErrCommandNotSupported`, no REP written).
        return Err(format!("unsupported SOCKS5 command: {cmd}").into());
    }

    // mihomo does no validation of a SOCKS5 domain (`parseSocksAddr` copies
    // the bytes; RT-02): IDN, spaces, `?`, `%`, `:`, `@`, numerics all route
    // as names. Only what names nothing is closed — after the success reply
    // like mihomo (a host that trims to "" makes the metadata invalid) — and
    // control bytes / over-long names stay refused (log and request-line
    // injection; Go panics on 254/255 bytes, LS-01). The authority hazards of
    // issue #734 are enforced where a name is printed into an authority (the
    // HTTP CONNECT outbound), and `inet_aton` folds on the libc dial paths.
    if dst_ip.is_none() {
        match gate_domain(&host) {
            DomainGate::Route => {}
            DomainGate::Empty => {
                write_success_reply(stream).await?;
                return Ok(PostHandshake::Done);
            }
            DomainGate::Refuse => {
                let reply = [
                    SOCKS5_VERSION,
                    REP_GENERAL_FAILURE,
                    0x00,
                    ATYP_IPV4,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                stream.write_all(&reply).await?;
                return Err(format!("SOCKS5 CONNECT to unroutable name {host:?}").into());
            }
        }
    }

    // 3. Send success reply
    write_success_reply(stream).await?;

    // 4. Build metadata and hand off to tunnel
    route_connect(
        tunnel,
        stream,
        src_addr,
        sniffer,
        in_name,
        in_port,
        route_override,
        ConnType::Socks5,
        in_user.as_deref(),
        &host,
        dst_ip,
        dst_port,
    )
    .await;

    Ok(PostHandshake::Done)
}

/// What the SOCKS4a/5 ingress does with a client-supplied domain.
enum DomainGate {
    /// Hand it to the rules and the dial, verbatim.
    Route,
    /// Trims to nothing (`""`, `"."`): mihomo answers success and then
    /// closes, because the flow has no destination.
    Empty,
    /// Control bytes or over-long: refused.
    Refuse,
}

fn gate_domain(host: &str) -> DomainGate {
    if host.trim_end_matches('.').is_empty() {
        DomainGate::Empty
    } else if meow_common::is_ingress_host(host) {
        DomainGate::Route
    } else {
        DomainGate::Refuse
    }
}

/// `05 00 00 ATYP BND.ADDR BND.PORT`: mihomo reports the address the client
/// connected to (the TCP `LocalAddr`) as BND, not zeros.
async fn write_success_reply(
    stream: &mut TcpStream,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (reply, len) = success_reply(stream.local_addr().ok());
    stream.write_all(&reply[..len]).await?;
    Ok(())
}

/// The reply and its length, in a stack buffer (the longest form is the
/// 22-byte IPv6 one) — no heap allocation on every CONNECT.
fn success_reply(local: Option<SocketAddr>) -> ([u8; 22], usize) {
    let mut reply = [0u8; 22];
    reply[0] = SOCKS5_VERSION;
    reply[1] = REP_SUCCESS;
    let len = match local {
        Some(addr) => {
            // `net.IP.To4()` also folds a v4-mapped v6 address.
            let ip = match addr.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                v4 => v4,
            };
            let at = match ip {
                IpAddr::V4(v4) => {
                    reply[3] = ATYP_IPV4;
                    reply[4..8].copy_from_slice(&v4.octets());
                    8
                }
                IpAddr::V6(v6) => {
                    reply[3] = ATYP_IPV6;
                    reply[4..20].copy_from_slice(&v6.octets());
                    20
                }
            };
            reply[at..at + 2].copy_from_slice(&addr.port().to_be_bytes());
            at + 2
        }
        None => {
            reply[3] = ATYP_IPV4;
            10
        }
    };
    (reply, len)
}

/// Shared tail of a SOCKS CONNECT (v4/4a/5): the handshake reply is already
/// written, so build the flow metadata, sniff, and hand off to the shared
/// inbound routing+relay path.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn route_connect(
    tunnel: &Tunnel,
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
    conn_type: ConnType,
    in_user: Option<&str>,
    host: &str,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
) {
    let mut metadata = Metadata {
        network: Network::Tcp,
        conn_type,
        src_ip: Some(src_addr.ip()),
        src_port: src_addr.port(),
        dst_ip,
        dst_port,
        host: Metadata::lower_host(host),
        in_name: in_name.into(),
        in_port,
        in_user: in_user.map(Into::into),
        dscp: Some(0),
        ..Default::default()
    };
    // The named listener's `proxy:`/`rule:` override stamps before the
    // sniff and the route scan (upstream Additions order).
    if let Some(ov) = route_override {
        ov.apply(&mut metadata);
    }

    // Sniff TLS SNI or HTTP Host header from the initial payload bytes.
    if let Some(rt) = sniffer {
        rt.sniff(stream, &mut metadata).await;
    }

    debug!("{conn_type} CONNECT to {}", metadata.remote_address());

    // `prefix` is empty — the CONNECT handshake consumes exactly the
    // request header, leaving a clean stream.
    let inner = tunnel.inner();
    route_inbound_tcp(inner, stream, metadata, &[]).await;
}

/// SOCKS4 / SOCKS4a (mihomo `transport/socks4` `ServerHandshake`,
/// `listener/socks/tcp.go` `HandleSocks4`). Only CONNECT exists; anything
/// else closes silently like upstream. The 8-byte reply echoes the request's
/// port and IPv4 field verbatim: `00 5A` granted, `00 5D` when the USERID
/// fails the authenticator (upstream answers "identd mismatched", not 5B).
/// A DSTIP of `0.0.0.x` (x != 0) announces a 4a domain after the USERID.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
pub async fn handle_socks4(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
) {
    if let Err(e) = handle_socks4_inner(
        tunnel,
        &mut stream,
        src_addr,
        sniffer,
        auth,
        in_name,
        in_port,
        route_override,
    )
    .await
    {
        debug!("SOCKS4 error from {}: {}", src_addr, e);
        close_like_go(&stream);
    }
}

const SOCKS4_VERSION: u8 = 0x04;
const SOCKS4_CMD_CONNECT: u8 = 0x01;
const SOCKS4_GRANTED: u8 = 90;
const SOCKS4_REJECTED: u8 = 91;
const SOCKS4_IDENTD_MISMATCHED: u8 = 93;
/// Upstream `readUntilNull` maxLen: a 257th non-NUL byte is an error.
const SOCKS4_MAX_FIELD: usize = 256;

async fn read_until_null(
    stream: &mut TcpStream,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let mut out = Vec::new();
    loop {
        let mut b = [0u8; 1];
        read_exact_before(stream, &mut b, deadline).await?;
        if b[0] == 0 {
            return Ok(out);
        }
        if out.len() >= SOCKS4_MAX_FIELD {
            return Err("SOCKS4 field too long".into());
        }
        out.push(b[0]);
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_socks4_inner(
    tunnel: &Tunnel,
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let deadline = tokio::time::Instant::now() + crate::DEFAULT_HANDSHAKE_TIMEOUT;
    let mut req = [0u8; 8];
    read_exact_before(stream, &mut req, deadline).await?;
    if req[0] != SOCKS4_VERSION {
        return Err("invalid SOCKS4 version".into());
    }
    if req[1] != SOCKS4_CMD_CONNECT {
        return Err(format!("unsupported SOCKS4 command: {}", req[1]).into());
    }
    let port_bytes = [req[2], req[3]];
    let dst_port = u16::from_be_bytes(port_bytes);
    let ip4 = Ipv4Addr::new(req[4], req[5], req[6], req[7]);

    let user_raw = read_until_null(stream, deadline).await?;
    // 4a marker: 0.0.0.x with x != 0 (upstream `isReservedIP`).
    let domain = if req[4] == 0 && req[5] == 0 && req[6] == 0 && req[7] != 0 {
        Some(read_until_null(stream, deadline).await?)
    } else {
        None
    };

    let mut reply = [0u8; 8];
    reply[2..4].copy_from_slice(&port_bytes);
    reply[4..8].copy_from_slice(&req[4..8]);

    // SOCKS4 only has USERID auth: the authenticator is asked
    // `Verify(userid, "")`, so a `users:` entry must carry an empty password.
    let user_str = String::from_utf8_lossy(&user_raw);
    if let Some(auth) = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()))
    {
        if std::str::from_utf8(&user_raw).is_err() || !auth.credentials.verify(&user_str, "") {
            reply[1] = SOCKS4_IDENTD_MISMATCHED;
            stream.write_all(&reply).await?;
            return Err(format!("SOCKS4 auth failed for user {user_str:?}").into());
        }
    }

    // Upstream joins `host:port` then re-parses it with `socks5.ParseAddr`:
    // an IP-looking 4a name becomes an address, anything else a domain; an
    // empty name falls back to the IPv4 field; a name over 255 bytes makes
    // upstream panic (nil addr) — here it is refused, never a panic.
    let (host, dst_ip) = match domain.filter(|d| !d.is_empty()) {
        None => (String::new(), Some(IpAddr::V4(ip4))),
        Some(d) => match String::from_utf8(d) {
            Ok(h) if h.len() <= 255 => match h.parse::<IpAddr>() {
                Ok(ip) => (String::new(), Some(ip)),
                Err(_) => (h, None),
            },
            _ => {
                reply[1] = SOCKS4_REJECTED;
                stream.write_all(&reply).await?;
                return Err("SOCKS4a host is not a usable name".into());
            }
        },
    };

    let gate = if dst_ip.is_none() {
        gate_domain(&host)
    } else {
        DomainGate::Route
    };
    if matches!(gate, DomainGate::Refuse) {
        reply[1] = SOCKS4_REJECTED;
        stream.write_all(&reply).await?;
        return Err(format!("SOCKS4a CONNECT to unroutable name {host:?}").into());
    }

    reply[1] = SOCKS4_GRANTED;
    stream.write_all(&reply).await?;
    if matches!(gate, DomainGate::Empty) {
        return Ok(());
    }

    let in_user = (!user_raw.is_empty()).then(|| user_str.into_owned());
    route_connect(
        tunnel,
        stream,
        src_addr,
        sniffer,
        in_name,
        in_port,
        route_override,
        ConnType::Socks4,
        in_user.as_deref(),
        &host,
        dst_ip,
        dst_port,
    )
    .await;
    Ok(())
}

async fn parse_socks5_address(
    stream: &mut TcpStream,
    atyp: u8,
    deadline: tokio::time::Instant,
) -> Result<(String, Option<IpAddr>, u16), Box<dyn std::error::Error + Send + Sync>> {
    match atyp {
        ATYP_IPV4 => {
            let mut addr = [0u8; 4];
            read_exact_before(stream, &mut addr, deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]));
            let port = u16::from_be_bytes(port_buf);
            Ok((String::new(), Some(ip), port))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            read_exact_before(stream, &mut len, deadline).await?;
            let dlen = len[0] as usize;
            let mut domain_buf = [0u8; 255];
            read_exact_before(stream, &mut domain_buf[..dlen], deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let host = std::str::from_utf8(&domain_buf[..dlen])
                .map_err(|_| "invalid domain name encoding")?
                .to_string();
            let port = u16::from_be_bytes(port_buf);
            Ok((host, None, port))
        }
        ATYP_IPV6 => {
            let mut addr = [0u8; 16];
            read_exact_before(stream, &mut addr, deadline).await?;
            let mut port_buf = [0u8; 2];
            read_exact_before(stream, &mut port_buf, deadline).await?;
            let ip = IpAddr::V6(Ipv6Addr::from(addr));
            let port = u16::from_be_bytes(port_buf);
            Ok((String::new(), Some(ip), port))
        }
        _ => Err(format!("unsupported address type: {atyp}").into()),
    }
}

async fn read_exact_before(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: tokio::time::Instant,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    tokio::time::timeout_at(deadline, stream.read_exact(buf))
        .await
        .map_err(|_| "SOCKS5 handshake timed out")??;
    Ok(())
}

#[cfg(test)]
mod reply_tests {
    use super::*;

    /// The reply as the heap-allocating version built it: every output byte
    /// must stay identical (parity with mihomo's BND.ADDR/BND.PORT).
    fn reference(local: Option<SocketAddr>) -> Vec<u8> {
        let mut reply = vec![SOCKS5_VERSION, REP_SUCCESS, 0x00];
        match local {
            Some(addr) => {
                let ip = match addr.ip() {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                    v4 => v4,
                };
                match ip {
                    IpAddr::V4(v4) => {
                        reply.push(ATYP_IPV4);
                        reply.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        reply.push(ATYP_IPV6);
                        reply.extend_from_slice(&v6.octets());
                    }
                }
                reply.extend_from_slice(&addr.port().to_be_bytes());
            }
            None => reply.extend_from_slice(&[ATYP_IPV4, 0, 0, 0, 0, 0, 0]),
        }
        reply
    }

    #[test]
    fn success_reply_bytes_are_unchanged() {
        let cases: [Option<SocketAddr>; 6] = [
            None,
            Some("127.0.0.1:17890".parse().unwrap()),
            Some("0.0.0.0:0".parse().unwrap()),
            Some("[::1]:443".parse().unwrap()),
            Some("[::ffff:192.0.2.7]:65535".parse().unwrap()),
            Some("[2001:db8::1]:1080".parse().unwrap()),
        ];
        for case in cases {
            let (buf, len) = success_reply(case);
            assert_eq!(&buf[..len], reference(case).as_slice(), "{case:?}");
        }
    }
}
