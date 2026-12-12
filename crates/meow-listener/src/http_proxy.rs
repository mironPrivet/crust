use crate::sniffer::SnifferRuntime;
use base64::Engine;
use meow_common::{
    with_dial_timeout, AuthConfig, ConnType, InboundRouteOverride, Metadata, Network,
};
use meow_tunnel::{
    copy_bidirectional_buf_tracked_idle, route_inbound_tcp, MatchedRule, ResolvedTarget, Tunnel,
    UsingProxy, RELAY_BUF_SIZE,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
pub async fn handle_http(
    tunnel: &Tunnel,
    mut stream: TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
) {
    // Bytes the previous exchange read past its request boundary: the start
    // of the next request on a kept-alive client connection.
    let mut carry: Vec<u8> = Vec::new();
    // mihomo `trusted`: set by the first request that authenticates and never
    // cleared, so later requests on the same connection skip the check.
    let mut trusted = false;
    loop {
        match handle_http_inner(
            tunnel,
            &mut stream,
            src_addr,
            sniffer,
            auth,
            in_name,
            in_port,
            route_override,
            &mut carry,
            &mut trusted,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                debug!("HTTP proxy error from {}: {}", src_addr, e);
                break;
            }
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "each argument is an independent inbound-scoped value the \
              handler forwards; bundling them only renames the list"
)]
async fn handle_http_inner(
    tunnel: &Tunnel,
    stream: &mut TcpStream,
    src_addr: SocketAddr,
    sniffer: Option<&SnifferRuntime>,
    auth: Option<&AuthConfig>,
    in_name: &str,
    in_port: u16,
    route_override: Option<&InboundRouteOverride>,
    carry: &mut Vec<u8>,
    trusted: &mut bool,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    // Read the HTTP request line and headers in chunks until we find
    // \r\n\r\n. Reading one byte at a time costs ~100 syscalls per CONNECT;
    // chunked reads cap the syscall count at ceil(headers / 1024).
    //
    // Bytes that arrive past the marker (e.g. POST body in a single TCP
    // segment) are sliced off into `leftover` so the relay path can re-emit
    // them after sending the rewritten request line.
    const CHUNK: usize = 1024;
    const MAX_HEADERS: usize = 8192;
    // A kept-alive exchange hands over the bytes it read past its request
    // boundary; they are scanned for the next request head before any read.
    let mut request_buf = std::mem::take(carry);
    request_buf.reserve(4096usize.saturating_sub(request_buf.len()));
    let mut scan_carried = !request_buf.is_empty();
    let mut chunk = [0u8; CHUNK];
    let mut validated = 0usize;
    let read_headers = async {
        loop {
            let search_start = if std::mem::take(&mut scan_carried) {
                0
            } else {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed before headers complete",
                    ));
                }
                // Overlap the previous tail by 3 bytes so a marker straddling two
                // reads (e.g. "\r\n\r" then "\n…") is still detected.
                let search_start = request_buf.len().saturating_sub(3);
                request_buf.extend_from_slice(&chunk[..n]);
                search_start
            };
            let header_end = find_crlf_crlf(&request_buf[search_start..])
                .map(|relative| search_start + relative + 4);
            let bytes_to_validate = header_end.unwrap_or(request_buf.len());
            // Resume one byte back: the only byte a previous pass could leave
            // undecided is a trailing CR waiting for its LF. Rescanning from 0
            // would make a dribbled head quadratic.
            if bare_line_ending_from(
                &request_buf[..bytes_to_validate],
                validated.saturating_sub(1),
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bare CR or LF in request headers",
                ));
            }
            validated = bytes_to_validate;
            if let Some(header_end) = header_end {
                if header_end > MAX_HEADERS {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request headers too large",
                    ));
                }
                return Ok(header_end);
            }
            if request_buf.len() > MAX_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request headers too large",
                ));
            }
        }
    };
    let header_end =
        match tokio::time::timeout(crate::DEFAULT_HANDSHAKE_TIMEOUT, read_headers).await {
            Err(_) => return Err("HTTP proxy handshake timed out".into()),
            Ok(Err(error)) if error.kind() == io::ErrorKind::InvalidData => {
                // The 400 is this listener's own strictness (bare LF, a
                // too-large head); a head whose request line Go itself
                // rejects (`\n` alone, binary junk) closes without a byte.
                if first_line_parses(&request_buf) {
                    write_bad_request(stream).await?;
                }
                return Err(error.into());
            }
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(header_end)) => header_end,
        };
    let leftover: Vec<u8> = request_buf[header_end..].to_vec();
    request_buf.truncate(header_end);

    let request = match parse_request_head(&request_buf) {
        Ok(request) => request,
        Err(error) => {
            if !closes_silently_like_go(error) {
                write_bad_request(stream).await?;
            }
            return Err(error.into());
        }
    };

    // Auth check — mirrors mihomo `listener/http/proxy.go authenticate`:
    // no usable `Basic` credential => 407 + `Proxy-Authenticate: Basic`;
    // a credential that is present but malformed or wrong => 403 (so
    // clients stop re-prompting). The username of a decodable credential is
    // the flow's IN-USER even when no store is configured (upstream does
    // the same).
    let enforce = auth
        .filter(|a| !a.credentials.is_empty())
        .filter(|a| !a.should_skip(&src_addr.ip()));
    let credential = parse_basic_proxy_credentials(&request.headers);
    // `authenticate` returns the user it decoded even when the check fails;
    // a failed check only blocks the request while the connection is not yet
    // trusted.
    let (denied, in_user): (Option<(u16, bool, String)>, Option<String>) = match credential {
        BasicCredential::Missing if enforce.is_some() => (
            Some((407, true, "proxy authentication required".into())),
            None,
        ),
        BasicCredential::Malformed if enforce.is_some() => (
            Some((
                403,
                false,
                "HTTP auth failed: malformed Basic credential".into(),
            )),
            None,
        ),
        BasicCredential::Missing | BasicCredential::Malformed => (None, None),
        BasicCredential::Decoded(username, password) => {
            let ok = enforce.is_none_or(|auth| auth.credentials.verify(&username, &password));
            let denied = (!ok).then(|| {
                (
                    403,
                    false,
                    format!("HTTP auth failed for user {username:?}"),
                )
            });
            (denied, Some(username))
        }
    };
    match denied {
        None => *trusted = true,
        Some((code, challenge, why)) if !*trusted => {
            let keep = proxy_connection_keep_alive(&request.headers);
            write_go_status(stream, request.version, code, challenge, keep).await?;
            if keep {
                *carry = leftover;
                debug!("{why}");
                return Ok(true);
            }
            return Err(why.into());
        }
        Some(_) => {}
    }

    let method = request.method;
    let target = request.target;
    // Whether the client connection stays open for another request.
    let mut keep_connection = false;

    if method == "CONNECT" {
        // HTTPS CONNECT. `parseHTTPAddr` defaults a missing port to 80.
        // `ReadRequest` parses the target as a URL authority: a non-numeric
        // port fails it (silent close). Anything else is answered `200` and
        // only then fails to route (empty host, port 0 or > 65535, an
        // absolute URI) — the client sees the 200 and a closed tunnel.
        let absolute = split_scheme(target).is_some();
        let port_text = target.rsplit_once(':').map(|(_, port)| port);
        if !absolute
            && port_text.is_some_and(|text| {
                !text.is_empty() && !text.bytes().all(|byte| byte.is_ascii_digit())
            })
            && !target.ends_with(']')
        {
            return Err(format!("CONNECT target {target:?} has an invalid port").into());
        }
        let (host, port) = connect_destination(target);
        if host.is_empty() {
            // Answered `200` first, then the flow has no destination and the
            // tunnel just closes.
            let established: &[u8] = if request.version == "HTTP/1.0" {
                b"HTTP/1.0 200 Connection established\r\n\r\n"
            } else {
                b"HTTP/1.1 200 Connection established\r\n\r\n"
            };
            stream.write_all(established).await?;
            return Err(format!("CONNECT target {target:?} names no destination").into());
        }
        if !meow_common::is_routable_host(host) {
            write_bad_request(stream).await?;
            return Err(format!("CONNECT target {target:?} is not host:port").into());
        }

        let mut metadata = Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Https,
            src_ip: Some(src_addr.ip()),
            src_port: src_addr.port(),
            // When the CONNECT target is an IP literal (common for the Netflix
            // OCA video CDN and other SNI-less clients), populate dst_ip so
            // IP-CIDR / GEOIP rules can match — mirrors the SOCKS5 IPv4/IPv6
            // ATYP path. Without this the connection falls through to MATCH.
            dst_ip: host_to_ip(host),
            host: Metadata::lower_host(host),
            dst_port: port,
            in_name: in_name.into(),
            in_port,
            in_user: in_user.as_deref().map(Into::into),
            dscp: Some(0),
            ..Default::default()
        };
        // The named listener's `proxy:`/`rule:` override stamps before the
        // sniff and the route scan (upstream Additions order).
        if let Some(ov) = route_override {
            ov.apply(&mut metadata);
        }

        debug!("HTTP CONNECT to {}:{}", host, port);

        // Send 200 Connection Established matching the client's HTTP version
        // (HTTP/1.0 or HTTP/1.1, as mihomo does) — the client will then send
        // its application data (e.g., TLS ClientHello) which we can peek at.
        let established: &[u8] = if request.version == "HTTP/1.0" {
            b"HTTP/1.0 200 Connection established\r\n\r\n"
        } else {
            b"HTTP/1.1 200 Connection established\r\n\r\n"
        };
        stream.write_all(established).await?;

        // Sniff TLS SNI from the client's TLS ClientHello (if applicable).
        if let Some(rt) = sniffer {
            rt.sniff(stream, &mut metadata).await;
        }

        // Hand off to the shared inbound routing+relay path. `leftover`
        // holds any application bytes the client pipelined ahead of the
        // 200 OK (RFC 7230 forbids this but real clients do it); the shared
        // path re-emits them to the remote before the bidirectional copy.
        let inner = tunnel.inner();
        route_inbound_tcp(inner, stream, metadata, &leftover).await;
    } else {
        // Plain HTTP proxy (GET/POST/etc via proxy)
        let url = target;
        // mihomo `proxy.go` routes on the `Host` header, not the request
        // target: `request.Host = Header.Get("Host")` when non-empty, and
        // `removeExtraHTTPHostPort` copies that into `URL.Host`, so
        // `GET http://A/` + `Host: B` dials B. The URL authority only
        // survives when the request carries no usable Host header.
        let scheme = target_scheme(url);
        let origin_form = url.starts_with('/');
        // Anything that is neither an absolute URI nor origin-form (`*`,
        // `?x`, a bare `foo`) names no destination.
        if scheme.is_none() && !origin_form {
            // Go's `url.Parse` rejects a first path segment with a colon
            // (`connect host:port`, lower-case verb): the request dies
            // without a reply.
            if target
                .split('/')
                .next()
                .is_some_and(|seg| seg.contains(':'))
            {
                return Err(format!("request target {url:?} is not parseable").into());
            }
            return reply_and_continue(
                stream,
                &request,
                400,
                leftover,
                carry,
                "request target is not an absolute URI",
            )
            .await;
        }
        if !request.upgrade_requested {
            // mihomo answers 400 for an empty `URL.Scheme` (origin-form, a
            // request that is not a proxy request) and sends every other
            // scheme through `http.Client`, which only speaks `http`/`https`
            // and fails `ftp://`, `ws://` ... as 502. This listener does not
            // originate TLS, so `https://` is refused with the same 502
            // instead of forwarding plaintext to port 443. Upgrade requests
            // (`handleUpgrade`) ignore the scheme and dial the Host.
            match scheme {
                None => {
                    return reply_and_continue(
                        stream,
                        &request,
                        400,
                        leftover,
                        carry,
                        "origin-form request is not a proxy request",
                    )
                    .await;
                }
                Some(scheme) if !scheme.eq_ignore_ascii_case("http") => {
                    return reply_and_continue(
                        stream,
                        &request,
                        502,
                        leftover,
                        carry,
                        "unsupported protocol scheme",
                    )
                    .await;
                }
                Some(_) => {}
            }
        }
        // `host_header` yields None for a duplicated Host (RFC 9110 §5.4
        // permits refusing it outright, issue #869) — refuse it here so an
        // absolute-form request cannot smuggle the ambiguous pair through.
        if request
            .headers
            .iter()
            .filter(|header| header.name.eq_ignore_ascii_case(b"host"))
            .nth(1)
            .is_some()
        {
            return reply_and_continue(
                stream,
                &request,
                400,
                leftover,
                carry,
                "duplicate Host header",
            )
            .await;
        }
        // `parse_host_port` hands a port-0 authority (`Host: x:0`) back
        // with an empty host, so it dies on the hostname gate below.
        let (host, port) = match host_header(&request) {
            Some(authority) => parse_host_port(authority, 80),
            None if origin_form => ("", 0),
            None => parse_url_host_port(url),
        };
        if !meow_common::is_routable_host(host) {
            return reply_and_continue(
                stream,
                &request,
                400,
                leftover,
                carry,
                "request target has no valid host",
            )
            .await;
        }

        let mut metadata = Metadata {
            network: Network::Tcp,
            conn_type: ConnType::Http,
            src_ip: Some(src_addr.ip()),
            src_port: src_addr.port(),
            // Same IP-literal handling as the CONNECT path above, so plain
            // HTTP proxied to a raw IP still matches IP-CIDR / GEOIP rules.
            dst_ip: host_to_ip(host),
            host: Metadata::lower_host(host),
            dst_port: port,
            in_name: in_name.into(),
            in_port,
            in_user: in_user.as_deref().map(Into::into),
            dscp: Some(0),
            ..Default::default()
        };
        // The named listener's `proxy:`/`rule:` override stamps before the
        // sniff and the route scan (upstream Additions order).
        if let Some(ov) = route_override {
            ov.apply(&mut metadata);
        }

        // For plain HTTP, sniff_http on the already-read buffer so IP-literal
        // destinations still benefit from Host-header routing.
        if let Some(rt) = sniffer {
            if let Some(sniffed) = meow_common::sniffer::sniff_http(&request_buf) {
                rt.maybe_apply_sniff(&sniffed, &mut metadata);
            }
        }

        debug!("HTTP {} to {}:{}", method, host, port);

        let inner = tunnel.inner();
        if matches!(
            inner.pre_handle_metadata(&mut metadata),
            meow_tunnel::PreHandleVerdict::Drop
        ) {
            return reply_and_continue(
                stream,
                &request,
                502,
                leftover,
                carry,
                "unmapped fake-ip destination",
            )
            .await;
        }
        let admission = inner.tcp_admission();
        let Some(target) = inner.resolve_proxy_lazy(&mut metadata).await else {
            return reply_and_continue(stream, &request, 502, leftover, carry, "no matching rule")
                .await;
        };

        info!(
            "{} --> {} match {} using {}",
            metadata.source_address(),
            metadata.remote_address(),
            MatchedRule::new(
                &target.rule_name,
                &target.rule_payload,
                target.adapter.name()
            ),
            UsingProxy::new(target.adapter.as_ref(), &metadata)
        );

        // `route` pins this generation's dialer registry across the dial
        // (issue #533 review) — released as soon as the dial resolves its
        // chained front hops so a long-lived relay pins nothing.
        let ResolvedTarget {
            adapter: proxy,
            rule_name,
            rule_payload,
            route,
        } = target;
        let mut route = Some(route);

        let Some(_guard) =
            admission.track_named(&metadata, rule_name, rule_payload, proxy.as_ref())
        else {
            return Ok(false);
        };

        keep_connection = _guard
            .run_until_closed(async {
                // mihomo dials through `tunnel.retry` here too: the 502 only
                // goes out once the (up to 10) attempts are spent.
                let dial = with_dial_timeout(
                    proxy.name(),
                    meow_tunnel::dial_with_retry(proxy.as_ref(), &metadata),
                )
                .await;
                drop(route.take());
                match dial {
                    Ok(mut remote) => {
                        // Rewrite the request line: remove the absolute URI scheme+host,
                        // keep the path. Rebuild headers without Proxy-* headers while
                        // preserving all other field bytes exactly.
                        let path = extract_path_from_url(url);
                        let rewritten = rewrite_plain_request(&request, path);

                        // One request per upstream exchange. The bounded client
                        // wrapper forwards exactly this request body, holds any
                        // pipelined request back, and frames the response so its
                        // end is known without the origin closing (mihomo's
                        // Transport sends no `Connection: close` either).
                        remote.write_all(&rewritten).await?;
                        let up = Arc::clone(_guard.counters());
                        // The request head is upload too: written here, not
                        // by the relay below (mihomo counts it as well).
                        inner
                            .stats
                            .record_upload(&up, rewritten.len() as meow_common::atomic::Int);
                        let dn = Arc::clone(_guard.counters());
                        // Relay scratch buffers live on this plain-HTTP path's stack —
                        // zero per-relay heap allocation (ADR-0008). Declared here
                        // (not at the top of handle_http_inner) so the dominant CONNECT
                        // path, which relays via the shared `route_inbound_tcp` helper
                        // and its own stack buffers, does not carry these 8 KiB.
                        let mut relay_buf_up = [0u8; RELAY_BUF_SIZE];
                        let mut relay_buf_dn = [0u8; RELAY_BUF_SIZE];
                        // Keep the response-head scratch out of `handle_http_inner`'s
                        // async frame. CONNECT is the dominant path and must not pay
                        // for storage used only by plain HTTP exchanges.
                        let pass_upstream_shutdown = AtomicBool::new(false);
                        let response_complete = AtomicBool::new(false);
                        let mut client = Box::new(SingleRequestClient::new(
                            stream,
                            &leftover,
                            request.body_kind,
                            request.upgrade_requested,
                            // mihomo `keepAlive`: only `Proxy-Connection: keep-alive`.
                            proxy_connection_keep_alive(&request.headers),
                            method.eq_ignore_ascii_case("HEAD"),
                            &pass_upstream_shutdown,
                            &response_complete,
                        ));
                        // Client EOF should finish the upload direction and arm the
                        // relay linger, but it must not half-close an encrypted proxy
                        // transport before the origin has produced its response. A
                        // validated 101 switches this gate to ordinary tunnel
                        // half-close semantics.
                        let mut remote =
                            ShutdownGate::new(remote, &pass_upstream_shutdown, &response_complete);

                        let outcome = copy_bidirectional_buf_tracked_idle(
                            &mut *client,
                            &mut remote,
                            &mut relay_buf_up,
                            &mut relay_buf_dn,
                            |n| {
                                inner
                                    .stats
                                    .record_upload(&up, n as meow_common::atomic::Int);
                            },
                            |n| {
                                inner
                                    .stats
                                    .record_download(&dn, n as meow_common::atomic::Int);
                            },
                            inner.tcp_idle_timeout(),
                        )
                        .await;
                        // mihomo keeps the client connection only for a complete
                        // exchange the client asked to keep (`Proxy-Connection:
                        // keep-alive`) with a positive Content-Length response.
                        let keep = outcome.is_ok() && client.can_keep_alive();
                        if keep {
                            *carry = client.take_carry();
                        }
                        let sent_response_bytes = client.sent_response_bytes;
                        drop(client);
                        match outcome {
                            Ok((up, down)) => {
                                debug!(
                                    "HTTP single-request relay closed: up={up} down={down} keep-alive={keep}"
                                );
                            }
                            Err(e) => {
                                debug!("HTTP single-request relay error: {}", e);
                                // A response head the proxy rejects (oversized,
                                // malformed, invalid status line) aborts the relay
                                // before anything reached the client. Turn that into
                                // an explicit 502 rather than a silent connection
                                // close; once response bytes have flowed, appending
                                // an error would corrupt the stream instead.
                                if !sent_response_bytes {
                                    let _ = write_go_status(stream, request.version, 502, false, false).await;
                                }
                            }
                        }
                        return Ok::<bool, Box<dyn std::error::Error + Send + Sync>>(keep);
                    }
                    Err(e) => {
                        warn!("{}:{} HTTP dial error: {}", host, port, e);
                        let keep = proxy_connection_keep_alive(&request.headers);
                        write_go_status(stream, request.version, 502, false, keep).await?;
                        if keep {
                            *carry = leftover.clone();
                            return Ok(true);
                        }
                    }
                }
                Ok::<bool, Box<dyn std::error::Error + Send + Sync>>(false)
            })
            .await
            .unwrap_or(Ok(false))?;
        // _guard drops here, removing the entry from Statistics.
    }

    Ok(keep_connection)
}

/// Locate `b"\r\n\r\n"` in `buf` and return the index of the first `\r`.
fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Return true once a CR or LF can no longer be part of a CRLF pair. A final
/// CR is left undecided because its LF may arrive in the next socket read.
fn has_bare_line_ending(buf: &[u8]) -> bool {
    bare_line_ending_from(buf, 0)
}

/// [`has_bare_line_ending`] resuming at `start`. Bytes before `start` are still
/// read as context — the predicate for index `i` inspects `buf[i - 1]` and
/// `buf[i + 1]` — so a caller that already scanned a prefix passes the index of
/// its last (possibly undecided) byte rather than 0.
fn bare_line_ending_from(buf: &[u8], start: usize) -> bool {
    if start >= buf.len() {
        return false;
    }
    buf[start..].iter().enumerate().any(|(offset, byte)| {
        let index = start + offset;
        match *byte {
            b'\n' => index == 0 || buf[index - 1] != b'\r',
            b'\r' => index + 1 < buf.len() && buf[index + 1] != b'\n',
            _ => false,
        }
    })
}

#[derive(Debug)]
struct HeaderField<'a> {
    name: &'a [u8],
    value: &'a [u8],
    raw: &'a [u8],
}

/// Header fields stay heap-backed on purpose. `RequestHead` is held across the
/// dial await, so it sits in the per-connection future frame — inlining 32
/// fields would add ~1.5 KiB there for every connection, CONNECT included,
/// which costs more than the one allocation it saves (ADR-0011).
#[derive(Debug)]
struct RequestHead<'a> {
    method: &'a str,
    target: &'a str,
    version: &'a str,
    headers: Vec<HeaderField<'a>>,
    body_kind: RequestBodyKind,
    upgrade_requested: bool,
}

/// Split a header block on CRLF without allocating a line vector.
struct CrlfLines<'a> {
    remaining: Option<&'a [u8]>,
}

impl<'a> Iterator for CrlfLines<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let remaining = self.remaining?;
        match remaining.windows(2).position(|window| window == b"\r\n") {
            Some(end) => {
                self.remaining = Some(&remaining[end + 2..]);
                Some(&remaining[..end])
            }
            None => {
                self.remaining = None;
                Some(remaining)
            }
        }
    }
}

/// Go `ParseHTTPVersion`: `HTTP/<digits>.<digits>`; mihomo forwards every
/// accepted version as HTTP/1.1.
fn is_http_version(version: &str) -> bool {
    version.strip_prefix("HTTP/").is_some_and(|rest| {
        rest.split_once('.').is_some_and(|(major, minor)| {
            !major.is_empty()
                && !minor.is_empty()
                && major.len() <= 9
                && minor.len() <= 9
                && major
                    .bytes()
                    .chain(minor.bytes())
                    .all(|b| b.is_ascii_digit())
        })
    })
}

/// Request-head faults mihomo's `ReadRequest` also rejects: the connection
/// closes without a byte (the 400 pages only exist for the strictness this
/// listener adds on top: bare LF, ambiguous framing, oversized heads).
fn closes_silently_like_go(error: &str) -> bool {
    matches!(
        error,
        "invalid HTTP request line"
            | "HTTP header missing colon"
            | "invalid HTTP header name"
            | "invalid Content-Length"
    )
}

/// Split a request line into `(method, target, version)`, refusing what
/// Go's `ReadRequest` refuses (it then closes without a reply).
fn split_request_line(request_line: &[u8]) -> Result<(&str, &str, &str), &'static str> {
    let request_line =
        std::str::from_utf8(request_line).map_err(|_| "non-ASCII HTTP request line")?;
    if !request_line.is_ascii() {
        return Err("non-ASCII HTTP request line");
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty()
        || target.is_empty()
        || version.is_empty()
        || parts.next().is_some()
        || !method.as_bytes().iter().copied().all(is_tchar)
        || !target.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        || !is_http_version(version)
    {
        return Err("invalid HTTP request line");
    }
    Ok((method, target, version))
}

/// Whether the head's first line, cut at its first line feed (a lone `\n`
/// ends it as readily as `\r\n` for Go's `textproto.ReadLine`), is a request
/// line Go would parse. A bare-LF head that fails here dies silently in Go.
fn first_line_parses(head: &[u8]) -> bool {
    let end = head
        .iter()
        .position(|&byte| byte == b'\n')
        .unwrap_or(head.len());
    let line = head[..end].strip_suffix(b"\r").unwrap_or(&head[..end]);
    split_request_line(line).is_ok()
}

fn parse_request_head(head: &[u8]) -> Result<RequestHead<'_>, &'static str> {
    if !head.ends_with(b"\r\n\r\n") || has_bare_line_ending(head) {
        return Err("invalid HTTP line ending");
    }

    let mut lines = CrlfLines {
        remaining: Some(&head[..head.len() - 4]),
    };
    let request_line = lines.next().ok_or("empty HTTP request")?;
    let (method, target, version) = split_request_line(request_line)?;

    let mut headers = Vec::new();
    for line in lines {
        let colon = line
            .iter()
            .position(|byte| *byte == b':')
            .ok_or("HTTP header missing colon")?;
        let (name, value_with_colon) = line.split_at(colon);
        if name.is_empty() || !name.iter().copied().all(is_tchar) {
            return Err("invalid HTTP header name");
        }
        let value = &value_with_colon[1..];
        if !value
            .iter()
            .all(|byte| *byte == b'\t' || (*byte >= 0x20 && *byte != 0x7f))
        {
            return Err("invalid HTTP header value");
        }
        headers.push(HeaderField {
            name,
            value,
            raw: line,
        });
    }
    let body_kind = validate_message_framing(&headers, version)?;
    validate_connection_options(&headers)?;
    let upgrade_requested = validate_upgrade_request(&headers, body_kind, version)?;

    Ok(RequestHead {
        method,
        target,
        version,
        headers,
        body_kind,
        upgrade_requested,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RequestBodyKind {
    None,
    ContentLength(u64),
    Chunked,
}

fn validate_message_framing(
    headers: &[HeaderField<'_>],
    version: &str,
) -> Result<RequestBodyKind, &'static str> {
    let mut content_length = None;
    let mut has_content_length = false;
    let mut transfer_codings = Vec::new();

    for header in headers {
        if header.name.eq_ignore_ascii_case(b"content-length") {
            has_content_length = true;
            for value in header.value.split(|byte| *byte == b',') {
                let value = trim_ows(value);
                if value.is_empty() {
                    return Err("invalid Content-Length");
                }
                let parsed = value.iter().try_fold(0u64, |length, byte| {
                    byte.is_ascii_digit()
                        .then(|| length.checked_mul(10)?.checked_add(u64::from(*byte - b'0')))
                        .flatten()
                });
                let parsed = parsed.ok_or("invalid Content-Length")?;
                if content_length.is_some_and(|length| length != parsed) {
                    return Err("conflicting Content-Length values");
                }
                content_length = Some(parsed);
            }
        } else if header.name.eq_ignore_ascii_case(b"transfer-encoding") {
            parse_transfer_codings(header.value, &mut transfer_codings)?;
        }
    }

    if has_content_length && !transfer_codings.is_empty() {
        return Err("Transfer-Encoding with Content-Length is ambiguous");
    }
    if !transfer_codings.is_empty() {
        // RFC 9112 §6.1: Transfer-Encoding must not be sent on an HTTP/1.0
        // message. Recipients that ignore it there read no body at all and
        // treat the chunked payload as a new request — a desync primitive.
        if version == "HTTP/1.0" {
            return Err("Transfer-Encoding on an HTTP/1.0 request");
        }
        let chunked_count = transfer_codings
            .iter()
            .filter(|coding| coding.name.eq_ignore_ascii_case(b"chunked"))
            .count();
        if chunked_count != 1
            || !transfer_codings.last().is_some_and(|coding| {
                coding.name.eq_ignore_ascii_case(b"chunked") && !coding.has_parameters
            })
        {
            return Err("invalid request Transfer-Encoding");
        }
        return Ok(RequestBodyKind::Chunked);
    }
    Ok(content_length.map_or(RequestBodyKind::None, RequestBodyKind::ContentLength))
}

#[derive(Debug)]
struct TransferCoding<'a> {
    name: &'a [u8],
    has_parameters: bool,
}

/// Parse the RFC 9110 transfer-coding list without treating commas inside a
/// quoted parameter value as list separators.
fn parse_transfer_codings<'a>(
    value: &'a [u8],
    codings: &mut Vec<TransferCoding<'a>>,
) -> Result<(), &'static str> {
    let mut cursor = 0;
    skip_ows(value, &mut cursor);

    loop {
        let name = parse_token(value, &mut cursor).ok_or("invalid Transfer-Encoding")?;
        let mut has_parameters = false;

        loop {
            skip_ows(value, &mut cursor);
            if value.get(cursor) != Some(&b';') {
                break;
            }
            has_parameters = true;
            cursor += 1;
            skip_ows(value, &mut cursor);
            parse_token(value, &mut cursor).ok_or("invalid Transfer-Encoding parameter")?;
            skip_ows(value, &mut cursor);
            if value.get(cursor) != Some(&b'=') {
                return Err("invalid Transfer-Encoding parameter");
            }
            cursor += 1;
            skip_ows(value, &mut cursor);
            if value.get(cursor) == Some(&b'"') {
                parse_quoted_string(value, &mut cursor)?;
            } else {
                parse_token(value, &mut cursor)
                    .ok_or("invalid Transfer-Encoding parameter value")?;
            }
        }

        codings.push(TransferCoding {
            name,
            has_parameters,
        });
        skip_ows(value, &mut cursor);
        match value.get(cursor) {
            None => return Ok(()),
            Some(b',') => {
                cursor += 1;
                skip_ows(value, &mut cursor);
                if cursor == value.len() {
                    return Err("invalid Transfer-Encoding");
                }
            }
            _ => return Err("invalid Transfer-Encoding"),
        }
    }
}

fn parse_token<'a>(value: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let start = *cursor;
    while value.get(*cursor).is_some_and(|byte| is_tchar(*byte)) {
        *cursor += 1;
    }
    (*cursor != start).then_some(&value[start..*cursor])
}

fn parse_quoted_string(value: &[u8], cursor: &mut usize) -> Result<(), &'static str> {
    debug_assert_eq!(value.get(*cursor), Some(&b'"'));
    *cursor += 1;
    loop {
        match value.get(*cursor).copied() {
            Some(b'"') => {
                *cursor += 1;
                return Ok(());
            }
            Some(b'\\') => {
                *cursor += 1;
                let escaped = value
                    .get(*cursor)
                    .copied()
                    .ok_or("unterminated Transfer-Encoding quoted string")?;
                if !matches!(escaped, b'\t' | b' '..=b'~' | 0x80..=0xff) {
                    return Err("invalid Transfer-Encoding quoted pair");
                }
                *cursor += 1;
            }
            Some(b'\t' | b' ' | b'!' | b'#'..=b'[' | b']'..=b'~' | 0x80..=0xff) => {
                *cursor += 1;
            }
            Some(_) => return Err("invalid Transfer-Encoding quoted string"),
            None => return Err("unterminated Transfer-Encoding quoted string"),
        }
    }
}

fn skip_ows(value: &[u8], cursor: &mut usize) {
    while value
        .get(*cursor)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        *cursor += 1;
    }
}

const CONNECTION_CLOSE_HEADER: &[u8] = b"Connection: close\r\n";
const GO_USER_AGENT_HEADER: &[u8] = b"User-Agent: Go-http-client/1.1\r\n";
/// mihomo `listener/http/proxy.go`: the three fields set on a response that
/// leaves the client connection open.
const CONNECTION_KEEP_ALIVE_HEADERS: &[u8] =
    b"Connection: keep-alive\r\nProxy-Connection: keep-alive\r\nKeep-Alive: timeout=4\r\n";
const MAX_RESPONSE_HEADERS: usize = 8192;
const RESPONSE_BUFFER_SIZE: usize = MAX_RESPONSE_HEADERS + CONNECTION_KEEP_ALIVE_HEADERS.len();
const MAX_CHUNK_LINE: usize = 8192;
const MAX_TRAILERS: usize = 8192;
const CLIENT_DISCARD_BUFFER_SIZE: usize = 1024;
const MAX_DISCARDED_CLIENT_BYTES: usize = 64 * 1024;
const MAX_HELD_UPGRADE_BYTES: usize = 64 * 1024;

/// Preserve the upstream write half when the client finishes its request.
///
/// Some outbound adapters translate `poll_shutdown` into a protocol-level
/// close (for example TLS `close_notify`). The HTTP relay still needs the
/// client-to-origin direction to reach `Cycle::Done` so its half-close linger
/// can reap a silent origin, but closing the adapter here can prevent that
/// origin from sending the response. The owned stream is dropped normally
/// when the response finishes or the linger expires. A successful upgrade (or
/// a declined upgrade whose final response head has arrived) opens the gate so
/// the connection resumes ordinary tunnel half-close behavior.
///
/// Once the response is complete by its own framing (`response_complete`),
/// reads report EOF: an origin that keeps its connection alive never closes,
/// so the relay's response direction would otherwise wait on it forever.
struct ShutdownGate<'gate, T> {
    inner: T,
    pass_shutdown: &'gate AtomicBool,
    response_complete: &'gate AtomicBool,
}

impl<'gate, T> ShutdownGate<'gate, T> {
    fn new(
        inner: T,
        pass_shutdown: &'gate AtomicBool,
        response_complete: &'gate AtomicBool,
    ) -> Self {
        Self {
            inner,
            pass_shutdown,
            response_complete,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ShutdownGate<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.response_complete.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, destination)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ShutdownGate<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        source: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, source)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pass_shutdown.load(Ordering::Acquire) {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        } else {
            // Withholding the protocol-level close must not also withhold the
            // flush that `poll_shutdown` implies. The relay goes straight from
            // reader EOF to `poll_shutdown` without flushing, so a buffering
            // transport (TLS, WebSocket) may still hold tail request-body
            // bytes that would otherwise be silently discarded.
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }
}

struct SingleRequestClient<'stream, 'buffered, 'gate> {
    client: &'stream mut TcpStream,
    buffered: &'buffered [u8],
    buffered_pos: usize,
    body: RequestBodyDecoder,
    client_eof: bool,
    discarded_client_bytes: usize,
    discard_buf: [u8; CLIENT_DISCARD_BUFFER_SIZE],
    held: Vec<u8>,
    held_pos: usize,
    response_done: bool,
    response_buf: [u8; RESPONSE_BUFFER_SIZE],
    response_len: usize,
    response_pos: usize,
    response_state: ResponseWriteState,
    sent_response_bytes: bool,
    upgrade_requested: bool,
    upgrade_declined: bool,
    pass_upstream_shutdown: &'gate AtomicBool,
    /// Client sent `Proxy-Connection: keep-alive` (mihomo `keepAlive`).
    keep_requested: bool,
    head_request: bool,
    /// Framing of the final response, known once its head is parsed.
    response_body: ResponseBody,
    /// The head advertised keep-alive (`keepAlive && Content-Length > 0`).
    keep_advertised: bool,
    /// The response framing could not be followed (malformed chunking); the
    /// remainder is relayed until the origin closes.
    framing_lost: bool,
    response_complete: &'gate AtomicBool,
    /// Client bytes after this request's boundary: the next request when the
    /// connection is kept alive, dropped otherwise.
    carry_out: Vec<u8>,
}

impl<'stream, 'buffered, 'gate> SingleRequestClient<'stream, 'buffered, 'gate> {
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is an independent per-request value; bundling them only renames the list"
    )]
    fn new(
        client: &'stream mut TcpStream,
        buffered: &'buffered [u8],
        body_kind: RequestBodyKind,
        upgrade_requested: bool,
        keep_requested: bool,
        head_request: bool,
        pass_upstream_shutdown: &'gate AtomicBool,
        response_complete: &'gate AtomicBool,
    ) -> Self {
        Self {
            client,
            buffered,
            buffered_pos: 0,
            body: RequestBodyDecoder::new(body_kind),
            client_eof: false,
            discarded_client_bytes: 0,
            discard_buf: [0; CLIENT_DISCARD_BUFFER_SIZE],
            held: Vec::new(),
            held_pos: 0,
            response_done: false,
            response_buf: [0; RESPONSE_BUFFER_SIZE],
            response_len: 0,
            response_pos: 0,
            response_state: ResponseWriteState::Head,
            sent_response_bytes: false,
            upgrade_requested,
            upgrade_declined: false,
            pass_upstream_shutdown,
            keep_requested,
            head_request,
            response_body: ResponseBody::UntilClose,
            keep_advertised: false,
            framing_lost: false,
            response_complete,
            carry_out: Vec::new(),
        }
    }

    /// The exchange finished cleanly and the client asked to keep the
    /// connection: the response was fully framed, the request fully read.
    fn can_keep_alive(&self) -> bool {
        self.keep_advertised
            && !self.upgrade_requested
            && !self.framing_lost
            && self.body.is_done()
            && self.response_complete.load(Ordering::Acquire)
    }

    fn take_carry(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.carry_out)
    }

    /// The response ended by its own framing: finish the request direction
    /// and let the relay's response direction see EOF from the origin.
    fn complete_response(&mut self, cx: &mut Context<'_>) {
        self.response_done = true;
        self.response_complete.store(true, Ordering::Release);
        cx.waker().wake_by_ref();
    }

    fn poll_drain_response(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.response_pos < self.response_len {
            match Pin::new(&mut *self.client)
                .poll_write(cx, &self.response_buf[self.response_pos..self.response_len])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to HTTP proxy client",
                    )));
                }
                Poll::Ready(Ok(written)) => {
                    self.response_pos += written;
                    self.sent_response_bytes = true;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }

        self.response_len = 0;
        self.response_pos = 0;
        self.response_state = match self.response_state {
            ResponseWriteState::InterimPending => ResponseWriteState::Head,
            ResponseWriteState::FinalPending => {
                if self.upgrade_declined {
                    // A non-101 response can otherwise leave both sides
                    // waiting on an upstream keep-alive connection: the
                    // client was promised close semantics, but the upgrade
                    // request could not also ask the origin to close. Once
                    // the final head is delivered, half-close the request
                    // side so the origin finishes and closes its response.
                    self.pass_upstream_shutdown.store(true, Ordering::Release);
                    cx.waker().wake_by_ref();
                }
                if self.response_body.is_done() {
                    self.complete_response(cx);
                }
                ResponseWriteState::Streaming
            }
            ResponseWriteState::UpgradePending => {
                self.pass_upstream_shutdown.store(true, Ordering::Release);
                cx.waker().wake_by_ref();
                ResponseWriteState::Upgraded
            }
            state => state,
        };
        Poll::Ready(Ok(()))
    }

    fn prepare_response_head(&mut self) -> io::Result<()> {
        if has_bare_line_ending(&self.response_buf[..self.response_len]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bare CR or LF in upstream response headers",
            ));
        }
        let status = parse_response_status(&self.response_buf[..self.response_len])?;
        self.response_pos = 0;
        if (100..200).contains(&status) && status != 101 {
            // Interim heads previously passed through verbatim, leaking
            // origin hop-by-hop fields (Connection, Keep-Alive, nominated
            // headers) that contradict the close semantics of the final head.
            self.response_len = rewrite_response_head_in_place(
                &mut self.response_buf,
                self.response_len,
                ResponseConnection::Interim,
            )?;
            self.response_state = ResponseWriteState::InterimPending;
            return Ok(());
        }

        if status == 101 {
            if !self.upgrade_requested || !self.body.is_done() {
                return Err(invalid_data("unexpected upstream 101 response"));
            }
            validate_upgrade_response(&self.response_buf[..self.response_len])?;
            self.response_len = rewrite_response_head_in_place(
                &mut self.response_buf,
                self.response_len,
                ResponseConnection::Upgrade,
            )?;
            self.response_state = ResponseWriteState::UpgradePending;
        } else {
            self.upgrade_declined = self.upgrade_requested;
            let framing = response_framing(
                &self.response_buf[..self.response_len],
                status,
                self.head_request,
            )?;
            self.response_body = framing.body;
            // mihomo: `resp.Close = true` unless `keepAlive`; with `keepAlive`
            // a positive Content-Length forces it open, otherwise the
            // origin's own close decision stands.
            self.keep_advertised = self.keep_requested
                && !self.upgrade_requested
                && (framing.content_length.is_some_and(|length| length > 0)
                    || !framing.origin_closes);
            self.response_len = rewrite_response_head_in_place(
                &mut self.response_buf,
                self.response_len,
                if self.keep_advertised {
                    ResponseConnection::KeepAlive
                } else {
                    ResponseConnection::Close
                },
            )?;
            self.response_state = ResponseWriteState::FinalPending;
        }
        Ok(())
    }

    fn record_discarded_client_bytes(&mut self, count: usize) -> io::Result<()> {
        self.discarded_client_bytes = self
            .discarded_client_bytes
            .checked_add(count)
            .ok_or_else(|| invalid_data("discarded client bytes overflow"))?;
        if self.discarded_client_bytes > MAX_DISCARDED_CLIENT_BYTES {
            return Err(invalid_data(
                "too many client bytes after the request boundary",
            ));
        }
        Ok(())
    }

    /// Drain bytes after the framed request without forwarding them upstream.
    ///
    /// Before the response completes, reaching the client's FIN lets the
    /// upload relay direction finish and arms its idle linger. After the
    /// response completes, drain everything already queued and finish as soon
    /// as the socket becomes idle so ordinary keep-alive clients close
    /// promptly. The total discard cap prevents an attacker from turning this
    /// cleanup path into an unbounded read loop.
    fn poll_discard_after_body(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.buffered_pos < self.buffered.len() {
            let discarded = self.buffered.len() - self.buffered_pos;
            if let Err(error) = self.record_discarded_client_bytes(discarded) {
                return Poll::Ready(Err(error));
            }
            self.carry_out
                .extend_from_slice(&self.buffered[self.buffered_pos..]);
            self.buffered_pos = self.buffered.len();
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if self.client_eof {
            return Poll::Ready(Ok(()));
        }
        if self.discarded_client_bytes == MAX_DISCARDED_CLIENT_BYTES {
            return Poll::Ready(Err(invalid_data(
                "too many client bytes after the request boundary",
            )));
        }

        let available =
            (MAX_DISCARDED_CLIENT_BYTES - self.discarded_client_bytes).min(self.discard_buf.len());
        let mut discard = ReadBuf::new(&mut self.discard_buf[..available]);
        match Pin::new(&mut *self.client).poll_read(cx, &mut discard) {
            Poll::Ready(Ok(())) if discard.filled().is_empty() => {
                self.client_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => {
                let count = discard.filled().len();
                if let Err(error) = self.record_discarded_client_bytes(count) {
                    return Poll::Ready(Err(error));
                }
                self.carry_out.extend_from_slice(&self.discard_buf[..count]);
                // The socket returned data rather than registering our waker.
                // Re-poll on a fresh task turn to keep draining without an
                // unbounded loop in one `poll_read` call.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending if self.response_done => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Consume early client protocol bytes into a bounded hold while the
    /// origin decides the Upgrade. Reading them (rather than leaving them in
    /// the kernel receive queue) keeps the client's FIN observable, so an
    /// abandoned handshake still completes the upload relay direction and
    /// arms the half-close linger instead of pinning the connection on a
    /// silent origin forever. The held bytes are replayed by `poll_read` only
    /// after a validated `101`; a declined upgrade drops them unforwarded.
    fn poll_hold_before_upgrade(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.client_eof {
            return Poll::Ready(Ok(()));
        }
        let capacity = MAX_HELD_UPGRADE_BYTES - self.held.len();
        if capacity == 0 {
            return Poll::Ready(Err(invalid_data(
                "too many client bytes before the upgrade decision",
            )));
        }

        let available = capacity.min(self.discard_buf.len());
        let mut staged = ReadBuf::new(&mut self.discard_buf[..available]);
        match Pin::new(&mut *self.client).poll_read(cx, &mut staged) {
            Poll::Ready(Ok(())) if staged.filled().is_empty() => {
                self.client_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(())) => {
                self.held.extend_from_slice(staged.filled());
                // The socket returned data rather than registering our waker.
                // Re-poll on a fresh task turn to keep the FIN observable
                // without an unbounded loop in one `poll_read` call.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for SingleRequestClient<'_, '_, '_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let initially_filled = destination.filled().len();

        loop {
            if this.response_state == ResponseWriteState::Upgraded {
                if this.buffered_pos < this.buffered.len() {
                    let available = destination
                        .remaining()
                        .min(this.buffered.len() - this.buffered_pos);
                    destination.put_slice(
                        &this.buffered[this.buffered_pos..this.buffered_pos + available],
                    );
                    this.buffered_pos += available;
                    return Poll::Ready(Ok(()));
                }
                if this.held_pos < this.held.len() {
                    let available = destination.remaining().min(this.held.len() - this.held_pos);
                    destination.put_slice(&this.held[this.held_pos..this.held_pos + available]);
                    this.held_pos += available;
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut *this.client).poll_read(cx, destination);
            }
            if this.upgrade_declined && this.response_state == ResponseWriteState::Streaming {
                return Poll::Ready(Ok(()));
            }

            // A final response may legitimately end before the client sends
            // the declared request body (for example, an early 413). Once the
            // upstream response has closed, stop the upload direction too so
            // the relay does not retain the connection until its half-close
            // linger expires while waiting for body bytes that are no longer
            // useful.
            if this.response_done && !this.body.is_done() {
                return Poll::Ready(Ok(()));
            }
            if this.body.is_done() {
                if destination.filled().len() != initially_filled {
                    return Poll::Ready(Ok(()));
                }
                if this.upgrade_requested
                    && matches!(
                        this.response_state,
                        ResponseWriteState::Head
                            | ResponseWriteState::InterimPending
                            | ResponseWriteState::UpgradePending
                    )
                {
                    return this.poll_hold_before_upgrade(cx);
                }
                return this.poll_discard_after_body(cx);
            }
            if destination.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            if this.buffered_pos < this.buffered.len() {
                let available = destination
                    .remaining()
                    .min(this.buffered.len() - this.buffered_pos);
                let source = &this.buffered[this.buffered_pos..this.buffered_pos + available];
                let consumed = match this.body.consume_slice(source) {
                    Ok(consumed) => consumed,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                destination.put_slice(&source[..consumed]);
                this.buffered_pos += consumed;
                continue;
            }

            let mut socket_read = destination.take(destination.remaining());
            match Pin::new(&mut *this.client).poll_read(cx, &mut socket_read) {
                Poll::Ready(Ok(())) if socket_read.filled().is_empty() => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "request body ended before its framing boundary",
                    )));
                }
                Poll::Ready(Ok(())) => {
                    let initialized = socket_read.initialized().len();
                    let filled = socket_read.filled().len();
                    let consumed = match this.body.consume_slice(socket_read.filled()) {
                        Ok(consumed) => consumed,
                        Err(error) => return Poll::Ready(Err(error)),
                    };
                    let discarded = filled - consumed;
                    this.carry_out
                        .extend_from_slice(&socket_read.filled()[consumed..]);
                    // `take` does not propagate the child ReadBuf's initialized
                    // length back to its parent. Record it before advancing so
                    // this adapter remains correct even if called with an
                    // initially-uninitialized destination.
                    unsafe { destination.assume_init(initialized) };
                    if let Err(error) = this.record_discarded_client_bytes(discarded) {
                        return Poll::Ready(Err(error));
                    }
                    destination.advance(consumed);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if destination.filled().len() != initially_filled => {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SingleRequestClient<'_, '_, '_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        source: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match this.response_state {
                ResponseWriteState::InterimPending
                | ResponseWriteState::FinalPending
                | ResponseWriteState::UpgradePending => match this.poll_drain_response(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => return Poll::Pending,
                },
                ResponseWriteState::Upgraded => {
                    return Pin::new(&mut *this.client).poll_write(cx, source);
                }
                ResponseWriteState::Streaming => {
                    if source.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    if this.response_body.is_done() {
                        // Bytes past the response's own end are not part of
                        // any response this client is waiting for.
                        return Poll::Ready(Ok(source.len()));
                    }
                    let scan = this.response_body.scan(source);
                    let take = if scan.malformed {
                        this.framing_lost = true;
                        this.response_body = ResponseBody::UntilClose;
                        source.len()
                    } else {
                        scan.take
                    };
                    return match Pin::new(&mut *this.client).poll_write(cx, &source[..take]) {
                        Poll::Ready(Ok(written)) => {
                            this.response_body.advance(&source[..written]);
                            if this.response_body.is_done() {
                                this.complete_response(cx);
                            }
                            Poll::Ready(Ok(written))
                        }
                        other => other,
                    };
                }
                ResponseWriteState::Head => {
                    if source.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let available = MAX_RESPONSE_HEADERS.saturating_sub(this.response_len);
                    if available == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "upstream response headers are too large",
                        )));
                    }
                    let old_len = this.response_len;
                    let copied = available.min(source.len());
                    this.response_buf[old_len..old_len + copied].copy_from_slice(&source[..copied]);
                    this.response_len += copied;

                    let search_start = old_len.saturating_sub(3);
                    if let Some(marker) =
                        find_crlf_crlf(&this.response_buf[search_start..this.response_len])
                            .map(|relative| search_start + relative)
                    {
                        let head_end = marker + 4;
                        let consumed = head_end - old_len;
                        this.response_len = head_end;
                        if let Err(error) = this.prepare_response_head() {
                            return Poll::Ready(Err(error));
                        }
                        return Poll::Ready(Ok(consumed));
                    }
                    return Poll::Ready(Ok(copied));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(
            this.response_state,
            ResponseWriteState::InterimPending
                | ResponseWriteState::FinalPending
                | ResponseWriteState::UpgradePending
        ) {
            match this.poll_drain_response(cx) {
                Poll::Ready(Ok(())) => {}
                result => return result,
            }
        }
        Pin::new(&mut *this.client).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(
            this.response_state,
            ResponseWriteState::InterimPending
                | ResponseWriteState::FinalPending
                | ResponseWriteState::UpgradePending
        ) {
            match this.poll_drain_response(cx) {
                Poll::Ready(Ok(())) => {}
                result => return result,
            }
        }
        if this.response_state == ResponseWriteState::Head {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed before its final response headers completed",
            )));
        }
        if !this.response_done {
            this.response_done = true;
            cx.waker().wake_by_ref();
        }
        if this.can_keep_alive() {
            // The client connection stays open for its next request.
            return Pin::new(&mut *this.client).poll_flush(cx);
        }
        Pin::new(&mut *this.client).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResponseWriteState {
    Head,
    InterimPending,
    FinalPending,
    UpgradePending,
    Streaming,
    Upgraded,
}

/// How the final response's body ends (RFC 9112 section 6.3).
#[derive(Clone)]
enum ResponseBody {
    Length(u64),
    Chunked(ChunkState),
    /// No framing: the body runs until the origin closes.
    UntilClose,
    Done,
}

struct ResponseScan {
    /// Leading bytes of the scanned slice that belong to this response.
    take: usize,
    /// The chunked framing is malformed within the slice.
    malformed: bool,
}

impl ResponseBody {
    fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    /// Dry-run `source` against the framing without committing any state, so
    /// a partial client write can be re-driven with the unwritten remainder.
    fn scan(&self, source: &[u8]) -> ResponseScan {
        match self {
            Self::Length(remaining) => ResponseScan {
                take: u64::min(*remaining, source.len() as u64) as usize,
                malformed: false,
            },
            Self::Chunked(state) => {
                let mut probe = state.clone();
                for (index, &byte) in source.iter().enumerate() {
                    match probe.consume(byte) {
                        Ok(false) => {}
                        Ok(true) => {
                            return ResponseScan {
                                take: index + 1,
                                malformed: false,
                            }
                        }
                        Err(_) => {
                            return ResponseScan {
                                take: source.len(),
                                malformed: true,
                            }
                        }
                    }
                }
                ResponseScan {
                    take: source.len(),
                    malformed: false,
                }
            }
            Self::UntilClose | Self::Done => ResponseScan {
                take: if self.is_done() { 0 } else { source.len() },
                malformed: false,
            },
        }
    }

    /// Commit `written` bytes (already validated by [`Self::scan`]).
    fn advance(&mut self, written: &[u8]) {
        match self {
            Self::Length(remaining) => {
                *remaining -= written.len() as u64;
                if *remaining == 0 {
                    *self = Self::Done;
                }
            }
            Self::Chunked(state) => {
                for &byte in written {
                    match state.consume(byte) {
                        Ok(false) => {}
                        Ok(true) => {
                            *self = Self::Done;
                            return;
                        }
                        Err(_) => {
                            *self = Self::UntilClose;
                            return;
                        }
                    }
                }
            }
            Self::UntilClose | Self::Done => {}
        }
    }
}

struct ResponseFraming {
    body: ResponseBody,
    /// Content-Length as Go's transport reports it (`None` for chunked /
    /// unframed bodies).
    content_length: Option<u64>,
    /// Go `Response.Close`: the origin said `Connection: close`, spoke
    /// HTTP/1.0 without `keep-alive`, or delimited the body by closing.
    origin_closes: bool,
}

/// Body framing of a final response head, as Go's `ReadResponse` derives it.
fn response_framing(head: &[u8], status: u16, head_request: bool) -> io::Result<ResponseFraming> {
    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut has_transfer_encoding = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let http_1_0 = head.starts_with(b"HTTP/1.0");
    for_each_response_header(head, |name, value| {
        if head[name.clone()].eq_ignore_ascii_case(b"connection") {
            for option in head[value.clone()].split(|byte| *byte == b',') {
                let option = trim_ows(option);
                connection_close |= option.eq_ignore_ascii_case(b"close");
                connection_keep_alive |= option.eq_ignore_ascii_case(b"keep-alive");
            }
        }
        if head[name.clone()].eq_ignore_ascii_case(b"content-length") {
            for part in head[value].split(|byte| *byte == b',') {
                let part = trim_ows(part);
                let parsed = (!part.is_empty())
                    .then(|| {
                        part.iter().try_fold(0u64, |length, byte| {
                            byte.is_ascii_digit()
                                .then(|| {
                                    length.checked_mul(10)?.checked_add(u64::from(*byte - b'0'))
                                })
                                .flatten()
                        })
                    })
                    .flatten()
                    .ok_or_else(|| invalid_data("invalid upstream Content-Length"))?;
                if content_length.is_some_and(|length| length != parsed) {
                    return Err(invalid_data("conflicting upstream Content-Length values"));
                }
                content_length = Some(parsed);
            }
        } else if head[name].eq_ignore_ascii_case(b"transfer-encoding") {
            has_transfer_encoding = true;
            // Chunked must be the final coding to frame the body.
            chunked = head[value]
                .rsplit(|byte| *byte == b',')
                .map(trim_ows)
                .find(|coding| !coding.is_empty())
                .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"));
        }
        Ok(())
    })?;

    let header_close = connection_close || (http_1_0 && !connection_keep_alive);
    let (body, content_length) = if (100..200).contains(&status) || status == 204 || status == 304 {
        (ResponseBody::Done, Some(0))
    } else if head_request {
        // A HEAD response carries the headers of the GET it stands for but
        // no body; Go keeps the advertised length for the keep-alive check.
        (ResponseBody::Done, content_length)
    } else if has_transfer_encoding {
        if chunked {
            (ResponseBody::Chunked(ChunkState::size_line()), None)
        } else {
            (ResponseBody::UntilClose, None)
        }
    } else {
        match content_length {
            Some(0) => (ResponseBody::Done, Some(0)),
            Some(length) => (ResponseBody::Length(length), Some(length)),
            None => (ResponseBody::UntilClose, None),
        }
    };
    Ok(ResponseFraming {
        origin_closes: header_close || matches!(body, ResponseBody::UntilClose),
        body,
        content_length,
    })
}

enum RequestBodyDecoder {
    ContentLength(u64),
    Chunked(ChunkState),
    Done,
}

impl RequestBodyDecoder {
    fn new(kind: RequestBodyKind) -> Self {
        match kind {
            RequestBodyKind::None | RequestBodyKind::ContentLength(0) => Self::Done,
            RequestBodyKind::ContentLength(length) => Self::ContentLength(length),
            RequestBodyKind::Chunked => Self::Chunked(ChunkState::size_line()),
        }
    }

    fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    fn consume(&mut self, byte: u8) -> io::Result<()> {
        match self {
            Self::ContentLength(remaining) => {
                *remaining -= 1;
                if *remaining == 0 {
                    *self = Self::Done;
                }
                Ok(())
            }
            Self::Chunked(state) => {
                if state.consume(byte)? {
                    *self = Self::Done;
                }
                Ok(())
            }
            Self::Done => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bytes arrived after the request body boundary",
            )),
        }
    }

    /// Consume body bytes from `bytes`, stopping at the framing boundary.
    /// Returns how many bytes belong to the body. Content-Length bodies
    /// advance in bulk; only chunked framing needs the per-byte state machine.
    fn consume_slice(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if let Self::ContentLength(remaining) = self {
            let consumed = u64::min(*remaining, bytes.len() as u64) as usize;
            *remaining -= consumed as u64;
            if *remaining == 0 {
                *self = Self::Done;
            }
            return Ok(consumed);
        }
        let mut consumed = 0;
        for &byte in bytes {
            self.consume(byte)?;
            consumed += 1;
            if self.is_done() {
                break;
            }
        }
        Ok(consumed)
    }
}

#[derive(Clone)]
enum ChunkState {
    SizeLine {
        size: u64,
        digits: usize,
        in_extensions: bool,
        saw_cr: bool,
        line_bytes: usize,
    },
    Data(u64),
    DataCr,
    DataLf,
    Trailers {
        line_bytes: usize,
        total_bytes: usize,
        saw_cr: bool,
    },
}

impl ChunkState {
    fn size_line() -> Self {
        Self::SizeLine {
            size: 0,
            digits: 0,
            in_extensions: false,
            saw_cr: false,
            line_bytes: 0,
        }
    }

    /// Consume one raw chunked-body byte. `true` marks the terminating empty
    /// trailer line. Input is prefetched in 4 KiB blocks, so this byte-level
    /// state machine does not cause byte-at-a-time socket reads or allocation.
    fn consume(&mut self, byte: u8) -> io::Result<bool> {
        let mut next = None;
        match self {
            Self::SizeLine {
                size,
                digits,
                in_extensions,
                saw_cr,
                line_bytes,
            } => {
                *line_bytes += 1;
                if *line_bytes > MAX_CHUNK_LINE {
                    return Err(invalid_data("chunk size line is too large"));
                }
                if *saw_cr {
                    if byte != b'\n' {
                        return Err(invalid_data("chunk size CR is not followed by LF"));
                    }
                    if *digits == 0 {
                        return Err(invalid_data("empty chunk size"));
                    }
                    next = Some(if *size == 0 {
                        Self::Trailers {
                            line_bytes: 0,
                            total_bytes: 0,
                            saw_cr: false,
                        }
                    } else {
                        Self::Data(*size)
                    });
                } else if byte == b'\r' {
                    *saw_cr = true;
                } else if byte == b'\n' {
                    return Err(invalid_data("chunk size contains a bare LF"));
                } else if !*in_extensions {
                    if let Some(digit) = hex_value(byte) {
                        *digits += 1;
                        *size = size
                            .checked_mul(16)
                            .and_then(|value| value.checked_add(u64::from(digit)))
                            .ok_or_else(|| invalid_data("chunk size is too large"))?;
                    } else if byte == b';' && *digits != 0 {
                        *in_extensions = true;
                    } else {
                        return Err(invalid_data("invalid chunk size"));
                    }
                } else if !is_field_value_byte(byte) {
                    return Err(invalid_data("invalid chunk extension"));
                }
            }
            Self::Data(remaining) => {
                *remaining -= 1;
                if *remaining == 0 {
                    next = Some(Self::DataCr);
                }
            }
            Self::DataCr => {
                if byte != b'\r' {
                    return Err(invalid_data("chunk data is not followed by CRLF"));
                }
                next = Some(Self::DataLf);
            }
            Self::DataLf => {
                if byte != b'\n' {
                    return Err(invalid_data("chunk data is not followed by CRLF"));
                }
                next = Some(Self::size_line());
            }
            Self::Trailers {
                line_bytes,
                total_bytes,
                saw_cr,
            } => {
                *total_bytes += 1;
                if *total_bytes > MAX_TRAILERS {
                    return Err(invalid_data("chunked trailers are too large"));
                }
                if *saw_cr {
                    if byte != b'\n' {
                        return Err(invalid_data("trailer CR is not followed by LF"));
                    }
                    if *line_bytes == 0 {
                        return Ok(true);
                    }
                    *line_bytes = 0;
                    *saw_cr = false;
                } else if byte == b'\r' {
                    *saw_cr = true;
                } else if byte == b'\n' {
                    return Err(invalid_data("chunked trailers contain a bare LF"));
                } else if is_field_value_byte(byte) {
                    *line_bytes += 1;
                } else {
                    return Err(invalid_data("invalid chunked trailer byte"));
                }
            }
        }
        if let Some(next) = next {
            *self = next;
        }
        Ok(false)
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn is_field_value_byte(byte: u8) -> bool {
    byte == b'\t' || (byte >= b' ' && byte != 0x7f)
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn parse_response_status(head: &[u8]) -> io::Result<u16> {
    let line_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| invalid_data("upstream response is missing a status line"))?;
    let mut parts = head[..line_end].split(|byte| *byte == b' ');
    let version = parts.next().unwrap_or_default();
    let status = parts.next().unwrap_or_default();
    if !matches!(version, b"HTTP/1.0" | b"HTTP/1.1")
        || status.len() != 3
        || !status.iter().all(u8::is_ascii_digit)
    {
        return Err(invalid_data("invalid upstream HTTP status line"));
    }
    Ok(status
        .iter()
        .fold(0u16, |value, digit| value * 10 + u16::from(*digit - b'0')))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResponseConnection {
    Interim,
    Close,
    KeepAlive,
    Upgrade,
}

/// Walk the CRLF-delimited header lines of a response head, yielding the
/// byte ranges of each field name and value. Returns the status-line end
/// (the index of its CR) once the walk completes.
fn for_each_response_header<F>(head: &[u8], mut visit: F) -> io::Result<usize>
where
    F: FnMut(std::ops::Range<usize>, std::ops::Range<usize>) -> io::Result<()>,
{
    let status_end = head
        .windows(2)
        .position(|window| window == b"\r\n")
        .ok_or_else(|| invalid_data("upstream response is missing a status line"))?;
    let mut read = status_end + 2;
    while read + 2 <= head.len() {
        let relative_end = head[read..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or_else(|| invalid_data("malformed upstream response header"))?;
        let line_end = read + relative_end;
        if line_end == read {
            break;
        }
        let colon = head[read..line_end]
            .iter()
            .position(|byte| *byte == b':')
            .ok_or_else(|| invalid_data("upstream response header is missing a colon"))?;
        visit(read..read + colon, read + colon + 1..line_end)?;
        read = line_end + 2;
    }
    Ok(status_end)
}

/// Byte ranges (into the response head) of every non-empty Connection option,
/// collected in one pass so drop checks stay linear in the head size.
type NominatedOptions = smallvec::SmallVec<[(u16, u16); 8]>;

fn collect_connection_options(head: &[u8]) -> io::Result<NominatedOptions> {
    let mut nominated = NominatedOptions::new();
    for_each_response_header(head, |name, value| {
        if head[name].eq_ignore_ascii_case(b"connection") {
            let mut option_start = value.start;
            for index in value.start..=value.end {
                if index != value.end && head[index] != b',' {
                    continue;
                }
                let mut start = option_start;
                let mut end = index;
                while start < end && matches!(head[start], b' ' | b'\t') {
                    start += 1;
                }
                while end > start && matches!(head[end - 1], b' ' | b'\t') {
                    end -= 1;
                }
                if start < end {
                    nominated.push((start as u16, end as u16));
                }
                option_start = index + 1;
            }
        }
        Ok(())
    })?;
    Ok(nominated)
}

/// Go `textproto.CanonicalMIMEHeaderKey` for a token-only name: the first
/// letter and every letter after a hyphen upper-case, the rest lower-case.
fn go_canonical_key(name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut upper = true;
    for &byte in name {
        out.push(if upper {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        });
        upper = byte == b'-';
    }
    out
}

/// Emit header fields the way Go's `Header.Write` does: keys sorted
/// (canonical form), values of one key in arrival order, one line each.
fn write_go_sorted_fields(out: &mut Vec<u8>, fields: &mut [(Vec<u8>, Vec<u8>)]) {
    fields.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, value) in fields.iter() {
        out.extend_from_slice(key);
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
}

/// Rewrite an upstream response head the way mihomo's `resp.Write(conn)`
/// does after `removeHopByHopHeaders`: status line verbatim, then
/// `Connection: close` (when the client connection closes), then
/// `Content-Length` / `Transfer-Encoding: chunked`, then every other field
/// sorted by canonical name, then `Content-Length: 0` for an empty body.
/// Interim (1xx) heads are swallowed by Go's client and never reach the
/// proxy's client; the function returns 0 bytes for them.
fn rewrite_response_head_in_place(
    buf: &mut [u8],
    head_len: usize,
    connection: ResponseConnection,
) -> io::Result<usize> {
    if connection == ResponseConnection::Interim {
        return Ok(0);
    }
    let upgrade = connection == ResponseConnection::Upgrade;
    let keep_alive = connection == ResponseConnection::KeepAlive;
    let head = &buf[..head_len];
    let nominated = collect_connection_options(head)?;
    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();

    let status_end = for_each_response_header(head, |name_range, value_range| {
        let name = &head[name_range];
        if name.is_empty() || !name.iter().copied().all(is_tchar) {
            return Err(invalid_data("invalid upstream response header name"));
        }
        let value = &head[value_range];
        if name.eq_ignore_ascii_case(b"connection") {
            validate_response_connection_options(value)?;
        }
        let is = |candidate: &[u8]| name.eq_ignore_ascii_case(candidate);
        let proxy_field =
            is(b"proxy-connection") || is(b"proxy-authenticate") || is(b"proxy-authorization");
        let framing_field = is(b"content-length") || is(b"transfer-encoding") || is(b"trailer");
        let drop = if upgrade {
            // `handleUpgrade` only runs `removeProxyHeaders` on the response.
            proxy_field || framing_field
        } else {
            proxy_field
                || framing_field
                || is(b"connection")
                || is(b"te")
                || is(b"trailers")
                || is(b"upgrade")
                || (keep_alive && is(b"keep-alive"))
                || nominated.iter().any(|&(start, end)| {
                    head[start as usize..end as usize].eq_ignore_ascii_case(name)
                })
        };
        if !drop {
            fields.push((go_canonical_key(name), trim_ows(value).to_vec()));
        }
        Ok(())
    })?;

    let mut out = Vec::with_capacity(head_len + 64);
    out.extend_from_slice(&head[..status_end + 2]);
    if upgrade {
        write_go_sorted_fields(&mut out, &mut fields);
    } else {
        let status = parse_response_status(head)?;
        let framing = response_framing(head, status, false)?;
        if connection == ResponseConnection::Close {
            out.extend_from_slice(CONNECTION_CLOSE_HEADER);
        }
        let chunked = matches!(framing.body, ResponseBody::Chunked(_));
        if chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else if let Some(length) = framing.content_length.filter(|length| *length > 0) {
            out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
        if keep_alive {
            fields.push((b"Connection".to_vec(), b"keep-alive".to_vec()));
            fields.push((b"Proxy-Connection".to_vec(), b"keep-alive".to_vec()));
            fields.push((b"Keep-Alive".to_vec(), b"timeout=4".to_vec()));
        }
        write_go_sorted_fields(&mut out, &mut fields);
        let body_allowed = !(100..200).contains(&status) && status != 204 && status != 304;
        if !chunked && framing.content_length == Some(0) && body_allowed {
            out.extend_from_slice(b"Content-Length: 0\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    if out.len() > buf.len() {
        return Err(invalid_data(
            "rewritten upstream response headers are too large",
        ));
    }
    buf[..out.len()].copy_from_slice(&out);
    Ok(out.len())
}

fn validate_upgrade_response(head: &[u8]) -> io::Result<()> {
    if !response_connection_nominates(head, b"upgrade")? {
        return Err(invalid_data(
            "upstream 101 response is missing Connection: upgrade",
        ));
    }

    let mut saw_protocol = false;
    for_each_response_header(head, |name, value| {
        if head[name].eq_ignore_ascii_case(b"upgrade") {
            validate_upgrade_protocol_list(&head[value], &mut saw_protocol)
                .map_err(invalid_data)?;
        }
        Ok(())
    })?;
    if !saw_protocol {
        return Err(invalid_data(
            "upstream 101 response is missing an Upgrade protocol",
        ));
    }
    Ok(())
}

fn response_connection_nominates(head: &[u8], candidate: &[u8]) -> io::Result<bool> {
    let mut nominates = false;
    for_each_response_header(head, |name, value| {
        if head[name].eq_ignore_ascii_case(b"connection") {
            for option in head[value].split(|byte| *byte == b',') {
                let option = trim_ows(option);
                if !option.is_empty() && option.eq_ignore_ascii_case(candidate) {
                    nominates = true;
                }
            }
        }
        Ok(())
    })?;
    Ok(nominates)
}

fn validate_response_connection_options(value: &[u8]) -> io::Result<()> {
    for option in value.split(|byte| *byte == b',') {
        let option = trim_ows(option);
        // RFC 9110 section 5.6.1.2 requires recipients to accept and ignore a
        // reasonable number of empty list elements, including a trailing comma.
        if option.is_empty() {
            continue;
        }
        if !option.iter().copied().all(is_tchar) {
            return Err(invalid_data("invalid upstream Connection header"));
        }
        if option.eq_ignore_ascii_case(b"content-length")
            || option.eq_ignore_ascii_case(b"transfer-encoding")
        {
            return Err(invalid_data(
                "upstream Connection header names an HTTP framing field",
            ));
        }
    }
    Ok(())
}

fn validate_connection_options(headers: &[HeaderField<'_>]) -> Result<(), &'static str> {
    for header in headers {
        if !header.name.eq_ignore_ascii_case(b"connection") {
            continue;
        }
        for option in header.value.split(|byte| *byte == b',') {
            let option = trim_ows(option);
            if option.is_empty() {
                continue;
            }
            if !option.iter().copied().all(is_tchar) {
                return Err("invalid Connection header");
            }
            if option.eq_ignore_ascii_case(b"content-length")
                || option.eq_ignore_ascii_case(b"transfer-encoding")
                || option.eq_ignore_ascii_case(b"host")
            {
                return Err("Connection header names an HTTP framing field");
            }
        }
    }
    Ok(())
}

fn connection_nominates(headers: &[HeaderField<'_>], name: &[u8]) -> bool {
    headers.iter().any(|header| {
        header.name.eq_ignore_ascii_case(b"connection")
            && header
                .value
                .split(|byte| *byte == b',')
                .any(|option| trim_ows(option).eq_ignore_ascii_case(name))
    })
}

fn validate_upgrade_request(
    headers: &[HeaderField<'_>],
    body_kind: RequestBodyKind,
    version: &str,
) -> Result<bool, &'static str> {
    if !connection_nominates(headers, b"upgrade") {
        return Ok(false);
    }
    if version != "HTTP/1.1" {
        return Err("HTTP Upgrade requires HTTP/1.1");
    }
    if !matches!(
        body_kind,
        RequestBodyKind::None | RequestBodyKind::ContentLength(0)
    ) {
        // Holding bytes beyond a variable request-body boundary until the 101
        // decision would require a second body-sized staging buffer. WebSocket
        // and the other deployed HTTP/1.1 upgrades use a bodyless handshake.
        return Err("HTTP Upgrade request must not have a body");
    }

    let mut saw_protocol = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case(b"upgrade") {
            validate_upgrade_protocol_list(header.value, &mut saw_protocol)?;
        }
    }
    if !saw_protocol {
        return Err("Connection: upgrade requires an Upgrade protocol");
    }
    Ok(true)
}

fn validate_upgrade_protocol_list(
    value: &[u8],
    saw_protocol: &mut bool,
) -> Result<(), &'static str> {
    for protocol in value.split(|byte| *byte == b',') {
        let protocol = trim_ows(protocol);
        // Upgrade is a list field, so RFC 9110 section 5.6.1.2 permits empty
        // elements. At least one real protocol is still required overall.
        if protocol.is_empty() {
            continue;
        }
        let mut parts = protocol.split(|byte| *byte == b'/');
        let name = parts.next().unwrap_or_default();
        let version = parts.next();
        if name.is_empty()
            || !name.iter().copied().all(is_tchar)
            || version
                .is_some_and(|version| version.is_empty() || !version.iter().copied().all(is_tchar))
            || parts.next().is_some()
        {
            return Err("invalid Upgrade protocol");
        }
        *saw_protocol = true;
    }
    Ok(())
}

fn rewrite_plain_request(request: &RequestHead<'_>, path: &str) -> Vec<u8> {
    // Go's `http.Transport` (and `Request.Write` on the upgrade path) writes
    // `METHOD target HTTP/1.1`, `Host`, `User-Agent`, `Connection: close`
    // (request had `Close` set), `Content-Length` / `Transfer-Encoding`, then
    // every other field with a canonical key, sorted by key, duplicates in
    // arrival order. `Header.Write` is what mihomo's forward path emits.
    let mut rewritten = Vec::with_capacity(
        request.method.len()
            + path.len()
            + 64
            + request
                .headers
                .iter()
                .map(|header| header.raw.len() + 2)
                .sum::<usize>(),
    );
    rewritten.extend_from_slice(request.method.as_bytes());
    rewritten.push(b' ');
    rewritten.extend_from_slice(path.as_bytes());
    rewritten.extend_from_slice(b" HTTP/1.1\r\n");
    // mihomo forwards `Host` = the Host header (else the URL authority) with
    // a trailing `:80` removed (`removeExtraHTTPHostPort`).
    if let Some(authority) = forwarded_authority(request) {
        write_host_field(&mut rewritten, &authority);
    }
    // `User-Agent`: the client's own (first value, empty = none), else Go's.
    let user_agent = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(b"user-agent"));
    match user_agent {
        Some(header) => {
            let value = trim_ows(header.value);
            if !value.is_empty() {
                rewritten.extend_from_slice(b"User-Agent: ");
                rewritten.extend_from_slice(value);
                rewritten.extend_from_slice(b"\r\n");
            }
        }
        None => rewritten.extend_from_slice(GO_USER_AGENT_HEADER),
    }

    // `Request.Close` as `ReadRequest` derives it: HTTP/1.0 unless it said
    // keep-alive, HTTP/1.1 when it said close.
    let close = if request.version == "HTTP/1.0" {
        !connection_nominates(&request.headers, b"keep-alive")
    } else {
        connection_nominates(&request.headers, b"close")
    };
    if close && !(request.upgrade_requested && connection_nominates(&request.headers, b"close")) {
        rewritten.extend_from_slice(CONNECTION_CLOSE_HEADER);
    }
    // `transferWriter.shouldSendContentLength`: any positive length, and a
    // zero one for POST / PUT / PATCH. RFC 9112 §6.3.5: a duplicated or
    // list-form Content-Length is replaced by one canonical field.
    match request.body_kind {
        RequestBodyKind::Chunked => rewritten.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        RequestBodyKind::ContentLength(length)
            if length > 0 || matches!(request.method, "POST" | "PUT" | "PATCH") =>
        {
            use std::io::Write as _;
            let _ = write!(rewritten, "Content-Length: {length}\r\n");
        }
        RequestBodyKind::None if matches!(request.method, "POST" | "PUT" | "PATCH") => {
            rewritten.extend_from_slice(b"Content-Length: 0\r\n");
        }
        _ => {}
    }

    let mut fields: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for header in &request.headers {
        let is = |candidate: &[u8]| header.name.eq_ignore_ascii_case(candidate);
        // Written above (or dropped by the transfer writer).
        if is(b"host")
            || is(b"user-agent")
            || is(b"content-length")
            || is(b"transfer-encoding")
            || is(b"trailer")
        {
            continue;
        }
        // mihomo `removeHopByHopHeaders` (only `removeProxyHeaders` on the
        // upgrade path): Proxy-*, TE, Trailers, Upgrade, Connection and every
        // field the client nominated in `Connection`. `Keep-Alive` is not on
        // the list: it is forwarded unless nominated.
        let proxy_hop =
            is(b"proxy-connection") || is(b"proxy-authenticate") || is(b"proxy-authorization");
        let drop = if request.upgrade_requested {
            proxy_hop
        } else {
            proxy_hop
                || is(b"te")
                || is(b"trailers")
                || is(b"upgrade")
                || is(b"connection")
                || connection_nominates(&request.headers, header.name)
        };
        if !drop {
            fields.push((
                go_canonical_key(header.name),
                trim_ows(header.value).to_vec(),
            ));
        }
    }
    write_go_sorted_fields(&mut rewritten, &mut fields);
    rewritten.extend_from_slice(b"\r\n");
    rewritten
}

/// mihomo `proxy.go`: `keepAlive` is the first `Proxy-Connection` value,
/// trimmed and lower-cased, equal to `keep-alive` (`Connection` is ignored).
fn proxy_connection_keep_alive(headers: &[HeaderField<'_>]) -> bool {
    headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(b"proxy-connection"))
        .is_some_and(|header| trim_ows(header.value).eq_ignore_ascii_case(b"keep-alive"))
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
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

async fn write_bad_request(stream: &mut TcpStream) -> io::Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 400 Bad Request\r\n\
              Connection: close\r\n\
              Content-Length: 0\r\n\r\n",
        )
        .await
}

/// Bodyless error response exactly as Go's `http.Response.Write` emits it for
/// `responseWith(request, code)`: the request's HTTP version on the status
/// line, then either `Connection: close` (the client did not ask for
/// `Proxy-Connection: keep-alive`) or the keep-alive trio, the remaining
/// headers sorted, and `Content-Length: 0`.
async fn write_go_status(
    stream: &mut TcpStream,
    version: &str,
    code: u16,
    proxy_authenticate: bool,
    keep: bool,
) -> io::Result<()> {
    let text = match code {
        400 => "Bad Request",
        403 => "Forbidden",
        407 => "Proxy Authentication Required",
        _ => "Bad Gateway",
    };
    let mut out = String::with_capacity(160);
    out.push_str(version);
    out.push(' ');
    out.push_str(&code.to_string());
    out.push(' ');
    out.push_str(text);
    out.push_str("\r\n");
    if keep {
        out.push_str("Connection: keep-alive\r\nKeep-Alive: timeout=4\r\n");
        if proxy_authenticate {
            out.push_str("Proxy-Authenticate: Basic\r\n");
        }
        out.push_str("Proxy-Connection: keep-alive\r\n");
    } else {
        out.push_str("Connection: close\r\n");
        if proxy_authenticate {
            out.push_str("Proxy-Authenticate: Basic\r\n");
        }
    }
    out.push_str("Content-Length: 0\r\n\r\n");
    stream.write_all(out.as_bytes()).await
}

/// Answer with Go's bodyless `responseWith` reply and decide whether the
/// connection serves another request: kept only when the client sent
/// `Proxy-Connection: keep-alive`.
async fn reply_and_continue(
    stream: &mut TcpStream,
    request: &RequestHead<'_>,
    code: u16,
    leftover: Vec<u8>,
    carry: &mut Vec<u8>,
    why: &'static str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let keep = proxy_connection_keep_alive(&request.headers);
    write_go_status(stream, request.version, code, false, keep).await?;
    if keep {
        *carry = leftover;
        debug!("{why}");
        return Ok(true);
    }
    Err(why.into())
}

/// Parse an HTTP host token as an IP literal, returning `Some(ip)` when it is
/// one. Strips the surrounding brackets of an IPv6 literal (`[2606:..]`) so it
/// parses; returns `None` for hostnames, which are resolved later by the
/// adapter. Used to populate `Metadata::dst_ip` so IP-CIDR / GEOIP rules match
/// IP-literal destinations (e.g. Netflix OCA video servers connected by raw IP).
fn host_to_ip(host: &str) -> Option<IpAddr> {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .parse::<IpAddr>()
        .ok()
}

/// The destination mihomo's `parseHTTPAddr` takes from a `CONNECT` target.
///
/// `ReadRequest` parses the target as `http://` + target, so an absolute
/// URI (`http://a:99/`) reads as the authority `http:` — host `http`, no
/// port, default 80. An all-digit port above 65535 fails `ParseUint` and
/// becomes port 0 with the host kept (`SetRemoteAddress`). Port 0 is not
/// refused here: the flow routes and dials like any other and the dial
/// fails, so the client keeps its tunnel through the retries.
fn connect_destination(target: &str) -> (&str, u16) {
    if let Some((scheme, _)) = split_scheme(target) {
        return (scheme, 80);
    }
    match target.rsplit_once(':') {
        Some((host, text))
            if !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            (host, text.parse::<u16>().unwrap_or(0))
        }
        _ => (target, 80),
    }
}

fn parse_host_port(target: &str, default_port: u16) -> (&str, u16) {
    if let Some((host, port_str)) = target.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            // Port 0 names no socket — return an empty host so every
            // caller's hostname gate refuses the authority (`CONNECT x:0`,
            // `http://x:0/`, `Host: x:0`) instead of dialing port 0.
            if port == 0 {
                return ("", 0);
            }
            return (host, port);
        }
    }
    (target, default_port)
}

/// The `Host:` header of a plain request — the authority an origin-form
/// request target omits (RFC 9112 §3.2.2). Only a single UTF-8, non-empty
/// value counts: a duplicated header makes the authority ambiguous (RFC
/// 9110 §5.4 permits refusing it outright), and anything else falls
/// through to the caller's hostname gate, which refuses as before.
fn host_header<'a>(request: &'a RequestHead<'_>) -> Option<&'a str> {
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case(b"host"));
    let first = hosts.next()?;
    if hosts.next().is_some() {
        return None;
    }
    std::str::from_utf8(first.value)
        .ok()
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

/// Split an absolute-URI request target into its scheme and the text after
/// `://`. `None` for origin-form and every target without a valid scheme.
fn split_scheme(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    valid.then_some((scheme, rest))
}

fn target_scheme(url: &str) -> Option<&str> {
    split_scheme(url).map(|(scheme, _)| scheme)
}

/// Parse host and port from the authority of an absolute-URI target. Used
/// only when the request has no usable `Host` header; the port defaults to
/// 80 whatever the scheme (mihomo dials `JoinHostPort(host, "80")`).
fn parse_url_host_port(url: &str) -> (&str, u16) {
    let without_scheme = split_scheme(url).map_or(url, |(_, rest)| rest);
    // Take the authority part: RFC 3986 ends it at the first `/`, `?` or
    // `#`, so `http://evil.com?x` names `evil.com` exactly as the origin
    // and any upstream read it (issue #734).
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_scheme);
    parse_host_port(authority, 80)
}

/// Extract the path from an absolute-URI target.
fn extract_path_from_url(url: &str) -> &str {
    let without_scheme = split_scheme(url).map_or(url, |(_, rest)| rest);
    if url.starts_with('/') {
        return url;
    }
    without_scheme
        .find('/')
        .map_or("/", |i| &without_scheme[i..])
}

/// The `Host` value mihomo forwards: the first non-empty Host header, else
/// the authority of the request target, with a default `:80` removed.
fn forwarded_authority(request: &RequestHead<'_>) -> Option<Vec<u8>> {
    let from_header = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case(b"host"))
        .map(|header| trim_ows(header.value))
        .filter(|value| !value.is_empty());
    let authority: &[u8] = match from_header {
        Some(value) => value,
        None => {
            let (_, rest) = split_scheme(request.target)?;
            rest.split(['/', '?', '#']).next()?.as_bytes()
        }
    };
    if authority.is_empty() {
        return None;
    }
    Some(
        strip_default_http_port(authority)
            .unwrap_or(authority)
            .to_vec(),
    )
}

fn write_host_field(out: &mut Vec<u8>, authority: &[u8]) {
    out.extend_from_slice(b"Host: ");
    out.extend_from_slice(authority);
    out.extend_from_slice(b"\r\n");
}

/// mihomo `removeExtraHTTPHostPort`: `example.com:80` is forwarded as
/// `example.com` (an IPv6 literal keeps its brackets). `None` when the value
/// carries no strippable `:80`.
fn strip_default_http_port(authority: &[u8]) -> Option<&[u8]> {
    let value = trim_ows(authority);
    let host = value.strip_suffix(b":80")?;
    let plain = !host.is_empty() && !host.contains(&b':');
    let bracketed = host.len() > 2 && host.starts_with(b"[") && host.ends_with(b"]");
    (plain || bracketed).then_some(host)
}

/// Outcome of reading `Proxy-Authorization` the way mihomo does
/// (`parseBasicProxyAuthorization` + `decodeBasicProxyAuthorization`).
#[derive(Debug, PartialEq, Eq)]
enum BasicCredential {
    /// No header / not the `Basic ` scheme / empty payload -> 407.
    Missing,
    /// `Basic <payload>` whose payload is not padded std-base64 of
    /// `user:pass` (or not UTF-8) -> 403.
    Malformed,
    Decoded(String, String),
}

/// Only the FIRST `Proxy-Authorization` field counts (Go `Header.Get`).
/// The scheme is matched case-insensitively against the 6 bytes `Basic `;
/// the payload is everything after them, untrimmed.
fn parse_basic_proxy_credentials(headers: &[HeaderField<'_>]) -> BasicCredential {
    use base64::engine::{general_purpose::GeneralPurpose, general_purpose::GeneralPurposeConfig};
    // Go's `StdEncoding`: padding required, non-canonical trailing bits OK.
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireCanonical),
    );
    let Some(header) = headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(b"proxy-authorization"))
    else {
        return BasicCredential::Missing;
    };
    let value = trim_ows(header.value);
    const PREFIX: &[u8] = b"Basic ";
    if value.len() <= PREFIX.len() || !value[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return BasicCredential::Missing;
    }
    let Ok(decoded) = ENGINE.decode(&value[PREFIX.len()..]) else {
        return BasicCredential::Malformed;
    };
    let Ok(decoded) = String::from_utf8(decoded) else {
        return BasicCredential::Malformed;
    };
    match decoded.split_once(':') {
        Some((user, pass)) => BasicCredential::Decoded(user.to_string(), pass.to_string()),
        None => BasicCredential::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::task::Waker;

    #[derive(Default)]
    struct FlushProbe {
        flushed: bool,
        shutdown: bool,
    }

    impl AsyncWrite for FlushProbe {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            source: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(source.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().flushed = true;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.get_mut().shutdown = true;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn shutdown_gate_flushes_while_withholding_the_close() {
        // The relay goes straight from reader EOF to poll_shutdown without a
        // flush; a gated shutdown must still drain a buffering transport or
        // tail request-body bytes are lost.
        let pass_shutdown = AtomicBool::new(false);
        let complete = AtomicBool::new(false);
        let mut gate = ShutdownGate::new(FlushProbe::default(), &pass_shutdown, &complete);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(Pin::new(&mut gate).poll_shutdown(&mut cx).is_ready());
        assert!(
            gate.inner.flushed,
            "gated shutdown must flush the transport"
        );
        assert!(
            !gate.inner.shutdown,
            "gated shutdown must not close the transport"
        );

        pass_shutdown.store(true, Ordering::Release);
        assert!(Pin::new(&mut gate).poll_shutdown(&mut cx).is_ready());
        assert!(gate.inner.shutdown, "open gate must pass the shutdown");
    }

    #[test]
    fn host_to_ip_parses_ipv4_literal() {
        // Regression: Netflix OCA servers are connected by raw IP via CONNECT.
        // dst_ip must be populated so IP-CIDR rules (e.g. 23.246.0.0/18) match
        // instead of falling through to MATCH.
        assert_eq!(
            host_to_ip("23.246.15.143"),
            Some(IpAddr::V4(Ipv4Addr::new(23, 246, 15, 143)))
        );
    }

    #[test]
    fn host_to_ip_parses_bracketed_ipv6_literal() {
        assert_eq!(
            host_to_ip("[2606:2800:220:1:248:1893:25c8:1946]"),
            Some(IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x2800, 0x220, 0x1, 0x248, 0x1893, 0x25c8, 0x1946
            )))
        );
    }

    #[test]
    fn host_to_ip_returns_none_for_hostname() {
        // Hostnames stay None — resolved later by the adapter / pre_resolve.
        assert_eq!(host_to_ip("www.netflix.com"), None);
        assert_eq!(host_to_ip("nflxvideo.net"), None);
    }

    #[test]
    fn strict_parser_rejects_bare_lf_and_bare_cr() {
        assert!(parse_request_head(
            b"GET http://example.com/ HTTP/1.1\r\nX-A: 1\nContent-Length: 0\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"GET http://example.com/ HTTP/1.1\r\nX-A: 1\rContent-Length: 0\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"GET http://example.com/ HTTP/1.1\r\nX-A: 1\n\nX-Dropped: yes\r\n\r\n"
        )
        .is_err());
    }

    #[test]
    fn rewrite_preserves_obs_text_and_forwards_without_connection_close() {
        let request = parse_request_head(
            b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\nX-Word: caf\xe9\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: Basic dTpw\r\n\r\n",
        )
        .unwrap();
        let rewritten = rewrite_plain_request(&request, "/path");
        assert_eq!(
            rewritten,
            b"GET /path HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nX-Word: caf\xe9\r\n\r\n"
        );
    }

    /// LS-09: the forwarded `Host` is the client's Host header (not the URL
    /// authority), a default `:80` is dropped, a missing Host is filled from
    /// the target, and Proxy-*/TE/Trailers never reach the origin.
    #[test]
    fn rewrite_forwards_host_header_like_mihomo() {
        let rewrite = |raw: &[u8]| {
            let request = parse_request_head(raw).unwrap();
            rewrite_plain_request(&request, "/x")
        };
        assert_eq!(
            rewrite(b"GET http://a.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: b.example\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://a.example/x HTTP/1.1\r\nHost: b.example:80\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: b.example\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://a.example/x HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: [::1]\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://a.example:8080/x HTTP/1.1\r\nHost: b.example:8080\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: b.example:8080\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        // No Host header: the target authority is forwarded as Host.
        assert_eq!(
            rewrite(b"GET http://a.example:80/x HTTP/1.1\r\nX-A: 1\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Go-http-client/1.1\r\nX-A: 1\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://a.example:81/x HTTP/1.1\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: a.example:81\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        // Empty Host value falls back to the target authority too.
        assert_eq!(
            rewrite(b"GET http://a.example/x HTTP/1.1\r\nHost:\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        assert_eq!(
            rewrite(
                b"GET http://a.example/x HTTP/1.1\r\nHost: a.example\r\nProxy-Authenticate: Basic\r\nProxy-Authorization: Basic eDp5\r\nProxy-Connection: keep-alive\r\nTE: trailers\r\nTrailers: x\r\nX-Keep: 1\r\n\r\n"
            ),
            b"GET /x HTTP/1.1\r\nHost: a.example\r\nUser-Agent: Go-http-client/1.1\r\nX-Keep: 1\r\n\r\n"
        );
    }

    #[test]
    fn target_scheme_and_authority_parsing() {
        assert_eq!(target_scheme("http://a/x"), Some("http"));
        assert_eq!(target_scheme("ftp://a/x"), Some("ftp"));
        assert_eq!(target_scheme("/x"), None);
        assert_eq!(target_scheme("*"), None);
        assert_eq!(target_scheme("//a/x"), None);
        assert_eq!(parse_url_host_port("http://a.example/x"), ("a.example", 80));
        assert_eq!(
            parse_url_host_port("http://a.example:81?q"),
            ("a.example", 81)
        );
        assert_eq!(extract_path_from_url("http://a.example"), "/");
        assert_eq!(extract_path_from_url("http://a.example/p?q"), "/p?q");
        assert_eq!(extract_path_from_url("/p"), "/p");
    }

    #[test]
    fn rewrite_removes_connection_nominated_headers() {
        let request = parse_request_head(
            b"GET http://example.com/path HTTP/1.1\r\nHost: example.com\r\nConnection: X-Hop, keep-alive\r\nX-Hop: secret\r\nKeep-Alive: timeout=5\r\nX-End-To-End: kept\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            rewrite_plain_request(&request, "/path"),
            b"GET /path HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nX-End-To-End: kept\r\n\r\n"
        );
    }

    #[test]
    fn upgrade_rewrite_preserves_only_upgrade_hop_fields() {
        let request = parse_request_head(
            b"GET http://example.com/chat HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, X-Hop\r\nUpgrade: websocket\r\nX-Hop: secret\r\n\r\n",
        )
        .unwrap();
        assert!(request.upgrade_requested);
        assert_eq!(
            rewrite_plain_request(&request, "/chat"),
            b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nConnection: Upgrade, X-Hop\r\nUpgrade: websocket\r\nX-Hop: secret\r\n\r\n"
        );

        let response = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, X-Hop\r\nUpgrade: websocket\r\nX-Hop: secret\r\nContent-Length: 99\r\n\r\n";
        validate_upgrade_response(response).unwrap();
        let mut buffer = [0u8; RESPONSE_BUFFER_SIZE];
        buffer[..response.len()].copy_from_slice(response);
        let rewritten = rewrite_response_head_in_place(
            &mut buffer,
            response.len(),
            ResponseConnection::Upgrade,
        )
        .unwrap();
        assert_eq!(
            &buffer[..rewritten],
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, X-Hop\r\nUpgrade: websocket\r\nX-Hop: secret\r\n\r\n"
        );
    }

    #[test]
    fn parser_rejects_malformed_upgrade_handshakes() {
        for request in [
            b"GET http://example.com/ HTTP/1.1\r\nConnection: Upgrade\r\n\r\n".as_slice(),
            b"POST http://example.com/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 1\r\n\r\n",
            b"GET http://example.com/ HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            b"GET http://example.com/ HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: web/socket/extra\r\n\r\n",
        ] {
            assert!(parse_request_head(request).is_err());
        }

        assert!(validate_upgrade_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        )
        .is_err());
        assert!(validate_upgrade_response(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\r\n"
        )
        .is_err());
    }

    #[test]
    fn connection_lists_accept_empty_elements() {
        let request = parse_request_head(
            b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: , close,\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            rewrite_plain_request(&request, "/"),
            b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n"
        );

        let response = b"HTTP/1.1 200 OK\r\nConnection: close,\r\nContent-Length: 2\r\n\r\n";
        let mut buffer = [0u8; RESPONSE_BUFFER_SIZE];
        buffer[..response.len()].copy_from_slice(response);
        let rewritten =
            rewrite_response_head_in_place(&mut buffer, response.len(), ResponseConnection::Close)
                .unwrap();
        assert_eq!(
            &buffer[..rewritten],
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n"
        );
    }

    #[test]
    fn response_connection_cannot_nominate_framing_headers() {
        for framing in [b"Content-Length".as_slice(), b"Transfer-Encoding"] {
            let response = [
                b"HTTP/1.1 200 OK\r\nConnection: ".as_slice(),
                framing,
                b"\r\nContent-Length: 2\r\n\r\n",
            ]
            .concat();
            let mut buffer = [0u8; RESPONSE_BUFFER_SIZE];
            buffer[..response.len()].copy_from_slice(&response);
            assert!(rewrite_response_head_in_place(
                &mut buffer,
                response.len(),
                ResponseConnection::Close,
            )
            .is_err());
        }
    }

    #[test]
    fn strict_parser_returns_request_body_kind() {
        let fixed =
            parse_request_head(b"POST http://example.com/ HTTP/1.1\r\nContent-Length: 11\r\n\r\n")
                .unwrap();
        assert_eq!(fixed.body_kind, RequestBodyKind::ContentLength(11));

        let chunked = parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: gzip; level=1, chunked\r\n\r\n",
        )
        .unwrap();
        assert_eq!(chunked.body_kind, RequestBodyKind::Chunked);
    }

    #[test]
    fn parser_rejects_ambiguous_message_framing() {
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nContent-Length: 5, 5\r\nContent-Length: 5\r\n\r\n"
        )
        .is_ok());
    }

    #[test]
    fn transfer_encoding_is_rejected_on_http_1_0() {
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.0\r\nTransfer-Encoding: gzip; level=1, chunked\r\n\r\n"
        )
        .is_err());
        // The same request is legitimate on HTTP/1.1, and an HTTP/1.0 request
        // without a transfer coding is untouched.
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_ok());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.0\r\nContent-Length: 3\r\n\r\n"
        )
        .is_ok());
    }

    #[test]
    fn duplicated_content_length_is_forwarded_canonically() {
        let request = parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 5\r\nX-Tail: 1\r\nContent-Length: 5\r\n\r\n",
        )
        .unwrap();
        assert_eq!(request.body_kind, RequestBodyKind::ContentLength(5));
        assert_eq!(
            rewrite_plain_request(&request, "/"),
            b"POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 5\r\nX-Tail: 1\r\n\r\n"
        );
    }

    /// LS-08: the forwarded head is what Go's `Request.Write` emits: Host,
    /// User-Agent, `Connection: close`, framing, then the other fields
    /// sorted by canonical key with duplicates kept in arrival order.
    #[test]
    fn forwarded_request_head_is_go_ordered_and_canonical() {
        let rewrite = |raw: &[u8]| {
            let request = parse_request_head(raw).unwrap();
            rewrite_plain_request(&request, "/x")
        };
        assert_eq!(
            rewrite(b"GET http://h/x HTTP/1.1\r\nhost: h\r\nx-lower: a\r\nX-Dup: 1\r\nX-Dup: 2\r\nACCEPT-ENCODING: gzip\r\nUser-Agent: UA\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: h\r\nUser-Agent: UA\r\nAccept-Encoding: gzip\r\nX-Dup: 1\r\nX-Dup: 2\r\nX-Lower: a\r\n\r\n"
        );
        // HTTP/1.0 is forwarded as 1.1 + Connection: close unless keep-alive.
        assert_eq!(
            rewrite(b"GET http://h/x HTTP/1.0\r\nHost: h\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"GET http://h/x HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        // A zero-length body is announced for POST/PUT/PATCH, never for DELETE.
        assert_eq!(
            rewrite(b"PUT http://h/x HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"),
            b"PUT /x HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(
            rewrite(b"DELETE http://h/x HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"),
            b"DELETE /x HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
        // Keep-Alive is not on mihomo's hop-by-hop list; Via/Forwarded pass.
        assert_eq!(
            rewrite(b"GET http://h/x HTTP/1.1\r\nHost: h\r\nKeep-Alive: timeout=5\r\nVia: 1.0 f\r\nTE: trailers\r\nUpgrade-Insecure-Requests: 1\r\n\r\n"),
            b"GET /x HTTP/1.1\r\nHost: h\r\nUser-Agent: Go-http-client/1.1\r\nKeep-Alive: timeout=5\r\nUpgrade-Insecure-Requests: 1\r\nVia: 1.0 f\r\n\r\n"
        );
    }

    /// LS-08: the client's response head is Go's `Response.Write`: close
    /// first, framing, then the sorted rest; interim heads vanish.
    #[test]
    fn response_head_is_go_ordered_and_interim_is_swallowed() {
        let run = |raw: &[u8], connection| {
            let mut buffer = [0u8; RESPONSE_BUFFER_SIZE];
            buffer[..raw.len()].copy_from_slice(raw);
            let n = rewrite_response_head_in_place(&mut buffer, raw.len(), connection).unwrap();
            buffer[..n].to_vec()
        };
        assert_eq!(
            run(
                b"HTTP/1.1 200 OK\r\nX-B: 1\r\nContent-Length: 2\r\nx-a: 2\r\nProxy-Authenticate: Basic\r\nTrailer: x\r\nTE: trailers\r\nKeep-Alive: timeout=9\r\nConnection: X-Secret\r\nX-Secret: s\r\n\r\n",
                ResponseConnection::Close
            ),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\nKeep-Alive: timeout=9\r\nX-A: 2\r\nX-B: 1\r\n\r\n"
        );
        assert_eq!(
            run(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                ResponseConnection::Close
            ),
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
        );
        assert_eq!(
            run(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-O: 1\r\n\r\n",
                ResponseConnection::KeepAlive
            ),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=4\r\nProxy-Connection: keep-alive\r\nX-O: 1\r\n\r\n"
        );
        assert_eq!(
            run(
                b"HTTP/1.1 204 No Content\r\nX-O: 1\r\n\r\n",
                ResponseConnection::Close
            ),
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\nX-O: 1\r\n\r\n"
        );
        assert!(run(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
            ResponseConnection::Interim
        )
        .is_empty());
    }

    #[test]
    fn bodyless_request_forwards_no_content_length() {
        let request =
            parse_request_head(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
                .unwrap();
        assert_eq!(request.body_kind, RequestBodyKind::None);
        assert_eq!(
            rewrite_plain_request(&request, "/"),
            b"GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Go-http-client/1.1\r\n\r\n"
        );
    }

    #[test]
    fn resumed_bare_line_ending_scan_matches_a_full_scan() {
        // A trailing CR is the only byte a pass can leave undecided, so a scan
        // resumed at `len - 1` must reach the same verdict as scanning from 0.
        for head in [
            b"GET / HTTP/1.1\r\nX-A: 1\r\n\r\n".as_slice(),
            b"GET / HTTP/1.1\r\nX-A: 1\n\r\n",
            b"GET / HTTP/1.1\r\nX-A: 1\r\r\n",
            b"\nGET / HTTP/1.1\r\n\r\n",
        ] {
            for split in 0..head.len() {
                let first = has_bare_line_ending(&head[..split]);
                let resumed = first || bare_line_ending_from(head, split.saturating_sub(1));
                assert_eq!(
                    resumed,
                    has_bare_line_ending(head),
                    "split {split} disagreed for {head:?}"
                );
            }
        }
    }

    #[test]
    fn parser_accepts_parameterized_transfer_codings() {
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: gzip; level=1, chunked\r\n\r\n"
        )
        .is_ok());
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: custom ; note = \"a,b\\\"c\", chunked\r\n\r\n"
        )
        .is_ok());
    }

    #[test]
    fn parser_rejects_malformed_transfer_coding_parameters() {
        for value in [
            b"gzip; level, chunked".as_slice(),
            b"gzip; level=, chunked",
            b"gzip; note=\"unterminated, chunked",
            b"gzip; note=\"bad\\",
            b"gzip,,chunked",
            b"gzip,",
        ] {
            let mut codings = Vec::new();
            assert!(
                parse_transfer_codings(value, &mut codings).is_err(),
                "unexpectedly accepted {value:?}"
            );
        }
        assert!(parse_request_head(
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked; extension=yes\r\n\r\n"
        )
        .is_err());
    }

    #[test]
    fn parse_proxy_authorization_ignores_obs_text_value_without_panic() {
        let request =
            parse_request_head(b"GET http://example.com/ HTTP/1.1\r\nX-Word: caf\xe9\r\n\r\n")
                .unwrap();
        assert_eq!(
            parse_basic_proxy_credentials(&request.headers),
            BasicCredential::Missing
        );
    }

    /// Classification table taken from the differential run against
    /// mihomo v1.19.30 (`auth-http | auth GET *`): 407 only when no usable
    /// `Basic ` credential is present, 403 when one is present but bad.
    #[test]
    fn proxy_authorization_classification_matches_mihomo() {
        fn classify(header: &str) -> BasicCredential {
            let raw = format!("GET http://e.test/ HTTP/1.1\r\n{header}\r\n\r\n");
            let request = parse_request_head(raw.as_bytes()).unwrap();
            parse_basic_proxy_credentials(&request.headers)
        }
        let d = |u: &str, p: &str| BasicCredential::Decoded(u.into(), p.into());
        assert_eq!(classify("X-A: 1"), BasicCredential::Missing);
        assert_eq!(classify("Proxy-Authorization:"), BasicCredential::Missing);
        assert_eq!(
            classify("Proxy-Authorization: Basic "),
            BasicCredential::Missing
        );
        assert_eq!(
            classify("Proxy-Authorization: Bearer abc"),
            BasicCredential::Missing
        );
        assert_eq!(
            classify("Authorization: Basic dXNlcjpwYXNz"),
            BasicCredential::Missing
        );
        assert_eq!(
            classify("Proxy-Authorization: Basic dXNlcjpwYXNz"),
            d("user", "pass")
        );
        // scheme is case-insensitive
        assert_eq!(
            classify("Proxy-Authorization: basic dXNlcjpwYXNz"),
            d("user", "pass")
        );
        // only the first colon splits; later ones belong to the password
        assert_eq!(
            classify("Proxy-Authorization: Basic dXNlcjI6cDphOnNz"),
            d("user2", "p:a:ss")
        );
        assert_eq!(
            classify("Proxy-Authorization: Basic dXNlcjo="),
            d("user", "")
        );
        // present but undecodable / no colon / unpadded -> 403 class
        assert_eq!(
            classify("Proxy-Authorization: Basic !!!notb64!!!"),
            BasicCredential::Malformed
        );
        assert_eq!(
            classify("Proxy-Authorization: Basic dXNlcnBhc3M="),
            BasicCredential::Malformed
        );
        assert_eq!(
            classify("Proxy-Authorization: Basic dXNlcjo"),
            BasicCredential::Malformed
        );
        // first header wins (Go `Header.Get`)
        assert_eq!(
            classify(
                "Proxy-Authorization: Basic dXNlcjpiYWQ=\r\nProxy-Authorization: Basic dXNlcjpwYXNz"
            ),
            d("user", "bad")
        );
    }
}
