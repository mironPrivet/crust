//! The `extern "C"` surface: the only `unsafe` in the crate.
//!
//! Every function returns a heap-allocated NUL-terminated JSON string, to be
//! released with `crust_abi_free_string`. Replies are `{"ok":true,...}` or
//! `{"ok":false,"error":"..."}`; a null or non-UTF-8 argument and a panic are
//! reported the same way. Bytes cross as lowercase hex strings.

use std::ffi::{c_char, CStr, CString};

use crate::json::{render, Reply};
use crate::{checks, noise, obfs, params, plan, session, udp, ABI_VERSION};

#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_version() -> u32 {
    ABI_VERSION
}

/// Free a string returned by any `crust_abi_*` function.
///
/// # Safety
/// `ptr` must be null or a pointer returned by this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(unsafe { CString::from_raw(ptr) });
    }
}

fn into_c_string(text: &str) -> *mut c_char {
    CString::new(text.replace('\0', ""))
        .expect("NUL bytes stripped")
        .into_raw()
}

/// A C string argument as `&str`.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated string valid for `'a`.
unsafe fn arg<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{name}: null pointer"));
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| format!("{name}: not valid UTF-8"))
}

/// Runs a safe entry point, turning panics and errors into the JSON reply.
fn run(body: impl FnOnce() -> Reply) -> *mut c_char {
    let reply = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body))
        .unwrap_or_else(|_| Err("internal panic".into()));
    into_c_string(&render(reply))
}

// --- validate ---------------------------------------------------------------

/// Validates a `finalmask` object `{tcp,udp,quicParams}` for `role`
/// (`"client"` / `"server"`).
///
/// # Safety
/// Both arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_finalmask_validate_json(
    cfg_json: *const c_char,
    role: *const c_char,
) -> *mut c_char {
    run(|| unsafe { checks::validate(arg(cfg_json, "cfg_json")?, arg(role, "role")?) })
}

// --- TCP sessions -----------------------------------------------------------

/// Opens a TCP mask session. `cfg_json` is the `tcp` list (or the finalmask
/// object holding it); `role` is `"client"` or `"server"`. Returns `{handle}`.
///
/// # Safety
/// Both arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_tcp_new(
    cfg_json: *const c_char,
    role: *const c_char,
) -> *mut c_char {
    run(|| unsafe { session::tcp_new(arg(cfg_json, "cfg_json")?, arg(role, "role")?) })
}

/// The pending writes `{segments:[{hex,delayMs}], pending, failed,
/// proxyPending, peerSource, transformsReads}`: the whole preamble (PROXY
/// header, raw preambles, `header-custom` writes up to its first read) on the
/// first call, then the handshake writes since the last call. Call it after
/// every `fm_tcp_read`, also after a failed one.
#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_fm_tcp_preamble(handle: u64) -> *mut c_char {
    run(|| session::tcp_preamble(handle))
}

/// `proxy-protocol` / `header-custom`: sets the connection's addresses
/// (`ip:port` strings; `source` is the original inbound source or `""`).
/// Call before the first `fm_tcp_preamble`.
///
/// # Safety
/// All arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_tcp_set_addrs(
    handle: u64,
    local: *const c_char,
    remote: *const c_char,
    source: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        session::tcp_set_addrs(
            handle,
            arg(local, "local")?,
            arg(remote, "remote")?,
            arg(source, "source")?,
        )
    })
}

/// The read side ended while a `header-custom` read was pending: fails the
/// engine (a server queues its `errors[i]`); same reply as `fm_tcp_preamble`.
#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_fm_tcp_closed(handle: u64) -> *mut c_char {
    run(|| session::tcp_closed(handle))
}

/// The wire bytes for one plaintext write: `{preambleHex, bodyHex, wireHex}`.
///
/// # Safety
/// `plain_hex` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_tcp_write(
    handle: u64,
    plain_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe { session::tcp_write(handle, arg(plain_hex, "plain_hex")?) })
}

/// The plaintext in foreign wire bytes: `{plainHex}`.
///
/// # Safety
/// `wire_hex` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_tcp_read(
    handle: u64,
    wire_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe { session::tcp_read(handle, arg(wire_hex, "wire_hex")?) })
}

#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_fm_tcp_free(handle: u64) -> *mut c_char {
    run(|| session::tcp_free(handle))
}

/// Rust client and Rust server in one call: `steps_json` is
/// `[{"from":"client"|"server","plainHex":"..."}]`.
///
/// # Safety
/// Both arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_tcp_pair_json(
    cfg_json: *const c_char,
    steps_json: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        session::pair_script(arg(cfg_json, "cfg_json")?, arg(steps_json, "steps_json")?)
    })
}

// --- UDP layers -------------------------------------------------------------

/// Stateless seal of one datagram through the `udp` layer list in `cfg_json`
/// (a fresh pipe per call, so per-datagram counters start at their first
/// value). `client` is non-zero for the client end. Returns
/// `{beforeHex:[...] (= noiseHex), wireHex}`: the datagrams sent ahead of
/// `wireHex` (noise, a standalone header-custom handshake request).
///
/// # Safety
/// All string arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_seal(
    cfg_json: *const c_char,
    client: i32,
    peer: *const c_char,
    payload_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        udp::udp_seal_once(
            arg(cfg_json, "cfg_json")?,
            client != 0,
            arg(peer, "peer")?,
            arg(payload_hex, "payload_hex")?,
        )
    })
}

/// Stateless open of one datagram from `peer`: `{dropped, consumed,
/// payloadHex, repliesHex}` (`consumed`: a standalone header-custom handshake
/// datagram, `repliesHex` the datagrams to send back to `peer`).
///
/// # Safety
/// All string arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_open(
    cfg_json: *const c_char,
    client: i32,
    peer: *const c_char,
    datagram_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        udp::udp_open_once(
            arg(cfg_json, "cfg_json")?,
            client != 0,
            arg(peer, "peer")?,
            arg(datagram_hex, "datagram_hex")?,
        )
    })
}

/// A long-lived UDP pipe (state kept across datagrams). Returns `{handle}`.
///
/// # Safety
/// `cfg_json` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_pipe_new(
    cfg_json: *const c_char,
    client: i32,
) -> *mut c_char {
    run(|| unsafe { udp::udp_new(arg(cfg_json, "cfg_json")?, client != 0) })
}

/// # Safety
/// All string arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_pipe_seal(
    handle: u64,
    peer: *const c_char,
    payload_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe { udp::udp_seal(handle, arg(peer, "peer")?, arg(payload_hex, "payload_hex")?) })
}

/// # Safety
/// All string arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_pipe_open(
    handle: u64,
    peer: *const c_char,
    datagram_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        udp::udp_open(
            handle,
            arg(peer, "peer")?,
            arg(datagram_hex, "datagram_hex")?,
        )
    })
}

/// Sets the local socket address (`ip:port`) of a pipe, for the `local_*` /
/// `dst_*` metadata of `header-custom` transforms.
///
/// # Safety
/// `local` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_udp_pipe_set_local(
    handle: u64,
    local: *const c_char,
) -> *mut c_char {
    run(|| unsafe { udp::udp_set_local(handle, arg(local, "local")?) })
}

#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_fm_udp_pipe_free(handle: u64) -> *mut c_char {
    run(|| udp::udp_free(handle))
}

/// Whether the `filter` layers in the `udp` list of `cfg_json` accept `ip`.
///
/// # Safety
/// Both arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fm_filter_permits(
    cfg_json: *const c_char,
    ip: *const c_char,
) -> *mut c_char {
    run(|| unsafe { udp::filter_permits(arg(cfg_json, "cfg_json")?, arg(ip, "ip")?) })
}

// --- params -----------------------------------------------------------------

/// The resolved values of a `finalmask` object (`quicParams`, `udp[udphop]`):
/// `{quic:{brutalUp (bytes/s), windows, idle, ...}, udphop:[{intervalMin,
/// intervalMax, remoteIPs, remotePorts, ...}]}` after the list rules of
/// `compat` (`"xray"` = what Go accepts, `"xrust"` = crust's stricter set).
///
/// # Safety
/// All arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_params_json(
    cfg_json: *const c_char,
    role: *const c_char,
    compat: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        params::params_json(
            arg(cfg_json, "cfg_json")?,
            arg(role, "role")?,
            arg(compat, "compat")?,
        )
    })
}

// --- noise exp --------------------------------------------------------------

/// Parses a UDP `noise` `type: "exp"` expression and expands it `count` times
/// with one counter and the clock fixed at `now` (Unix seconds):
/// `{segments, fixedLen, normalized, packetsHex}`; a parse error is
/// `{"ok":false,"error":...}`.
///
/// # Safety
/// `expr` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_noise_exp_json(
    expr: *const c_char,
    count: u32,
    now: u32,
) -> *mut c_char {
    run(|| unsafe { noise::noise_exp(arg(expr, "expr")?, count, now) })
}

// --- Salamander / Gecko -----------------------------------------------------

/// `kind` is `"salamander"` or `"gecko"`; `min`/`max` are Gecko's datagram
/// size range (0 = defaults). Returns `{handle}`.
///
/// # Safety
/// `kind` and `password` must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_obfs_new(
    kind: *const c_char,
    password: *const c_char,
    min: u16,
    max: u16,
) -> *mut c_char {
    run(|| unsafe { obfs::obfs_new(arg(kind, "kind")?, arg(password, "password")?, min, max) })
}

#[unsafe(no_mangle)]
pub extern "C" fn crust_abi_obfs_free(handle: u64) -> *mut c_char {
    run(|| obfs::obfs_free(handle))
}

/// The wire datagrams for one QUIC datagram: `{datagramsHex:[...]}`.
///
/// # Safety
/// `payload_hex` must be a valid NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_obfs_seal(
    handle: u64,
    payload_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe { obfs::obfs_seal(handle, arg(payload_hex, "payload_hex")?) })
}

/// `{dropped, payloadHex}`.
///
/// # Safety
/// All string arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_obfs_open(
    handle: u64,
    peer: *const c_char,
    datagram_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        obfs::obfs_open(
            handle,
            arg(peer, "peer")?,
            arg(datagram_hex, "datagram_hex")?,
        )
    })
}

// --- fragment ---------------------------------------------------------------

/// The writes crust's fragmenter makes for one TCP write (`tls_hello_hex`):
/// `{fragmented, writes:[{bytes_hex, delay_ms, delay_ms_min, delay_ms_max}]}`.
/// `cfg_json` is the Xray `fragment` settings (or `{type,settings}`), plus an
/// optional `writeIndex` (default 1).
///
/// # Safety
/// Both arguments must be valid NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn crust_abi_fragment_plan_json(
    cfg_json: *const c_char,
    tls_hello_hex: *const c_char,
) -> *mut c_char {
    run(|| unsafe {
        plan::fragment_plan(
            arg(cfg_json, "cfg_json")?,
            arg(tls_hello_hex, "tls_hello_hex")?,
        )
    })
}
