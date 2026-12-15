//! C ABI over crust's `finalmask` for differential tests against the real
//! Xray-core Go code.
//!
//! Layout (the same convention as xrust's `prototype/src/abi.rs`):
//!
//! * [`ffi`] holds every `extern "C"` function and is the only module with
//!   `unsafe`: each shim reads its C strings, calls a safe function of this
//!   crate and returns a heap-allocated JSON string that the caller releases
//!   with `crust_abi_free_string`. A panic never unwinds across the boundary:
//!   it becomes `{"ok":false,"error":"internal panic"}`.
//! * [`session`] (TCP) and [`udp`] (UDP) drive crust's `finalmask` through
//!   [`meow_transport::finalmask`]; [`obfs`] is Salamander / Gecko through
//!   `meow-proxy`'s real `hysteria2::obfs` (feature `hy2-obfs`);
//!   [`plan`] is `fragment` (the pure `FragmentConfig::plan_write`) and the
//!   config checks behind `crust_abi_finalmask_validate_json`.
//! * Everything is JSON in, JSON out. Bytes are lowercase hex strings. Errors
//!   are `{"ok":false,"error":"..."}`.
//!
//! Nothing outside this crate depends on it, so the release `meow` binary
//! never links it.

#![deny(unsafe_code)]

mod checks;
mod json;
mod noise;
mod obfs;
mod params;
mod plan;
mod registry;
mod session;
mod udp;

#[allow(unsafe_code)]
mod ffi;

/// Bumped whenever a function's JSON shape changes.
pub const ABI_VERSION: u32 = 1;

/// The safe entry points behind the C functions, for Rust-side tests.
pub mod api {
    pub use crate::checks::validate;
    pub use crate::noise::noise_exp;
    pub use crate::obfs::{obfs_free, obfs_new, obfs_open, obfs_seal};
    pub use crate::params::params_json;
    pub use crate::plan::fragment_plan;
    pub use crate::session::{
        pair_script, tcp_closed, tcp_free, tcp_new, tcp_preamble, tcp_read, tcp_set_addrs,
        tcp_write,
    };
    pub use crate::udp::{
        filter_permits, udp_free, udp_new, udp_open, udp_open_once, udp_seal, udp_seal_once,
        udp_set_local,
    };
}
