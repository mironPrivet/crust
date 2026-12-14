mod auth;
mod client;
mod config;
mod driver;
mod error;
/// Salamander / Gecko and port hopping; shared with `xhttp_h3`.
pub(crate) mod obfs;
mod proto;
mod tcp;
pub(crate) mod tls;
mod udp;

pub use client::{ReconnectableClient, DEFAULT_QUIC_CONNECTIONS, MAX_QUIC_CONNECTIONS};
pub use config::{Config, ObfsConfig, ReceiveWindows};
#[doc(hidden)]
pub use obfs::abi_hook as obfs_abi_hook;
pub use error::{Error, Result};
pub(crate) use obfs::gecko_packet_sizes;
/// Adapter-side bound for `host:port` datagram addresses (issue #657).
pub use proto::MAX_ADDRESS_LENGTH;
pub use tcp::DuplexStream;
pub use udp::UdpSession;
