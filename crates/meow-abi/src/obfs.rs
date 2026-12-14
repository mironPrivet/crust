//! Salamander and Gecko through crust's real `hysteria2::obfs` codecs.
//!
//! `meow-proxy` keeps them private; its `obfs_abi_hook` module (doc-hidden,
//! no behaviour of its own) is the seam. The ABI crate therefore depends on
//! `meow-proxy` with the `hysteria2` feature (quiche + BoringSSL), which is
//! why the whole module sits behind this crate's `hy2-obfs` feature.

#[cfg(feature = "hy2-obfs")]
mod real {
    use std::net::SocketAddr;
    use std::sync::LazyLock;

    use meow_proxy::obfs_abi_hook::AbiObfs;
    use serde_json::json;

    use crate::json::{from_hex, ok, Reply};
    use crate::registry::Registry;

    static OBFS: LazyLock<Registry<AbiObfs>> = LazyLock::new(Registry::new);

    /// `kind`: `salamander` or `gecko`. `min`/`max` are Gecko's datagram
    /// size range (`0` = the client's defaults 512/1200).
    pub fn obfs_new(kind: &str, password: &str, min: u16, max: u16) -> Reply {
        let obfs = match kind {
            "salamander" => AbiObfs::salamander(password),
            "gecko" => AbiObfs::gecko(password, min, max)?,
            other => {
                return Err(format!(
                    "obfs kind must be salamander or gecko, got {other:?}"
                ))
            }
        };
        ok(json!({ "handle": OBFS.insert(obfs) }))
    }

    pub fn obfs_free(handle: u64) -> Reply {
        ok(json!({ "freed": OBFS.remove(handle) }))
    }

    /// The wire datagrams for one QUIC datagram (several for a Gecko
    /// handshake packet).
    pub fn obfs_seal(handle: u64, payload_hex: &str) -> Reply {
        let payload = from_hex(payload_hex, "payload")?;
        let datagrams = OBFS.with(handle, |o| o.encode(&payload))?;
        ok(json!({ "datagramsHex": datagrams.iter().map(hex::encode).collect::<Vec<_>>() }))
    }

    /// `dropped` is true for a malformed datagram and, for Gecko, also while
    /// the rest of a fragmented message is still missing.
    pub fn obfs_open(handle: u64, peer: &str, datagram_hex: &str) -> Reply {
        let from: SocketAddr = peer
            .parse()
            .map_err(|e| format!("peer {peer:?} is not ip:port: {e}"))?;
        let wire = from_hex(datagram_hex, "datagram")?;
        match OBFS.with(handle, |o| o.decode(&wire, from))? {
            Some(payload) => ok(json!({ "dropped": false, "payloadHex": hex::encode(payload) })),
            None => ok(json!({ "dropped": true, "payloadHex": "" })),
        }
    }
}

#[cfg(feature = "hy2-obfs")]
pub use real::{obfs_free, obfs_new, obfs_open, obfs_seal};

#[cfg(not(feature = "hy2-obfs"))]
mod absent {
    use crate::json::Reply;

    const OFF: &str = "built without the hy2-obfs feature";

    pub fn obfs_new(_: &str, _: &str, _: u16, _: u16) -> Reply {
        Err(OFF.into())
    }
    pub fn obfs_free(_: u64) -> Reply {
        Err(OFF.into())
    }
    pub fn obfs_seal(_: u64, _: &str) -> Reply {
        Err(OFF.into())
    }
    pub fn obfs_open(_: u64, _: &str, _: &str) -> Reply {
        Err(OFF.into())
    }
}

#[cfg(not(feature = "hy2-obfs"))]
pub use absent::{obfs_free, obfs_new, obfs_open, obfs_seal};
