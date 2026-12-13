//! Live state of the top-level inbound surface (`port`, `socks-port`,
//! `mixed-port`, `redir-port`, `tproxy-port`, `allow-lan`, `bind-address`,
//! `lan-allowed-ips`, `lan-disallowed-ips`, `skip-auth-prefixes`).
//!
//! mihomo keeps these in process globals (`listener.GetPorts`,
//! `inbound.AllowedIPs`, ...): `GET /configs` reads them back, `PATCH
//! /configs` rewrites them and re-creates the listeners
//! (`hub/route/configs.go patchConfigs`), and a non-force `PUT /configs`
//! leaves them alone. The embedder installs the same thing here: the
//! bound ports plus a rebind hook. Without an embedder (tests, library
//! use) `GET /configs` falls back to the committed document.

use meow_common::{AuthConfig, LanAcl};
use parking_lot::RwLock;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Bound port of each top-level inbound, `0` = not listening.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InboundPorts {
    pub http: u16,
    pub socks: u16,
    pub redir: u16,
    pub tproxy: u16,
    pub mixed: u16,
}

/// What `PATCH /configs` asks the embedder to bind. Ports keep Go's `int`
/// width: a value outside `1..=65535` makes the bind fail and the old
/// listener is gone, as with mihomo.
#[derive(Clone, Debug)]
pub struct InboundWant {
    pub allow_lan: bool,
    pub bind_address: String,
    pub http: i64,
    pub socks: i64,
    pub redir: i64,
    pub tproxy: i64,
    pub mixed: i64,
}

/// Rebind hook: reconcile the running inbounds with `want`, return the
/// ports that ended up bound.
pub type Rebind =
    Arc<dyn Fn(InboundWant) -> Pin<Box<dyn Future<Output = InboundPorts> + Send>> + Send + Sync>;

/// The values `GET /configs` reports for the inbound surface.
#[derive(Clone, Debug)]
pub struct InboundLive {
    pub ports: InboundPorts,
    pub allow_lan: bool,
    pub bind_address: String,
    pub lan_allowed: Vec<String>,
    /// `None` = nil slice, reported as JSON `null`.
    pub lan_disallowed: Option<Vec<String>>,
    pub skip_auth: Option<Vec<String>>,
}

struct Installed {
    live: InboundLive,
    rebind: Option<Rebind>,
    acl: Arc<LanAcl>,
    auth: Arc<AuthConfig>,
}

/// Shared between the embedder and the API state.
#[derive(Default)]
pub struct InboundControl {
    installed: RwLock<Option<Installed>>,
}

/// Everything `PATCH /configs` needs to act on the running inbounds.
pub struct InboundHandles {
    pub rebind: Option<Rebind>,
    pub acl: Arc<LanAcl>,
    pub auth: Arc<AuthConfig>,
}

impl InboundControl {
    /// Called once by the embedder after its listeners are bound.
    pub fn install(
        &self,
        live: InboundLive,
        rebind: Option<Rebind>,
        acl: Arc<LanAcl>,
        auth: Arc<AuthConfig>,
    ) {
        *self.installed.write() = Some(Installed {
            live,
            rebind,
            acl,
            auth,
        });
    }

    /// Current live values; `None` when no embedder installed any.
    pub fn live(&self) -> Option<InboundLive> {
        self.installed.read().as_ref().map(|i| i.live.clone())
    }

    pub fn handles(&self) -> Option<InboundHandles> {
        self.installed.read().as_ref().map(|i| InboundHandles {
            rebind: i.rebind.clone(),
            acl: Arc::clone(&i.acl),
            auth: Arc::clone(&i.auth),
        })
    }

    /// Mutate the live values (no-op when nothing is installed).
    pub fn update(&self, f: impl FnOnce(&mut InboundLive)) {
        if let Some(i) = self.installed.write().as_mut() {
            f(&mut i.live);
        }
    }
}
