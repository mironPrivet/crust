//! Dynamic DNS upstreams (`system` and `dhcp://<iface>`) with automatic
//! network-change refresh via `meow_common::net_change` (TASK-3.3).

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use meow_common::net_change;
use meow_common::sys_dns;
use parking_lot::{Mutex, RwLock};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

/// Periodic refresh interval for `system` DNS servers (catches `/etc/resolv.conf`
/// edits that do not trigger a kernel route/address event).
const SYSTEM_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Periodic refresh interval for `dhcp://<iface>` DNS servers (catches DHCP
/// lease renewals that keep the same IP/route).
const DHCP_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Retry interval when discovery returned an empty list (e.g. interface just
/// came up and DHCP lease hasn't landed yet).
const EMPTY_RETRY_INTERVAL: Duration = Duration::from_secs(2);

pub type DynamicFetcher =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Vec<SocketAddr>> + Send>> + Send + Sync>;

pub(crate) enum DynamicKind {
    System,
    Dhcp { iface: Arc<str> },
}

struct DynamicState {
    addrs: Vec<SocketAddr>,
    /// Resolved physical interface name for `dhcp://<iface>` socket binding
    /// (`None` for `system` or when `"system"`/`"auto"` could not determine an interface).
    bound_iface: Option<Arc<str>>,
    /// `net_change::generation()` observed when `addrs` was populated.
    net_gen: u64,
    refreshed_at: Option<Instant>,
    dirty: bool,
}

/// Shared state for a dynamic (`system` or `dhcp://<iface>`) DNS upstream.
///
/// Subscribes lazily to [`meow_common::net_change::subscribe`] on first query
/// using a `Weak<Self>` handle and aborts the watcher task on [`Drop`], so
/// constructing or dropping a `Resolver` never leaks background tasks.
pub(crate) struct DynamicUpstream {
    kind: DynamicKind,
    state: RwLock<DynamicState>,
    refresh_lock: AsyncMutex<()>,
    refresh_interval: Duration,
    watcher: Mutex<Option<JoinHandle<()>>>,
    custom_fetcher: Option<DynamicFetcher>,
}

impl Drop for DynamicUpstream {
    fn drop(&mut self) {
        if let Some(handle) = self.watcher.get_mut().take() {
            handle.abort();
        }
    }
}

impl DynamicUpstream {
    pub(crate) fn new_system() -> Arc<Self> {
        Self::new_inner(DynamicKind::System, SYSTEM_REFRESH_INTERVAL, None)
    }

    pub(crate) fn new_dhcp(iface: &str) -> Arc<Self> {
        Self::new_inner(
            DynamicKind::Dhcp {
                iface: Arc::from(iface),
            },
            DHCP_REFRESH_INTERVAL,
            None,
        )
    }

    #[cfg(any(test, debug_assertions))]
    pub(crate) fn new_with_fetcher(kind: DynamicKind, fetcher: DynamicFetcher) -> Arc<Self> {
        let interval = match &kind {
            DynamicKind::System => SYSTEM_REFRESH_INTERVAL,
            DynamicKind::Dhcp { .. } => DHCP_REFRESH_INTERVAL,
        };
        Self::new_inner(kind, interval, Some(fetcher))
    }

    fn new_inner(
        kind: DynamicKind,
        refresh_interval: Duration,
        custom_fetcher: Option<DynamicFetcher>,
    ) -> Arc<Self> {
        Arc::new(Self {
            kind,
            state: RwLock::new(DynamicState {
                addrs: Vec::new(),
                bound_iface: None,
                net_gen: 0,
                refreshed_at: None,
                dirty: true,
            }),
            refresh_lock: AsyncMutex::new(()),
            refresh_interval,
            watcher: Mutex::new(None),
            custom_fetcher,
        })
    }

    pub(crate) fn label(&self) -> String {
        match &self.kind {
            DynamicKind::System => "system".to_string(),
            DynamicKind::Dhcp { iface } => format!("dhcp://{iface}"),
        }
    }

    /// Mark cached upstream servers stale so the next query (or background
    /// watcher wakeup) re-discovers them immediately.
    pub(crate) fn mark_dirty(&self) {
        self.state.write().dirty = true;
    }

    /// Spawn the `net_change::subscribe()` watcher task once if a Tokio
    /// runtime is active. The task holds only a `Weak` reference and is
    /// aborted when this `DynamicUpstream` drops.
    fn ensure_watcher(self: &Arc<Self>) {
        let mut guard = self.watcher.lock();
        if guard.is_some() {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let weak: Weak<Self> = Arc::downgrade(self);
        let mut rx = net_change::subscribe();
        let task = handle.spawn(async move {
            while rx.changed().await.is_ok() {
                let change = *rx.borrow_and_update();
                let Some(up) = weak.upgrade() else {
                    break;
                };
                tracing::debug!(
                    upstream = %up.label(),
                    generation = change.generation,
                    source = ?change.source,
                    "network change detected; refreshing dynamic DNS upstream"
                );
                up.mark_dirty();
                // Proactively refresh so the very next query uses the new DNS
                // servers without waiting for discovery on the hot path.
                let _ = up.refresh().await;
            }
        });
        *guard = Some(task);
    }

    /// Return the current discovered upstream server addresses and optional
    /// interface name to bind sockets to, refreshing if stale or after a
    /// network change.
    pub(crate) async fn resolve_servers(self: &Arc<Self>) -> (Vec<SocketAddr>, Option<Arc<str>>) {
        self.ensure_watcher();
        let current_gen = net_change::generation();
        {
            let state = self.state.read();
            if self.is_fresh(&state, current_gen) {
                return (state.addrs.clone(), state.bound_iface.clone());
            }
        }
        self.refresh().await
    }

    fn is_fresh(&self, state: &DynamicState, current_gen: u64) -> bool {
        if state.dirty || state.net_gen != current_gen {
            return false;
        }
        let Some(at) = state.refreshed_at else {
            return false;
        };
        let ttl = if state.addrs.is_empty() {
            EMPTY_RETRY_INTERVAL
        } else {
            self.refresh_interval
        };
        at.elapsed() < ttl
    }

    async fn refresh(self: &Arc<Self>) -> (Vec<SocketAddr>, Option<Arc<str>>) {
        let _guard = self.refresh_lock.lock().await;
        let current_gen = net_change::generation();
        {
            let state = self.state.read();
            if self.is_fresh(&state, current_gen) {
                return (state.addrs.clone(), state.bound_iface.clone());
            }
        }

        let (addrs, bound_iface) = self.discover().await;
        let now = Instant::now();
        {
            let mut state = self.state.write();
            if state.addrs != addrs {
                tracing::info!(
                    upstream = %self.label(),
                    servers = ?addrs,
                    iface = ?bound_iface,
                    "dynamic DNS upstream updated"
                );
            }
            state.addrs = addrs.clone();
            state.bound_iface = bound_iface.clone();
            state.net_gen = current_gen;
            state.refreshed_at = Some(now);
            state.dirty = false;
        }
        (addrs, bound_iface)
    }

    async fn discover(&self) -> (Vec<SocketAddr>, Option<Arc<str>>) {
        if let Some(fetcher) = &self.custom_fetcher {
            let addrs = (fetcher)().await;
            let bound_iface = match &self.kind {
                DynamicKind::System => None,
                DynamicKind::Dhcp { iface } => Some(Arc::clone(iface)),
            };
            return (addrs, bound_iface);
        }

        match &self.kind {
            DynamicKind::System => {
                let mut addrs = sys_dns::discover_system_dns().await;
                if addrs.is_empty() {
                    addrs = sys_dns::fallback_public_dns();
                }
                (addrs, None)
            }
            DynamicKind::Dhcp { iface } => {
                let resolved_iface = sys_dns::resolve_dhcp_interface_name(iface)
                    .await
                    .map(Arc::<str>::from);
                let addrs = sys_dns::discover_interface_dns(iface).await;
                (addrs, resolved_iface)
            }
        }
    }
}
