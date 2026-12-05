/// Periodic health-check descriptor for one fallback / url-test /
/// load-balance proxy group. Extracted from `RawProxyGroup` by
/// `meow_config::extract_health_check_specs`; the tunnel's
/// `HealthCheckSupervisor` spawns/retires a probe task per spec
/// (issue #514).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HealthCheckSpec {
    pub group_name: String,
    pub url: String,
    pub interval_secs: u64,
    pub lazy: bool,
    /// Per-probe timeout in milliseconds (group `timeout:`, default 5000).
    pub timeout_ms: u64,
}
