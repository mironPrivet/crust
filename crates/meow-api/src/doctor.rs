//! `GET /doctor` (and alias `GET /diagnostics/report`): compact, sanitized
//! self-diagnostic snapshot aggregating SQLite `logbook` error/retry domains,
//! `traffic/ledger` statistics, active TLS fingerprints, `chain-health`, and
//! DNS / TUN / inbounds status.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::SystemTime;

use axum::{
    extract::{Query, State},
    Json,
};
use meow_common::logbook::{self, Entry, Level};
use meow_common::traffic_ledger::{self, GroupBy};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::routes::AppState;

const DEFAULT_DAYS: u32 = 7;
const DEFAULT_TOP: usize = 10;
const MAX_TOP: usize = 50;
const MAX_RECENT_ERRORS: usize = 5;
const MAX_PROXIES_PER_FP: usize = 10;
const REDACTED: &str = "[REDACTED]";

#[derive(Deserialize, Default)]
pub(crate) struct DoctorParams {
    /// Number of local days of `traffic/ledger` data to aggregate (1..=62, default 7).
    days: Option<u32>,
    /// Maximum rows per ranked list (1..=50, default 10).
    top: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub generated_at: String,
    pub engine: EngineSummary,
    pub logbook: LogbookSummary,
    pub traffic: TrafficSummary,
    pub tls_fingerprints: TlsFingerprintSummary,
    pub chain_health: ChainHealthSummary,
    pub dns: DnsSummary,
    pub tun: TunSummary,
    pub inbounds: InboundsSummary,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSummary {
    pub version: String,
    pub mode: String,
    pub log_level: String,
    pub ipv6: bool,
    pub open_connections: usize,
    pub upload_total: u64,
    pub download_total: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogbookSummary {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub entries_scanned: usize,
    pub errors: u64,
    pub warnings: u64,
    pub top_domains: Vec<DomainIssueSummary>,
    pub recent_errors: Vec<SanitizedLogEntry>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DomainIssueSummary {
    pub domain: String,
    pub errors: u64,
    pub warnings: u64,
    pub retries: u64,
    pub total_events: u64,
    pub kinds: Vec<String>,
    pub last_message: String,
    pub last_seen: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizedLogEntry {
    pub id: u64,
    pub time: String,
    pub level: String,
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub count: u32,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSummary {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub from: String,
    pub to: String,
    pub upload: u64,
    pub download: u64,
    pub requests: u64,
    pub top_hosts: Vec<TrafficRowSummary>,
    pub top_policies: Vec<TrafficRowSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficRowSummary {
    pub name: String,
    pub upload: u64,
    pub download: u64,
    pub requests: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsFingerprintSummary {
    #[serde(
        rename = "globalClientFingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub global_client_fingerprint: Option<String>,
    pub total_proxies_with_fingerprint: usize,
    pub mlkem_enabled_proxies: usize,
    pub mlkem_disabled_proxies: usize,
    pub profiles: Vec<TlsFingerprintProfile>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsFingerprintProfile {
    #[serde(rename = "clientFingerprint")]
    pub client_fingerprint: String,
    #[serde(rename = "fingerprintMlKem", skip_serializing_if = "Option::is_none")]
    pub fingerprint_mlkem: Option<bool>,
    pub count: usize,
    pub proxies: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHealthSummary {
    pub healthy: bool,
    pub groups_checked: usize,
    pub targets_tracked: usize,
    pub blocked_entries: usize,
    pub groups: Vec<ChainHealthGroupSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHealthGroupSummary {
    pub group: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub targets_tracked: usize,
    pub blocked_count: usize,
    pub targets: Vec<ChainHealthTargetSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHealthTargetSummary {
    pub target: String,
    pub owners: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carrier: Option<String>,
    pub failing: Vec<String>,
    pub blocked: Vec<ChainHealthBlockedSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainHealthBlockedSummary {
    pub member: String,
    pub remaining_secs: u64,
    pub level: u8,
    pub reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsSummary {
    pub enabled: bool,
    pub server_running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    pub mode: String,
    pub ipv6: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_v4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fake_ip_v6: Option<String>,
    pub cached_entries: usize,
    pub upstreams: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunSummary {
    pub running: bool,
    pub owner: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    pub dns_hijack: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundsSummary {
    pub bind_address: String,
    pub allow_lan: bool,
    pub ports: Vec<InboundPortSummary>,
    pub named: Vec<NamedInboundSummary>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboundPortSummary {
    pub kind: String,
    pub port: u16,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedInboundSummary {
    pub name: String,
    #[serde(rename = "type")]
    pub listener_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

/// `GET /doctor` and `GET /diagnostics/report`.
pub(crate) async fn get_doctor(
    State(state): State<Arc<AppState>>,
    Query(params): Query<DoctorParams>,
) -> Json<DoctorReport> {
    let days = params
        .days
        .unwrap_or(DEFAULT_DAYS)
        .clamp(1, traffic_ledger::RETENTION_DAYS as u32);
    let top = params.top.unwrap_or(DEFAULT_TOP).clamp(1, MAX_TOP);
    let api_secret = state.secret.clone();

    let (logbook, traffic) = collect_sqlite_sections(days, top, api_secret.clone()).await;

    let report = build_runtime_report(&state, logbook, traffic, api_secret.as_deref());
    Json(report)
}

async fn collect_sqlite_sections(
    days: u32,
    top: usize,
    api_secret: Option<String>,
) -> (LogbookSummary, TrafficSummary) {
    let result = tokio::task::spawn_blocking(move || {
        let secret = api_secret.as_deref();
        let lb = collect_logbook(top, secret);
        let tr = collect_traffic(days, top, secret);
        (lb, tr)
    })
    .await;

    match result {
        Ok(pair) => pair,
        Err(e) => {
            let msg = format!("diagnostic worker failed: {e}");
            let today = traffic_ledger::today();
            let from = today - (days as i32 - 1);
            (
                LogbookSummary {
                    enabled: false,
                    error: Some(msg.clone()),
                    entries_scanned: 0,
                    errors: 0,
                    warnings: 0,
                    top_domains: Vec::new(),
                    recent_errors: Vec::new(),
                },
                TrafficSummary {
                    enabled: false,
                    error: Some(msg),
                    from: traffic_ledger::date_of_day(from),
                    to: traffic_ledger::date_of_day(today),
                    upload: 0,
                    download: 0,
                    requests: 0,
                    top_hosts: Vec::new(),
                    top_policies: Vec::new(),
                },
            )
        }
    }
}

fn collect_logbook(top: usize, api_secret: Option<&str>) -> LogbookSummary {
    let query = logbook::Query {
        limit: Some(logbook::MAX_LIMIT),
        ..Default::default()
    };
    match logbook::query(&query) {
        None => LogbookSummary {
            enabled: false,
            error: None,
            entries_scanned: 0,
            errors: 0,
            warnings: 0,
            top_domains: Vec::new(),
            recent_errors: Vec::new(),
        },
        Some(Err(e)) => LogbookSummary {
            enabled: true,
            error: Some(sanitize_text(&e.to_string(), api_secret)),
            entries_scanned: 0,
            errors: 0,
            warnings: 0,
            top_domains: Vec::new(),
            recent_errors: Vec::new(),
        },
        Some(Ok(page)) => summarize_logbook_entries(&page.entries, top, api_secret),
    }
}

pub(crate) fn summarize_logbook_entries(
    entries: &[Entry],
    top: usize,
    api_secret: Option<&str>,
) -> LogbookSummary {
    struct Accum {
        errors: u64,
        warnings: u64,
        retries: u64,
        total_events: u64,
        kinds: BTreeSet<String>,
        last_message: String,
        last_seen: SystemTime,
    }

    let mut errors = 0u64;
    let mut warnings = 0u64;
    let mut by_domain: BTreeMap<String, Accum> = BTreeMap::new();
    let mut recent_errors = Vec::new();

    for entry in entries {
        let count = u64::from(entry.count.max(1));
        match entry.level {
            Level::Error => errors = errors.saturating_add(count),
            Level::Warning => warnings = warnings.saturating_add(count),
            Level::Info => {}
        }

        let is_issue = entry.level >= Level::Warning
            || entry.count > 1
            || mentions_retry_or_error(&entry.kind)
            || mentions_retry_or_error(&entry.message);

        let sanitized_msg = sanitize_text(&entry.message, api_secret);
        let sanitized_subject = sanitize_text(&entry.subject, api_secret);

        if entry.level >= Level::Warning && recent_errors.len() < MAX_RECENT_ERRORS {
            recent_errors.push(SanitizedLogEntry {
                id: entry.id,
                time: format_system_time(entry.last_time()),
                level: entry.level.as_str().to_string(),
                kind: entry.kind.to_string(),
                subject: sanitized_subject.clone(),
                count: entry.count,
                message: sanitized_msg.clone(),
            });
        }

        if !is_issue {
            continue;
        }

        let domain = extract_entry_domain(entry, api_secret);
        let retry_count = u64::from(entry.count.saturating_sub(1))
            + u64::from(
                entry.count <= 1
                    && (entry.kind.to_ascii_lowercase().contains("retry")
                        || entry.message.to_ascii_lowercase().contains("retr")),
            );
        let err_count = if entry.level == Level::Error {
            count
        } else {
            0
        };
        let warn_count = if entry.level == Level::Warning {
            count
        } else {
            0
        };
        let last_time = entry.last_time();

        let slot = by_domain.entry(domain).or_insert_with(|| Accum {
            errors: 0,
            warnings: 0,
            retries: 0,
            total_events: 0,
            kinds: BTreeSet::new(),
            last_message: sanitized_msg.clone(),
            last_seen: last_time,
        });
        slot.errors = slot.errors.saturating_add(err_count);
        slot.warnings = slot.warnings.saturating_add(warn_count);
        slot.retries = slot.retries.saturating_add(retry_count);
        slot.total_events = slot.total_events.saturating_add(count);
        slot.kinds.insert(entry.kind.to_string());
        if last_time >= slot.last_seen {
            slot.last_seen = last_time;
            slot.last_message = sanitized_msg;
        }
    }

    let mut top_domains: Vec<DomainIssueSummary> = by_domain
        .into_iter()
        .map(|(domain, acc)| DomainIssueSummary {
            domain,
            errors: acc.errors,
            warnings: acc.warnings,
            retries: acc.retries,
            total_events: acc.total_events,
            kinds: acc.kinds.into_iter().collect(),
            last_message: acc.last_message,
            last_seen: format_system_time(acc.last_seen),
        })
        .collect();

    top_domains.sort_by(|a, b| {
        (b.errors, b.retries, b.warnings, b.total_events)
            .cmp(&(a.errors, a.retries, a.warnings, a.total_events))
            .then_with(|| a.domain.cmp(&b.domain))
    });
    top_domains.truncate(top);

    LogbookSummary {
        enabled: true,
        error: None,
        entries_scanned: entries.len(),
        errors,
        warnings,
        top_domains,
        recent_errors,
    }
}

fn mentions_retry_or_error(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("retry")
        || lower.contains("retries")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("failed")
        || lower.contains("error")
}

fn extract_entry_domain(entry: &Entry, api_secret: Option<&str>) -> String {
    for key in ["domain", "host", "server", "target", "url"] {
        if let Some(val) = entry.fields.get(key).and_then(serde_json::Value::as_str) {
            if let Some(host) = extract_host_from_str(val) {
                return sanitize_text(&host, api_secret);
            }
        }
    }

    if !entry.subject.is_empty() {
        if let Some(host) = extract_host_from_str(&entry.subject) {
            return sanitize_text(&host, api_secret);
        }
        return sanitize_text(&entry.subject, api_secret);
    }

    for token in entry.message.split_whitespace() {
        let cleaned = token.trim_matches(|c: char| {
            matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '.')
        });
        if cleaned.contains("://") {
            if let Some(host) = extract_host_from_str(cleaned) {
                return sanitize_text(&host, api_secret);
            }
        }
    }

    sanitize_text(&entry.kind, api_secret)
}

fn extract_host_from_str(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let after_scheme = if let Some((_, rest)) = s.split_once("://") {
        rest
    } else {
        s
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    // Strip userinfo (`user:pass@host`) so credentials never enter the host key.
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map_or(host_port, |(ip, _)| ip)
    } else if let Some((h, port)) = host_port.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() {
            h
        } else {
            host_port
        }
    } else {
        host_port
    };
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    if host.contains('.') || host.contains(':') {
        Some(host.to_ascii_lowercase())
    } else {
        None
    }
}

fn collect_traffic(days: u32, top: usize, api_secret: Option<&str>) -> TrafficSummary {
    let to = traffic_ledger::today();
    let from = to - (days as i32 - 1);
    let from_str = traffic_ledger::date_of_day(from);
    let to_str = traffic_ledger::date_of_day(to);

    let host_query = traffic_ledger::Query {
        from,
        to,
        by: GroupBy::Host,
        ..Default::default()
    };
    let host_report = match traffic_ledger::query(&host_query) {
        None => {
            return TrafficSummary {
                enabled: false,
                error: None,
                from: from_str,
                to: to_str,
                upload: 0,
                download: 0,
                requests: 0,
                top_hosts: Vec::new(),
                top_policies: Vec::new(),
            };
        }
        Some(Err(e)) => {
            return TrafficSummary {
                enabled: true,
                error: Some(sanitize_text(&e.to_string(), api_secret)),
                from: from_str,
                to: to_str,
                upload: 0,
                download: 0,
                requests: 0,
                top_hosts: Vec::new(),
                top_policies: Vec::new(),
            };
        }
        Some(Ok(r)) => r,
    };

    let policy_query = traffic_ledger::Query {
        from,
        to,
        by: GroupBy::Policy,
        ..Default::default()
    };
    let top_policies = match traffic_ledger::query(&policy_query) {
        Some(Ok(r)) => r
            .rows
            .into_iter()
            .take(top)
            .map(|row| TrafficRowSummary {
                name: sanitize_text(&row.name, api_secret),
                upload: row.upload,
                download: row.download,
                requests: row.requests,
            })
            .collect(),
        _ => Vec::new(),
    };

    let top_hosts = host_report
        .rows
        .into_iter()
        .take(top)
        .map(|row| TrafficRowSummary {
            name: sanitize_text(&row.name, api_secret),
            upload: row.upload,
            download: row.download,
            requests: row.requests,
        })
        .collect();

    TrafficSummary {
        enabled: true,
        error: None,
        from: host_report.from,
        to: host_report.to,
        upload: host_report.upload,
        download: host_report.download,
        requests: host_report.requests,
        top_hosts,
        top_policies,
    }
}

fn build_runtime_report(
    state: &AppState,
    logbook: LogbookSummary,
    traffic: TrafficSummary,
    api_secret: Option<&str>,
) -> DoctorReport {
    let raw = state.raw_config.read();
    let stats = state.tunnel.statistics();
    let (upload_total, download_total) = stats.snapshot();
    let engine = EngineSummary {
        version: format!("v{}", env!("CARGO_PKG_VERSION")),
        mode: state.tunnel.mode().to_string(),
        log_level: raw.log_level.clone().unwrap_or_else(|| "info".to_string()),
        ipv6: meow_config::effective_ipv6(raw.ipv6),
        open_connections: stats.active_connection_count(),
        upload_total: upload_total as u64,
        download_total: download_total as u64,
    };

    let route = state.tunnel.route_snapshot();
    let global_fp = meow_config::proxy_parser::normalize_client_fingerprint(
        raw.global_client_fingerprint.as_deref(),
    )
    .filter(|s| !s.is_empty());

    let tls_fingerprints = collect_tls_fingerprints(&route.proxies, global_fp, api_secret);
    let chain_health = collect_chain_health(&route.proxies, api_secret);

    let resolver = state.tunnel.resolver();
    let dns_server_listen = state
        .dns_server
        .read()
        .as_ref()
        .map(|h| h.listen.to_string());
    let dns_upstreams = collect_dns_upstreams(raw.dns.as_ref(), api_secret);
    let dns = DnsSummary {
        enabled: raw.dns.as_ref().and_then(|d| d.enable).unwrap_or(false),
        server_running: dns_server_listen.is_some(),
        listen: dns_server_listen.or_else(|| raw.dns.as_ref().and_then(|d| d.listen.clone())),
        mode: resolver.mode().to_string(),
        ipv6: resolver.ipv6_enabled(),
        fake_ip_v4: resolver.fake_ip_v4_net().map(|n| n.to_string()),
        fake_ip_v6: resolver.fake_ip_v6_net().map(|n| n.to_string()),
        cached_entries: resolver.dns_results(None, 1024).len(),
        upstreams: dns_upstreams,
    };

    let tun_owner = state.tunnel.tun_owner();
    let tun_raw = raw.tun.as_ref();
    let tun = TunSummary {
        running: tun_owner.is_some(),
        owner: match tun_owner {
            Some(meow_tunnel::TunOwner::TopLevel) => "top-level".to_string(),
            Some(meow_tunnel::TunOwner::Named(_)) => "named".to_string(),
            None => "none".to_string(),
        },
        device: tun_raw
            .and_then(|t| t.device.as_deref())
            .map(|d| sanitize_text(d, api_secret)),
        stack: tun_raw.and_then(|t| {
            t.stack.as_ref().and_then(|v| {
                v.as_str()
                    .map(|s| sanitize_text(s, api_secret))
                    .or_else(|| Some(v.to_string()))
            })
        }),
        mtu: tun_raw.and_then(|t| t.mtu),
        auto_route: tun_raw
            .and_then(|t| t.auto_route.as_ref())
            .and_then(|v| serde_json::to_value(v).ok())
            .map(|v| match v {
                serde_json::Value::String(s) => s,
                other => other.to_string(),
            }),
        outbound_interface: meow_common::outbound_interface()
            .map(|iface| sanitize_text(&iface, api_secret)),
        dns_hijack: tun_raw
            .and_then(|t| t.dns_hijack.clone())
            .unwrap_or_default()
            .into_iter()
            .map(|entry| sanitize_text(&entry, api_secret))
            .collect(),
    };

    let mut ports = Vec::new();
    for (kind, port) in [
        ("mixed", raw.mixed_port),
        ("socks", raw.socks_port),
        ("http", raw.port),
        ("redir", raw.redir_port),
        ("tproxy", raw.tproxy_port),
    ] {
        if let Some(p) = port.filter(|&p| p > 0) {
            ports.push(InboundPortSummary {
                kind: kind.to_string(),
                port: p,
            });
        }
    }
    let named = state
        .listeners
        .iter()
        .map(|l| {
            let is_tun = matches!(l.spec, meow_config::ListenerSpec::Tun(_));
            NamedInboundSummary {
                name: sanitize_text(&l.name, api_secret),
                listener_type: l.spec.type_name().to_string(),
                listen: (!is_tun).then(|| sanitize_text(&l.listen, api_secret)),
                port: (!is_tun).then_some(l.port),
            }
        })
        .collect();
    let inbounds = InboundsSummary {
        bind_address: raw
            .bind_address
            .clone()
            .unwrap_or_else(|| "0.0.0.0".to_string()),
        allow_lan: raw.allow_lan.unwrap_or(false),
        ports,
        named,
    };

    DoctorReport {
        generated_at: format_system_time(SystemTime::now()),
        engine,
        logbook,
        traffic,
        tls_fingerprints,
        chain_health,
        dns,
        tun,
        inbounds,
    }
}

fn collect_tls_fingerprints(
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    global_client_fingerprint: Option<String>,
    api_secret: Option<&str>,
) -> TlsFingerprintSummary {
    let mut grouped: BTreeMap<(String, Option<bool>), Vec<String>> = BTreeMap::new();
    let mut total_proxies_with_fingerprint = 0usize;
    let mut mlkem_enabled_proxies = 0usize;
    let mut mlkem_disabled_proxies = 0usize;

    let mut names: Vec<&smol_str::SmolStr> = proxies.keys().collect();
    names.sort();

    for name in names {
        let proxy = &proxies[name];
        let fp = proxy.client_fingerprint();
        let mlkem = proxy.client_fingerprint_mlkem();
        if fp.is_none() && mlkem.is_none() {
            continue;
        }
        total_proxies_with_fingerprint += 1;
        match mlkem {
            Some(true) => mlkem_enabled_proxies += 1,
            Some(false) => mlkem_disabled_proxies += 1,
            None => {}
        }
        let fp_name = fp.unwrap_or("default").to_string();
        grouped
            .entry((fp_name, mlkem))
            .or_default()
            .push(sanitize_text(name, api_secret));
    }

    let mut profiles: Vec<TlsFingerprintProfile> = grouped
        .into_iter()
        .map(|((client_fingerprint, fingerprint_mlkem), mut list)| {
            let count = list.len();
            list.truncate(MAX_PROXIES_PER_FP);
            TlsFingerprintProfile {
                client_fingerprint,
                fingerprint_mlkem,
                count,
                proxies: list,
            }
        })
        .collect();

    profiles.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.client_fingerprint.cmp(&b.client_fingerprint))
    });

    TlsFingerprintSummary {
        global_client_fingerprint,
        total_proxies_with_fingerprint,
        mlkem_enabled_proxies,
        mlkem_disabled_proxies,
        profiles,
    }
}

fn collect_chain_health(
    proxies: &std::collections::HashMap<smol_str::SmolStr, Arc<dyn meow_common::Proxy>>,
    api_secret: Option<&str>,
) -> ChainHealthSummary {
    let mut names: Vec<&smol_str::SmolStr> = proxies.keys().collect();
    names.sort();

    let mut groups_checked = 0usize;
    let mut targets_tracked = 0usize;
    let mut blocked_entries = 0usize;
    let mut failing_entries = 0usize;
    let mut groups = Vec::new();

    for name in names {
        let proxy = &proxies[name];
        let Some(health) = proxy.chain_health() else {
            continue;
        };
        groups_checked += 1;
        let snap = health.snapshot();
        let mut group_blocked = 0usize;
        let targets: Vec<ChainHealthTargetSummary> = snap
            .targets
            .into_iter()
            .map(|t| {
                group_blocked += t.blocked.len();
                failing_entries += t.failing.len();
                ChainHealthTargetSummary {
                    target: sanitize_text(&t.target.to_string(), api_secret),
                    owners: t
                        .owners
                        .into_iter()
                        .map(|o| sanitize_text(&o, api_secret))
                        .collect(),
                    carrier: t.carrier.map(|c| sanitize_text(&c, api_secret)),
                    failing: t
                        .failing
                        .into_iter()
                        .map(|f| sanitize_text(&f, api_secret))
                        .collect(),
                    blocked: t
                        .blocked
                        .into_iter()
                        .map(|b| ChainHealthBlockedSummary {
                            member: sanitize_text(&b.member, api_secret),
                            remaining_secs: b.remaining.as_secs(),
                            level: b.level,
                            reason: b.reason.to_string(),
                        })
                        .collect(),
                }
            })
            .collect();
        targets_tracked += targets.len();
        blocked_entries += group_blocked;
        if !targets.is_empty() {
            groups.push(ChainHealthGroupSummary {
                group: sanitize_text(name, api_secret),
                group_type: proxy.adapter_type().to_string(),
                targets_tracked: targets.len(),
                blocked_count: group_blocked,
                targets,
            });
        }
    }

    ChainHealthSummary {
        healthy: blocked_entries == 0 && failing_entries == 0,
        groups_checked,
        targets_tracked,
        blocked_entries,
        groups,
    }
}

fn collect_dns_upstreams(
    dns: Option<&meow_config::raw::RawDns>,
    api_secret: Option<&str>,
) -> Vec<String> {
    let Some(dns) = dns else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for list in [
        dns.nameserver.as_deref(),
        dns.fallback.as_deref(),
        dns.default_nameserver.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        for entry in list {
            let clean = sanitize_text(entry, api_secret);
            if seen.insert(clean.clone()) {
                out.push(clean);
            }
        }
    }
    out
}

fn format_system_time(time: SystemTime) -> String {
    OffsetDateTime::from(time)
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

// ── Secret sanitization ──────────────────────────────────────────────────────

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "private-key",
    "privatekey",
    "public_key",
    "public-key",
    "publickey",
    "psk",
    "short_id",
    "short-id",
    "shortid",
    "salamander",
    "obfs-password",
    "obfs_password",
    "credential",
    "authorization",
    "uuid",
    "auth",
];

/// Strictly redact secrets, passwords, UUIDs, private keys, URL credentials,
/// Bearer/Basic tokens, and the configured API secret from free-form text.
pub(crate) fn sanitize_text(input: &str, api_secret: Option<&str>) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = input.to_string();
    if let Some(secret) = api_secret.filter(|s| !s.is_empty()) {
        out = out.replace(secret, REDACTED);
    }
    out = redact_pem_blocks(&out);
    out = redact_urls(&out);
    out = redact_auth_schemes(&out);
    out = redact_uuids(&out);
    out = redact_key_values(&out);
    out
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end) = after_begin.find("-----").and_then(|first| {
            after_begin[first + 5..]
                .find("-----")
                .map(|second| first + 5 + second + 5)
        }) else {
            break;
        };
        let header = &after_begin[..header_end];
        if !header.to_ascii_uppercase().contains("PRIVATE KEY") {
            out.push_str(&rest[..start + header_end]);
            rest = &rest[start + header_end..];
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str(REDACTED);
        let body = &after_begin[header_end..];
        if let Some(end_pos) = body.find("-----END ") {
            let after_end = &body[end_pos..];
            if let Some(trailer_end) = after_end[9..].find("-----") {
                rest = &after_end[9 + trailer_end + 5..];
            } else {
                rest = "";
            }
        } else {
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn redact_urls(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("://") {
        let scheme_sep = pos + rel;
        let url_end = input[scheme_sep + 3..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
            .map_or(input.len(), |i| scheme_sep + 3 + i);
        out.push_str(&input[pos..scheme_sep + 3]);
        let after_scheme = &input[scheme_sep + 3..url_end];
        out.push_str(&sanitize_url_body(after_scheme));
        pos = url_end;
    }
    out.push_str(&input[pos..]);
    out
}

fn sanitize_url_body(body: &str) -> String {
    let (authority_and_path, fragment) = match body.split_once('#') {
        Some((before, frag)) => (before, Some(frag)),
        None => (body, None),
    };
    let (before_query, query) = match authority_and_path.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (authority_and_path, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], &before_query[idx..]),
        None => (before_query, ""),
    };

    let mut out = String::with_capacity(body.len());
    if let Some((_, host)) = authority.rsplit_once('@') {
        out.push_str(REDACTED);
        out.push('@');
        out.push_str(host);
    } else {
        out.push_str(authority);
    }
    out.push_str(path);

    if let Some(q) = query {
        out.push('?');
        for (idx, part) in q.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if let Some((k, v)) = part.split_once('=') {
                if is_secret_key(k) {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(REDACTED);
                } else {
                    out.push_str(k);
                    out.push('=');
                    out.push_str(v);
                }
            } else {
                out.push_str(part);
            }
        }
    }

    if let Some(frag) = fragment {
        out.push('#');
        out.push_str(frag);
    }
    out
}

fn redact_auth_schemes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let matched = ["Bearer ", "Basic "].into_iter().find(|scheme| {
            let len = scheme.len();
            i + len <= bytes.len()
                && input[i..i + len].eq_ignore_ascii_case(scheme)
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        });
        if let Some(scheme) = matched {
            let prefix_end = i + scheme.len();
            out.push_str(&input[i..prefix_end]);
            let mut j = prefix_end;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                out.push(bytes[j] as char);
                j += 1;
            }
            let token_start = j;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && !matches!(bytes[j], b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
            {
                j += 1;
            }
            if j > token_start {
                out.push_str(REDACTED);
            }
            i = j;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn redact_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && is_uuid_at(bytes, i) {
            out.push_str(REDACTED);
            i += 36;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_uuid_at(bytes: &[u8], start: usize) -> bool {
    if start > 0 && bytes[start - 1].is_ascii_hexdigit() {
        return false;
    }
    if start + 36 < bytes.len() && bytes[start + 36].is_ascii_hexdigit() {
        return false;
    }
    let slice = &bytes[start..start + 36];
    for (idx, &b) in slice.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_key_values(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && (i == 0 || !is_key_char(bytes[i - 1])) {
            let key_start = i;
            let mut key_end = i;
            while key_end < bytes.len() && is_key_char(bytes[key_end]) {
                key_end += 1;
            }
            let key = &input[key_start..key_end];
            if is_secret_key(key) {
                let mut sep = key_end;
                // Optional closing quote around JSON key: `"password": "val"`
                let key_quoted = key_start > 0
                    && matches!(bytes[key_start - 1], b'"' | b'\'')
                    && sep < bytes.len()
                    && bytes[sep] == bytes[key_start - 1];
                if key_quoted {
                    sep += 1;
                }
                while sep < bytes.len() && bytes[sep] == b' ' {
                    sep += 1;
                }
                if sep < bytes.len() && matches!(bytes[sep], b'=' | b':') {
                    let mut val_start = sep + 1;
                    while val_start < bytes.len() && bytes[val_start] == b' ' {
                        val_start += 1;
                    }
                    if val_start < bytes.len() {
                        out.push_str(&input[key_start..val_start]);
                        let quote =
                            matches!(bytes[val_start], b'"' | b'\'').then_some(bytes[val_start]);
                        if let Some(q) = quote {
                            out.push(q as char);
                            let mut val_end = val_start + 1;
                            while val_end < bytes.len() {
                                if bytes[val_end] == b'\\' && val_end + 1 < bytes.len() {
                                    val_end += 2;
                                    continue;
                                }
                                if bytes[val_end] == q {
                                    break;
                                }
                                val_end += 1;
                            }
                            out.push_str(REDACTED);
                            if val_end < bytes.len() && bytes[val_end] == q {
                                out.push(q as char);
                                i = val_end + 1;
                            } else {
                                i = val_end;
                            }
                        } else {
                            let mut val_end = val_start;
                            while val_end < bytes.len()
                                && !bytes[val_end].is_ascii_whitespace()
                                && !matches!(
                                    bytes[val_end],
                                    b',' | b';' | b')' | b']' | b'}' | b'&'
                                )
                            {
                                val_end += 1;
                            }
                            if val_end > val_start {
                                out.push_str(REDACTED);
                            }
                            i = val_end;
                        }
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_key_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEYS.iter().any(|&k| k == lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use smol_str::SmolStr;
    use std::time::Duration;

    #[test]
    fn sanitize_redacts_uuids_tokens_passwords_keys_and_urls() {
        let raw = concat!(
            "dial failed for https://alice:s3cr3tPass@sub.example.com/path?token=tok_12345&foo=ok ",
            "uuid=550e8400-e29b-41d4-a716-446655440000 ",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig ",
            "\"private_key\": \"superPrivateKey123\", password=myPassword99 ",
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY----- ",
            "custom=MY_API_SECRET_VALUE"
        );
        let cleaned = sanitize_text(raw, Some("MY_API_SECRET_VALUE"));

        for leaked in [
            "alice",
            "s3cr3tPass",
            "tok_12345",
            "550e8400-e29b-41d4-a716-446655440000",
            "eyJhbGciOiJIUzI1NiJ9",
            "superPrivateKey123",
            "myPassword99",
            "MIIEvQIBADANBgkqhkiG9w0BAQ==",
            "MY_API_SECRET_VALUE",
        ] {
            assert!(
                !cleaned.contains(leaked),
                "sanitized output leaked '{leaked}': {cleaned}"
            );
        }
        assert!(cleaned.contains("sub.example.com/path"));
        assert!(cleaned.contains("foo=ok"));
        assert!(cleaned.contains(REDACTED));
    }

    #[test]
    fn summarize_logbook_aggregates_top_error_and_retry_domains() {
        let now = SystemTime::now();
        let make_entry = |id, level, kind, subject, count, message: &str, domain: Option<&str>| {
            let mut fields = serde_json::Map::new();
            if let Some(d) = domain {
                fields.insert("domain".into(), json!(d));
            }
            Entry {
                id,
                rev: id,
                time: now - Duration::from_secs(60),
                last: (count > 1).then_some(now),
                count,
                kind: SmolStr::new(kind),
                level,
                subject: SmolStr::new(subject),
                message: message.to_string(),
                fields,
            }
        };

        let entries = vec![
            make_entry(
                1,
                Level::Error,
                "dialer-proxy.check",
                "HK-01",
                4,
                "failed with password=supersecret",
                Some("blocked.example.com:443"),
            ),
            make_entry(
                2,
                Level::Warning,
                "proxy-provider.update",
                "https://user:pass@sub.airport.example/list?token=abc",
                2,
                "retry timed out",
                None,
            ),
            make_entry(
                3,
                Level::Info,
                "engine.start",
                "",
                1,
                "engine started",
                None,
            ),
        ];

        let summary = summarize_logbook_entries(&entries, 10, None);
        assert!(summary.enabled);
        assert_eq!(summary.entries_scanned, 3);
        assert_eq!(summary.errors, 4);
        assert_eq!(summary.warnings, 2);
        assert_eq!(summary.top_domains.len(), 2);

        assert_eq!(summary.top_domains[0].domain, "blocked.example.com");
        assert_eq!(summary.top_domains[0].errors, 4);
        assert_eq!(summary.top_domains[0].retries, 3);
        assert!(!summary.top_domains[0].last_message.contains("supersecret"));

        assert_eq!(summary.top_domains[1].domain, "sub.airport.example");
        assert_eq!(summary.top_domains[1].warnings, 2);
        assert_eq!(summary.top_domains[1].retries, 1);
        assert!(!summary.top_domains[1].domain.contains("pass"));
        assert!(!summary.top_domains[1].domain.contains("abc"));
    }
}
