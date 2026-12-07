//! `meow-cli doctor`: compact self-diagnostic report from `GET /doctor`.

use std::fmt::Write as _;

use serde::Deserialize;

use crate::client::with_query;
use crate::format::{self, Table};
use crate::{Ctx, DoctorArgs};

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct DoctorReport {
    generated_at: String,
    engine: EngineSummary,
    logbook: LogbookSummary,
    traffic: TrafficSummary,
    tls_fingerprints: TlsFingerprintSummary,
    chain_health: ChainHealthSummary,
    dns: DnsSummary,
    tun: TunSummary,
    inbounds: InboundsSummary,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct EngineSummary {
    version: String,
    mode: String,
    log_level: String,
    ipv6: bool,
    open_connections: usize,
    upload_total: u64,
    download_total: u64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct LogbookSummary {
    enabled: bool,
    error: Option<String>,
    entries_scanned: usize,
    errors: u64,
    warnings: u64,
    top_domains: Vec<DomainIssueSummary>,
    recent_errors: Vec<SanitizedLogEntry>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct DomainIssueSummary {
    domain: String,
    errors: u64,
    warnings: u64,
    retries: u64,
    total_events: u64,
    kinds: Vec<String>,
    last_message: String,
    last_seen: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct SanitizedLogEntry {
    id: u64,
    time: String,
    level: String,
    kind: String,
    subject: String,
    count: u32,
    message: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TrafficSummary {
    enabled: bool,
    error: Option<String>,
    from: String,
    to: String,
    upload: u64,
    download: u64,
    requests: u64,
    top_hosts: Vec<TrafficRowSummary>,
    top_policies: Vec<TrafficRowSummary>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TrafficRowSummary {
    name: String,
    upload: u64,
    download: u64,
    requests: u64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TlsFingerprintSummary {
    #[serde(rename = "globalClientFingerprint")]
    global_client_fingerprint: Option<String>,
    total_proxies_with_fingerprint: usize,
    mlkem_enabled_proxies: usize,
    mlkem_disabled_proxies: usize,
    profiles: Vec<TlsFingerprintProfile>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TlsFingerprintProfile {
    #[serde(rename = "clientFingerprint")]
    client_fingerprint: String,
    #[serde(rename = "fingerprintMlKem")]
    fingerprint_mlkem: Option<bool>,
    count: usize,
    proxies: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct ChainHealthSummary {
    healthy: bool,
    groups_checked: usize,
    targets_tracked: usize,
    blocked_entries: usize,
    groups: Vec<ChainHealthGroupSummary>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct ChainHealthGroupSummary {
    group: String,
    #[serde(rename = "type")]
    group_type: String,
    targets_tracked: usize,
    blocked_count: usize,
    targets: Vec<ChainHealthTargetSummary>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct ChainHealthTargetSummary {
    target: String,
    owners: Vec<String>,
    carrier: Option<String>,
    failing: Vec<String>,
    blocked: Vec<ChainHealthBlockedSummary>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct ChainHealthBlockedSummary {
    member: String,
    remaining_secs: u64,
    level: u8,
    reason: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct DnsSummary {
    enabled: bool,
    server_running: bool,
    listen: Option<String>,
    mode: String,
    ipv6: bool,
    fake_ip_v4: Option<String>,
    fake_ip_v6: Option<String>,
    cached_entries: usize,
    upstreams: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct TunSummary {
    running: bool,
    owner: String,
    device: Option<String>,
    stack: Option<String>,
    mtu: Option<u16>,
    auto_route: Option<String>,
    outbound_interface: Option<String>,
    dns_hijack: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct InboundsSummary {
    bind_address: String,
    allow_lan: bool,
    ports: Vec<InboundPortSummary>,
    named: Vec<NamedInboundSummary>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct InboundPortSummary {
    kind: String,
    port: u16,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
struct NamedInboundSummary {
    name: String,
    #[serde(rename = "type")]
    listener_type: String,
    listen: Option<String>,
    port: Option<u16>,
}

pub async fn run(ctx: &Ctx, args: &DoctorArgs) -> anyhow::Result<()> {
    let days = args.days.to_string();
    let top = args.top.to_string();
    let path = with_query("/doctor", &[("days", Some(&days)), ("top", Some(&top))]);
    let answer = ctx.client.get(&path).await?;
    let authority = ctx.client.authority().to_string();
    ctx.show(answer, |report: DoctorReport| {
        render_report(&report, &authority)
    })
}

fn render_report(report: &DoctorReport, authority: &str) -> anyhow::Result<String> {
    let mut out = String::new();

    writeln!(
        out,
        "meow doctor ({} at {}, {})",
        report.engine.version,
        authority,
        format::time(&report.generated_at)
    )?;
    writeln!(
        out,
        "engine       mode={}, log-level={}, ipv6={}, connections={}, up={}, down={}",
        report.engine.mode,
        report.engine.log_level,
        on_off(report.engine.ipv6),
        report.engine.open_connections,
        format::bytes(report.engine.upload_total),
        format::bytes(report.engine.download_total),
    )?;

    // DNS
    let mut dns_parts = vec![
        format!("enabled={}", on_off(report.dns.enabled)),
        format!("mode={}", report.dns.mode),
        format!("ipv6={}", on_off(report.dns.ipv6)),
        format!("cached={}", report.dns.cached_entries),
    ];
    if let Some(listen) = &report.dns.listen {
        dns_parts.push(format!(
            "listen={listen}({})",
            if report.dns.server_running {
                "up"
            } else {
                "down"
            }
        ));
    }
    if let Some(v4) = &report.dns.fake_ip_v4 {
        dns_parts.push(format!("fake-ip={v4}"));
    }
    if !report.dns.upstreams.is_empty() {
        dns_parts.push(format!("upstreams={}", report.dns.upstreams.len()));
    }
    writeln!(out, "dns          {}", dns_parts.join(", "))?;

    // TUN
    let mut tun_parts = vec![format!(
        "{} (owner={})",
        on_off(report.tun.running),
        report.tun.owner
    )];
    if let Some(dev) = &report.tun.device {
        tun_parts.push(format!("device={dev}"));
    }
    if let Some(stack) = &report.tun.stack {
        tun_parts.push(format!("stack={stack}"));
    }
    if let Some(mtu) = report.tun.mtu {
        tun_parts.push(format!("mtu={mtu}"));
    }
    if let Some(ar) = &report.tun.auto_route {
        tun_parts.push(format!("auto-route={ar}"));
    }
    if let Some(iface) = &report.tun.outbound_interface {
        tun_parts.push(format!("outbound-iface={iface}"));
    }
    writeln!(out, "tun          {}", tun_parts.join(", "))?;

    // Inbounds
    let port_list: Vec<String> = report
        .inbounds
        .ports
        .iter()
        .map(|p| format!("{}:{}", p.kind, p.port))
        .collect();
    let ports_str = if port_list.is_empty() {
        "none".to_string()
    } else {
        port_list.join(", ")
    };
    writeln!(
        out,
        "inbounds     bind={}, allow-lan={}, ports=[{}], named={}",
        report.inbounds.bind_address,
        on_off(report.inbounds.allow_lan),
        ports_str,
        report.inbounds.named.len()
    )?;
    if !report.inbounds.named.is_empty() {
        let mut table = Table::new(&["TYPE", "ADDRESS", "NAME"]);
        for l in &report.inbounds.named {
            let addr = match (&l.listen, l.port) {
                (Some(host), Some(port)) => {
                    if host.contains(':') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    }
                }
                _ => "-".to_string(),
            };
            table.row(vec![l.listener_type.clone(), addr, l.name.clone()]);
        }
        out.push_str(&table.render());
    }

    // TLS fingerprints
    writeln!(out, "\n[tls-fingerprints]")?;
    writeln!(
        out,
        "global={}, proxies-with-fp={}, mlkem-on={}, mlkem-off={}",
        report
            .tls_fingerprints
            .global_client_fingerprint
            .as_deref()
            .unwrap_or("none"),
        report.tls_fingerprints.total_proxies_with_fingerprint,
        report.tls_fingerprints.mlkem_enabled_proxies,
        report.tls_fingerprints.mlkem_disabled_proxies,
    )?;
    if !report.tls_fingerprints.profiles.is_empty() {
        let mut table = Table::new(&["FINGERPRINT", "MLKEM", "COUNT", "PROXIES"]);
        for p in &report.tls_fingerprints.profiles {
            let mlkem = match p.fingerprint_mlkem {
                Some(true) => "yes",
                Some(false) => "no",
                None => "-",
            };
            table.row(vec![
                p.client_fingerprint.clone(),
                mlkem.to_string(),
                p.count.to_string(),
                p.proxies.join(", "),
            ]);
        }
        out.push_str(&table.render());
    }

    // Chain health
    writeln!(out, "\n[chain-health]")?;
    writeln!(
        out,
        "status={}, groups={}, tracked-targets={}, blocked={}",
        if report.chain_health.healthy {
            "healthy"
        } else {
            "degraded"
        },
        report.chain_health.groups_checked,
        report.chain_health.targets_tracked,
        report.chain_health.blocked_entries,
    )?;
    if !report.chain_health.groups.is_empty() {
        let mut table = Table::new(&["GROUP", "CARRIER", "BLOCKED", "FAILING", "TARGET"]);
        for g in &report.chain_health.groups {
            for t in &g.targets {
                let blocked_str = if t.blocked.is_empty() {
                    "-".to_string()
                } else {
                    t.blocked
                        .iter()
                        .map(|b| format!("{}({}s:{})", b.member, b.remaining_secs, b.reason))
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let failing_str = if t.failing.is_empty() {
                    "-".to_string()
                } else {
                    t.failing.join(",")
                };
                table.row(vec![
                    g.group.clone(),
                    t.carrier.clone().unwrap_or_else(|| "-".to_string()),
                    blocked_str,
                    failing_str,
                    t.target.clone(),
                ]);
            }
        }
        if !table.is_empty() {
            out.push_str(&table.render());
        }
    }

    // Logbook
    writeln!(out, "\n[logbook]")?;
    if !report.logbook.enabled {
        writeln!(out, "disabled")?;
    } else if let Some(err) = &report.logbook.error {
        writeln!(out, "error: {err}")?;
    } else {
        writeln!(
            out,
            "scanned={}, errors={}, warnings={}",
            report.logbook.entries_scanned, report.logbook.errors, report.logbook.warnings,
        )?;
        if !report.logbook.top_domains.is_empty() {
            let mut table = Table::new(&["ERRORS", "RETRIES", "WARNINGS", "KINDS", "DOMAIN"]);
            for d in &report.logbook.top_domains {
                table.row(vec![
                    d.errors.to_string(),
                    d.retries.to_string(),
                    d.warnings.to_string(),
                    d.kinds.join(","),
                    d.domain.clone(),
                ]);
            }
            out.push_str(&table.render());
        } else {
            writeln!(out, "no error/retry domains recorded")?;
        }
        if !report.logbook.recent_errors.is_empty() {
            writeln!(out, "recent issues:")?;
            for e in &report.logbook.recent_errors {
                let subj = if e.subject.is_empty() {
                    String::new()
                } else {
                    format!("[{}] ", e.subject)
                };
                writeln!(
                    out,
                    "  {} {:<7} {} {}{} (x{})",
                    format::time(&e.time),
                    e.level,
                    e.kind,
                    subj,
                    e.message,
                    e.count
                )?;
            }
        }
    }

    // Traffic ledger
    writeln!(out, "\n[traffic-ledger]")?;
    if !report.traffic.enabled {
        writeln!(out, "disabled")?;
    } else if let Some(err) = &report.traffic.error {
        writeln!(out, "error: {err}")?;
    } else {
        writeln!(
            out,
            "window={}..{}, up={}, down={}, requests={}",
            report.traffic.from,
            report.traffic.to,
            format::bytes(report.traffic.upload),
            format::bytes(report.traffic.download),
            report.traffic.requests,
        )?;
        if !report.traffic.top_hosts.is_empty() {
            let mut table = Table::new(&["UP", "DOWN", "REQS", "HOST"]);
            for row in &report.traffic.top_hosts {
                table.row(vec![
                    format::bytes(row.upload),
                    format::bytes(row.download),
                    row.requests.to_string(),
                    row.name.clone(),
                ]);
            }
            out.push_str(&table.render());
        }
        if !report.traffic.top_policies.is_empty() {
            let mut table = Table::new(&["UP", "DOWN", "REQS", "POLICY"]);
            for row in &report.traffic.top_policies {
                table.row(vec![
                    format::bytes(row.upload),
                    format::bytes(row.download),
                    row.requests.to_string(),
                    row.name.clone(),
                ]);
            }
            out.push_str(&table.render());
        }
    }

    Ok(out)
}

fn on_off(on: bool) -> &'static str {
    if on {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_full_diagnostic_report_compactly() {
        let report = DoctorReport {
            generated_at: "2026-12-07T10:00:00Z".into(),
            engine: EngineSummary {
                version: "v0.9.0".into(),
                mode: "rule".into(),
                log_level: "info".into(),
                ipv6: true,
                open_connections: 3,
                upload_total: 2048,
                download_total: 4096,
            },
            logbook: LogbookSummary {
                enabled: true,
                error: None,
                entries_scanned: 12,
                errors: 4,
                warnings: 1,
                top_domains: vec![DomainIssueSummary {
                    domain: "broken.example.com".into(),
                    errors: 4,
                    warnings: 0,
                    retries: 3,
                    total_events: 4,
                    kinds: vec!["dialer-proxy.check".into()],
                    last_message: "timed out".into(),
                    last_seen: "2026-12-07T09:59:00Z".into(),
                }],
                recent_errors: vec![SanitizedLogEntry {
                    id: 7,
                    time: "2026-12-07T09:59:00Z".into(),
                    level: "error".into(),
                    kind: "dialer-proxy.check".into(),
                    subject: "HK-01".into(),
                    count: 4,
                    message: "timed out".into(),
                }],
            },
            traffic: TrafficSummary {
                enabled: true,
                error: None,
                from: "2026-12-01".into(),
                to: "2026-12-07".into(),
                upload: 1024 * 1024,
                download: 5 * 1024 * 1024,
                requests: 42,
                top_hosts: vec![TrafficRowSummary {
                    name: "example.com".into(),
                    upload: 512 * 1024,
                    download: 2 * 1024 * 1024,
                    requests: 20,
                }],
                top_policies: vec![TrafficRowSummary {
                    name: "HK-01".into(),
                    upload: 1024 * 1024,
                    download: 5 * 1024 * 1024,
                    requests: 42,
                }],
            },
            tls_fingerprints: TlsFingerprintSummary {
                global_client_fingerprint: Some("chrome".into()),
                total_proxies_with_fingerprint: 2,
                mlkem_enabled_proxies: 2,
                mlkem_disabled_proxies: 0,
                profiles: vec![TlsFingerprintProfile {
                    client_fingerprint: "chrome".into(),
                    fingerprint_mlkem: Some(true),
                    count: 2,
                    proxies: vec!["HK-01".into(), "JP-01".into()],
                }],
            },
            chain_health: ChainHealthSummary {
                healthy: false,
                groups_checked: 1,
                targets_tracked: 1,
                blocked_entries: 1,
                groups: vec![ChainHealthGroupSummary {
                    group: "Auto".into(),
                    group_type: "URLTest".into(),
                    targets_tracked: 1,
                    blocked_count: 1,
                    targets: vec![ChainHealthTargetSummary {
                        target: "exit.example.com:443".into(),
                        owners: vec!["Exit".into()],
                        carrier: Some("JP-01".into()),
                        failing: vec!["HK-01".into()],
                        blocked: vec![ChainHealthBlockedSummary {
                            member: "HK-01".into(),
                            remaining_secs: 240,
                            level: 1,
                            reason: "eof".into(),
                        }],
                    }],
                }],
            },
            dns: DnsSummary {
                enabled: true,
                server_running: true,
                listen: Some("127.0.0.1:1053".into()),
                mode: "fake-ip".into(),
                ipv6: true,
                fake_ip_v4: Some("198.18.0.1/16".into()),
                fake_ip_v6: None,
                cached_entries: 15,
                upstreams: vec!["https://1.1.1.1/dns-query".into()],
            },
            tun: TunSummary {
                running: true,
                owner: "top-level".into(),
                device: Some("utun0".into()),
                stack: Some("system".into()),
                mtu: Some(9000),
                auto_route: Some("global".into()),
                outbound_interface: Some("eth0".into()),
                dns_hijack: vec!["any:53".into()],
            },
            inbounds: InboundsSummary {
                bind_address: "127.0.0.1".into(),
                allow_lan: false,
                ports: vec![InboundPortSummary {
                    kind: "mixed".into(),
                    port: 7890,
                }],
                named: vec![NamedInboundSummary {
                    name: "vless-in".into(),
                    listener_type: "vless".into(),
                    listen: Some("127.0.0.1".into()),
                    port: Some(8443),
                }],
            },
        };

        let rendered = render_report(&report, "127.0.0.1:9090").unwrap();
        assert!(rendered.contains("meow doctor (v0.9.0 at 127.0.0.1:9090"));
        assert!(rendered.contains("[tls-fingerprints]"));
        assert!(rendered.contains("chrome"));
        assert!(rendered.contains("[chain-health]"));
        assert!(rendered.contains("status=degraded"));
        assert!(rendered.contains("HK-01(240s:eof)"));
        assert!(rendered.contains("[logbook]"));
        assert!(rendered.contains("broken.example.com"));
        assert!(rendered.contains("[traffic-ledger]"));
        assert!(rendered.contains("example.com"));
        assert!(rendered.contains("vless-in"));
    }

    #[test]
    fn renders_disabled_logbook_and_ledger_gracefully() {
        let report = DoctorReport {
            generated_at: "2026-12-07T10:00:00Z".into(),
            engine: EngineSummary {
                version: "v0.9.0".into(),
                mode: "rule".into(),
                log_level: "info".into(),
                ..Default::default()
            },
            chain_health: ChainHealthSummary {
                healthy: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let rendered = render_report(&report, "127.0.0.1:9090").unwrap();
        assert!(rendered.contains("[logbook]\ndisabled\n"));
        assert!(rendered.contains("[traffic-ledger]\ndisabled\n"));
        assert!(rendered.contains("status=healthy"));
    }
}
