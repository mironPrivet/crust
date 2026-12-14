//! Integration tests for `GET /doctor` and `GET /diagnostics/report`:
//! SQLite `logbook` error/retry domains, `traffic/ledger` stats, active TLS
//! fingerprints (`clientFingerprint` / `fingerprintMlKem`), `chain-health`,
//! DNS / TUN / inbounds status, and strict secret sanitization.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Request, StatusCode};
use dashmap::DashMap;
use http_body_util::BodyExt as _;
use meow_api::routes::{create_router, AppState};
use meow_common::chain_health::{ChainTarget, ChainVerdict};
use meow_common::{logbook, traffic_ledger, DnsMode};
use meow_dns::Resolver;
use meow_trie::DomainTrie;
use meow_tunnel::Tunnel;
use parking_lot::RwLock;
use tokio::sync::broadcast;
use tower::ServiceExt as _;

const API_SECRET: &str = "doctor-api-secret-xyz987";
const VLESS_UUID: &str = "11111111-2222-3333-4444-555555555555";

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn doctor_endpoint_aggregates_all_sections_and_redacts_secrets() {
    let raw_yaml = format!(
        r#"
mode: rule
log-level: debug
mixed-port: 7890
socks-port: 7891
allow-lan: false
global-client-fingerprint: chrome
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: normal
  nameserver:
    - https://dnsuser:dnspass123@1.1.1.1/dns-query?token=dnstoken999
tun:
  enable: false
  device: utun9
  stack: system
  mtu: 9000
  auto-route: global
  dns-hijack:
    - any:53
listeners:
  - name: mixed-extra
    type: mixed
    listen: 127.0.0.1
    port: 17890
proxies:
  - name: VLESS-TLS-01
    type: vless
    server: exit.example.com
    port: 443
    uuid: {VLESS_UUID}
    tls: true
    servername: exit.example.com
    client-fingerprint: chrome
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [DIRECT, REJECT]
    url: https://www.gstatic.com/generate_204
    interval: 300
rules:
  - MATCH,DIRECT
"#
    );

    let raw = meow_config::parse_raw_yaml(&raw_yaml).unwrap();
    let resolver = Arc::new(Resolver::new(
        vec!["8.8.8.8:53".parse().unwrap()],
        vec![],
        DnsMode::Normal,
        DomainTrie::new(),
        true,
        true,
    ));
    let tunnel = Tunnel::new(resolver);
    let meow_config::RebuildResult { proxies, rules, .. } =
        meow_config::rebuild_from_raw(&raw).unwrap();

    // Record a blocked chain-health verdict on the Auto URLTest group.
    let auto_group = proxies.get("Auto").expect("Auto group exists");
    let health = auto_group
        .chain_health()
        .expect("URLTest group exposes chain_health");
    let target = ChainTarget::from_server_addr("exit.example.com:443").unwrap();
    health.note_owner(&target, "VLESS-TLS-01");
    health.record_reached(&target, "DIRECT");
    health.record_failed(
        &target,
        "REJECT",
        ChainVerdict::Probe {
            hold: Duration::from_secs(300),
        },
        "eof",
    );

    tunnel.update_proxies(proxies, Default::default());
    tunnel.update_rules(rules);

    let named_listeners = meow_config::resolve_named_listeners(&raw).unwrap();

    // Install isolated SQLite logbook and traffic ledger in tempdirs.
    let lb_dir = tempfile::tempdir().unwrap();
    let tr_dir = tempfile::tempdir().unwrap();
    logbook::install(lb_dir.path(), logbook::Options::default()).unwrap();
    traffic_ledger::install(tr_dir.path(), traffic_ledger::Options::default()).unwrap();

    // Populate logbook with error/retry events containing embedded secrets.
    let injected_uuid = "550e8400-e29b-41d4-a716-446655440000";
    let injected_bearer = "eyJhbGciOiJIUzI1NiJ9.secretPayload.sig";
    let injected_pw = "UltraSecretPass42!";
    let injected_pem = "MIIEvQIBADANBgkqhkiG9w0BAQEFAAOCAQ8A";

    for attempt in 1..=3 {
        logbook::event(
            logbook::kind::DIALER_PROXY_CHECK,
            logbook::Level::Error,
            format!(
                "retry #{attempt} failed: password={injected_pw} uuid={injected_uuid} \
                 Authorization: Bearer {injected_bearer} api={API_SECRET} \
                 -----BEGIN PRIVATE KEY-----\n{injected_pem}\n-----END PRIVATE KEY-----"
            ),
        )
        .subject("VLESS-TLS-01")
        .field("domain", "flaky.example.org:443")
        .coalesce()
        .record();
    }

    logbook::event(
        logbook::kind::PROXY_PROVIDER_UPDATE,
        logbook::Level::Warning,
        "provider fetch retry timed out for https://subuser:subpass@provider.example.net/sub?token=subtok777",
    )
    .subject("https://subuser:subpass@provider.example.net/sub?token=subtok777")
    .record();

    // Populate traffic ledger.
    let route = traffic_ledger::Route::from("VLESS-TLS-01");
    traffic_ledger::add(
        &"api.example.com".into(),
        &"curl".into(),
        &route,
        4096,
        16384,
        5,
    );

    let state = Arc::new(AppState {
        tunnel,
        secret: Some(API_SECRET.to_string()),
        config_path: None,
        raw_config: Arc::new(RwLock::new(raw)),
        log_tx: broadcast::channel(16).0,
        proxy_providers: Arc::new(DashMap::new()),
        provider_dialer_registry: Default::default(),
        ntp_reconcile: None,
        rule_providers: Arc::new(RwLock::new(HashMap::new())),
        rule_provider_refresh: Default::default(),
        proxy_provider_refresh: Default::default(),
        listeners: named_listeners,
        external_ui: None,
        traffic_feed: Default::default(),
        dns_server: Default::default(),
        ui_storage: Default::default(),
        listener_gate: None,
        inbound: Default::default(),
        cors: Default::default(),
    });

    let app = create_router(Arc::clone(&state));

    // Unauthenticated request must be rejected with 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::get("/doctor")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Authenticated GET /doctor and alias GET /diagnostics/report both succeed.
    for uri in ["/doctor?days=7&top=5", "/diagnostics/report?days=7&top=5"] {
        let resp = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header("authorization", format!("Bearer {API_SECRET}"))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
        let raw_json = body_text(resp).await;

        // Strictly assert zero secret leakage across the entire JSON payload.
        for secret in [
            API_SECRET,
            VLESS_UUID,
            injected_uuid,
            injected_bearer,
            injected_pw,
            injected_pem,
            "dnspass123",
            "dnstoken999",
            "dnsuser",
            "subpass",
            "subtok777",
            "subuser",
        ] {
            assert!(
                !raw_json.contains(secret),
                "{uri} leaked secret '{secret}' in body: {raw_json}"
            );
        }

        let v: serde_json::Value = serde_json::from_str(&raw_json).unwrap();

        // Engine
        assert_eq!(v["engine"]["mode"], "rule");
        assert_eq!(v["engine"]["logLevel"], "debug");

        // Logbook top error/retry domains
        assert_eq!(v["logbook"]["enabled"], true);
        assert!(v["logbook"]["errors"].as_u64().unwrap() >= 3);
        let top_domains = v["logbook"]["topDomains"].as_array().unwrap();
        assert_eq!(top_domains[0]["domain"], "flaky.example.org");
        assert_eq!(top_domains[0]["errors"], 3);
        assert_eq!(top_domains[0]["retries"], 2);
        assert!(top_domains
            .iter()
            .any(|d| d["domain"] == "provider.example.net"));

        // Traffic ledger
        assert_eq!(v["traffic"]["enabled"], true);
        assert!(v["traffic"]["download"].as_u64().unwrap() >= 16384);
        assert!(v["traffic"]["topHosts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["name"] == "example.com"));
        assert!(v["traffic"]["topPolicies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "VLESS-TLS-01"));

        // TLS fingerprints
        assert_eq!(v["tlsFingerprints"]["globalClientFingerprint"], "chrome");
        assert_eq!(v["tlsFingerprints"]["totalProxiesWithFingerprint"], 1);
        let profiles = v["tlsFingerprints"]["profiles"].as_array().unwrap();
        assert_eq!(profiles[0]["clientFingerprint"], "chrome");
        assert!(profiles[0]["fingerprintMlKem"].is_boolean());

        // Chain health
        assert_eq!(v["chainHealth"]["healthy"], false);
        assert_eq!(v["chainHealth"]["blockedEntries"], 1);
        let groups = v["chainHealth"]["groups"].as_array().unwrap();
        assert_eq!(groups[0]["group"], "Auto");
        assert_eq!(groups[0]["targets"][0]["target"], "exit.example.com:443");
        assert_eq!(groups[0]["targets"][0]["carrier"], "DIRECT");
        assert_eq!(groups[0]["targets"][0]["blocked"][0]["member"], "REJECT");

        // DNS / TUN / Inbounds
        assert_eq!(v["dns"]["enabled"], true);
        assert_eq!(v["dns"]["mode"], "normal");
        assert_eq!(v["tun"]["running"], false);
        assert_eq!(v["tun"]["device"], "utun9");
        assert_eq!(v["tun"]["stack"], "system");
        assert_eq!(v["inbounds"]["ports"].as_array().unwrap().len(), 2);
        assert!(v["inbounds"]["named"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["name"] == "mixed-extra"));
    }

    logbook::uninstall();
    traffic_ledger::uninstall();
}
