//! In-memory config repair (owner decision, CF-05..CF-08).
//!
//! A config that Go mihomo accepts, or whose only defect is a typo-level
//! mistake, must START. Wherever a safe, unambiguous repair exists the
//! document is repaired **in memory** (the user's file is never rewritten
//! by this module) and one `WARN` line is logged per repair, prefixed
//! `config repaired:`. Where no unambiguous repair exists the safest
//! (fail-closed) one is chosen and the line says so loudly.
//!
//! Repair kinds:
//!
//! - **names**: surrounding whitespace trimmed (proxy / group / listener
//!   names, group members, `dialer-proxy`, rule targets); empty proxy name
//!   -> `proxy-<index>`, empty group name -> `group-<index>`; duplicate
//!   group / listener names -> `-2`, `-3`, ... suffix (duplicate proxy
//!   names keep crust's existing last-wins binding + warning).
//! - **proxy values**: `type`/`cipher`/`network` case folded, whitespace
//!   around `server`/`port`/`uuid` trimmed, unknown `ip-version` removed,
//!   unknown / missing `type` -> the entry is kept out of the proxy set.
//! - **`dialer-proxy`**: trimmed; unknown name, self reference or a cycle
//!   -> the reference is dropped (the proxy then dials directly).
//! - **groups**: unknown `type` -> `select`; bad `strategy`/`url`/
//!   `filter`/`interval`/`tolerance` -> default; cyclic member -> dropped;
//!   missing members -> dropped; no valid member left -> single `REJECT`.
//! - **rules**: case/whitespace/trailing-comma/flag-position fixes; an
//!   unknown target -> `REJECT` (fail closed); unknown type, missing
//!   payload or bad payload -> a never-matching placeholder that keeps the
//!   rule's slot (numbering and hit counts stay stable).
//! - **listeners / controller / dns**: duplicate port -> later entry
//!   dropped; unparsable `external-controller`/`dns.listen` -> disabled;
//!   `listeners[].proxy` naming nothing -> `REJECT`; `listeners[].rule`
//!   naming no block -> cleared; malformed `authentication` entry ->
//!   dropped; `dns` nameserver with a bad port -> dropped.
//!
//! `strict: true` (ADR-0002 opt-in) turns every repair back into the
//! original refusal: [`repair_raw_config`] is then a no-op and the build
//! keeps its hard errors.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use tracing::warn;

use crate::raw::RawConfig;

/// Log of every repair emitted since the last [`take_repairs`] — the list
/// `-t` prints. Capped so a hostile document cannot grow it unbounded.
static LOG: Mutex<Vec<String>> = Mutex::new(Vec::new());
const LOG_CAP: usize = 4096;

/// Drain the repairs recorded process-wide since the last call.
pub fn take_repairs() -> Vec<String> {
    let mut seen = HashSet::new();
    LOG.lock()
        .map(|mut l| std::mem::take(&mut *l))
        .unwrap_or_default()
        .into_iter()
        .filter(|m| seen.insert(m.clone()))
        .collect()
}

/// Log one repair at WARN (`config repaired: <msg>`) and remember it.
pub(crate) fn note(msg: &str) {
    warn!("config repaired: {msg}");
    if let Ok(mut l) = LOG.lock() {
        if l.len() < LOG_CAP {
            l.push(msg.to_string());
        }
    }
}

/// Repair collector for one pass over a document.
pub(crate) struct Cx<'a> {
    pub out: Vec<String>,
    origin: Option<&'a str>,
}

impl Cx<'_> {
    pub(crate) fn fix(&mut self, msg: String) {
        let msg = match self.origin {
            Some(o) => format!("{o}: {msg}"),
            None => msg,
        };
        note(&msg);
        self.out.push(msg);
    }
}

pub(crate) const BUILTIN_TARGETS: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "COMPATIBLE",
    "PASS",
    "PASS-RULE",
    "GLOBAL",
];

/// Repair `raw` in place. Returns the repair messages (also logged at
/// WARN). A no-op under `strict: true`.
pub fn repair_raw_config(raw: &mut RawConfig, origin: Option<&str>) -> Vec<String> {
    if raw.strict == Some(true) {
        return Vec::new();
    }
    let mut cx = Cx {
        out: Vec::new(),
        origin,
    };
    repair_proxy_names(raw, &mut cx);
    repair_groups(raw, &mut cx);
    repair_dialer_proxies(raw, &mut cx);
    repair_listeners(raw, &mut cx);
    repair_auth_and_addresses(raw, &mut cx);
    cx.out
}

fn repair_proxy_names(raw: &mut RawConfig, cx: &mut Cx<'_>) {
    let Some(proxies) = raw.proxies.as_mut() else {
        return;
    };
    let mut keep = Vec::with_capacity(proxies.len());
    for (i, mut p) in std::mem::take(proxies).into_iter().enumerate() {
        // name: numbers/bools stringified, whitespace trimmed, empty -> default.
        let name_now = match p.get("name") {
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(v @ (serde_json::Value::Number(_) | serde_json::Value::Bool(_))) => {
                Some(v.to_string())
            }
            _ => None,
        };
        let name = match name_now.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => {
                if Some(t) != name_now.as_deref() || !p["name"].is_string() {
                    cx.fix(format!(
                        "proxies[{i}]: name {:?} -> {t:?} (whitespace trimmed)",
                        name_now.as_deref().unwrap_or("")
                    ));
                }
                t.to_string()
            }
            _ => {
                let d = format!("proxy-{i}");
                cx.fix(format!(
                    "proxies[{i}]: empty/missing name -> default name {d:?}"
                ));
                d
            }
        };
        // Duplicate proxy names keep the existing last-wins / live-beats-
        // placeholder handling (already accepted with a warning, and it
        // never lets a broken later duplicate shadow a live earlier one).
        let unique = name.clone();
        p.insert("name".into(), serde_json::Value::String(unique.clone()));
        match p.get("type") {
            Some(serde_json::Value::String(t)) => {
                let folded = t.trim().to_ascii_lowercase();
                if !KNOWN_PROXY_TYPES.contains(&folded.as_str()) {
                    cx.fix(format!(
                        "proxy {unique:?} (proxies[{i}]): unknown proxy type {t:?} -> entry kept \
                         OUT of the proxy set; groups naming it lose that member, rules naming \
                         it become REJECT"
                    ));
                    continue;
                }
                if folded != *t {
                    cx.fix(format!(
                        "proxy {unique:?}: `type` {t:?} -> {folded:?} (whitespace/case normalized)"
                    ));
                    p.insert("type".into(), serde_json::Value::String(folded));
                }
            }
            _ => {
                cx.fix(format!(
                    "proxy {unique:?} (proxies[{i}]): missing/non-string `type` -> entry kept OUT \
                     of the proxy set; groups naming it lose that member, rules naming it become \
                     REJECT"
                ));
                continue;
            }
        }
        if !repair_proxy_values(&mut p, &unique, i, cx) {
            continue;
        }
        keep.push(p);
    }
    *proxies = keep;
}

/// Proxy `type` spellings crust (or Go mihomo) knows. Anything else is a
/// typo / unknown protocol and the entry is kept out of the proxy set.
const KNOWN_PROXY_TYPES: &[&str] = &[
    "direct",
    "reject",
    "dns",
    "rematch",
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "snell",
    "mieru",
    "anytls",
    "sudoku",
    "masque",
    "trusttunnel",
    "ssh",
    "socks5",
    "http",
];

/// Types that cannot dial without a `server` and a `port`.
const NEEDS_ENDPOINT: &[&str] = &[
    "ss",
    "ssr",
    "vmess",
    "vless",
    "trojan",
    "hysteria",
    "hysteria2",
    "tuic",
    "wireguard",
    "snell",
    "mieru",
    "anytls",
    "sudoku",
    "masque",
    "trusttunnel",
    "ssh",
    "socks5",
    "http",
];

const IP_VERSIONS: &[&str] = &["dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"];

fn trimmed_string_field(
    p: &mut HashMap<String, serde_json::Value>,
    key: &str,
    lower: bool,
    label: &str,
    cx: &mut Cx<'_>,
) {
    let Some(serde_json::Value::String(s)) = p.get(key) else {
        return;
    };
    let mut fixed = s.trim().to_string();
    if lower {
        fixed = fixed.to_ascii_lowercase();
    }
    if fixed != *s {
        cx.fix(format!(
            "{label}: `{key}` {s:?} -> {fixed:?} (whitespace/case normalized)"
        ));
        p.insert(key.to_string(), serde_json::Value::String(fixed));
    }
}

/// Per-proxy value repairs shared by every protocol.
/// Returns `false` when the entry cannot be made dialable (missing
/// `server`/`port`) and must be kept out of the proxy set.
fn repair_proxy_values(
    p: &mut HashMap<String, serde_json::Value>,
    name: &str,
    index: usize,
    cx: &mut Cx<'_>,
) -> bool {
    let label = format!("proxy {name:?}");
    trimmed_string_field(p, "server", false, &label, cx);
    trimmed_string_field(p, "uuid", false, &label, cx);
    trimmed_string_field(p, "cipher", true, &label, cx);
    trimmed_string_field(p, "network", true, &label, cx);
    // `port: ' 8388 '` (quoted, padded) -> integer.
    if let Some(serde_json::Value::String(s)) = p.get("port") {
        if let Ok(n) = s.trim().parse::<u32>() {
            let old = s.clone();
            cx.fix(format!("{label}: `port` {old:?} -> {n} (quoted integer)"));
            p.insert("port".into(), serde_json::Value::from(n));
        }
    }
    // ip-version: case-fold; an unknown spelling is removed (default dual).
    if let Some(serde_json::Value::String(v)) = p.get("ip-version") {
        let folded = v.trim().to_ascii_lowercase();
        if IP_VERSIONS.contains(&folded.as_str()) {
            if folded != *v {
                cx.fix(format!("{label}: `ip-version` {v:?} -> {folded:?}"));
                p.insert("ip-version".into(), serde_json::Value::String(folded));
            }
        } else {
            cx.fix(format!(
                "{label}: unknown `ip-version` {v:?} (expected {}) -> removed, default `dual`",
                IP_VERSIONS.join("|")
            ));
            p.remove("ip-version");
        }
    }
    let ty = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if NEEDS_ENDPOINT.contains(&ty) {
        let server_missing = match p.get("server") {
            None | Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::String(s)) => s.trim().is_empty(),
            _ => false,
        };
        let port_missing = matches!(p.get("port"), None | Some(serde_json::Value::Null))
            || p.get("port")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.trim().is_empty());
        if server_missing || port_missing {
            let what = match (server_missing, port_missing) {
                (true, true) => "`server` and `port`",
                (true, false) => "`server`",
                _ => "`port`",
            };
            cx.fix(format!(
                "{label} (proxies[{index}], type {ty:?}): mandatory {what} missing -> entry kept \
                 OUT of the proxy set; groups naming it lose that member, rules naming it \
                 become REJECT"
            ));
            return false;
        }
    }
    true
}

const GROUP_TYPES: &[&str] = &["select", "url-test", "fallback", "load-balance", "relay"];
const LB_STRATEGIES: &[&str] = &["consistent-hashing", "round-robin", "sticky-sessions"];

/// `expected-status` grammar (mihomo `NewUnsignedRanges`): `*`/empty or
/// `,`//`/`-separated codes and `lo-hi` ranges, at most 28 terms.
fn expected_status_ok(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() || s == "*" {
        return true;
    }
    let terms: Vec<&str> = s.split([',', '/']).collect();
    if terms.len() > 28 {
        return false;
    }
    let num = |p: &str| {
        let p = p.trim_matches(['[', ' ', ']']);
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
    };
    terms.iter().filter(|t| !t.trim().is_empty()).all(|t| {
        let mut parts = t.trim().split('-');
        let a = parts.next().is_some_and(num);
        let b = parts.next().is_none_or(num);
        a && b && parts.next().is_none()
    })
}

fn url_ok(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|p| matches!(p.scheme(), "http" | "https") && p.has_host())
}

fn repair_groups(raw: &mut RawConfig, cx: &mut Cx<'_>) {
    let proxy_names: HashSet<String> = raw
        .proxies
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    let providers: HashSet<String> = raw
        .proxy_providers
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let Some(groups) = raw.proxy_groups.as_mut() else {
        return;
    };
    // 1. names: trim, empty -> default, duplicates (also against proxies
    //    and built-ins) -> -2/-3 suffix.
    let mut taken: HashSet<String> = proxy_names;
    taken.extend(
        BUILTIN_TARGETS
            .iter()
            .filter(|n| **n != "GLOBAL")
            .map(|s| (*s).to_string()),
    );
    for (i, g) in groups.iter_mut().enumerate() {
        let t = g.name.trim().to_string();
        let base = if t.is_empty() {
            let d = format!("group-{i}");
            cx.fix(format!(
                "proxy-groups[{i}]: empty name -> default name {d:?}"
            ));
            d
        } else {
            if t != g.name {
                cx.fix(format!(
                    "proxy-groups[{i}]: name {:?} -> {t:?} (whitespace trimmed)",
                    g.name
                ));
            }
            t
        };
        let mut unique = base.clone();
        let mut n = 2;
        while taken.contains(&unique) {
            unique = format!("{base}-{n}");
            n += 1;
        }
        if unique != base {
            cx.fix(format!(
                "proxy-groups[{i}]: duplicate name {base:?} (already a proxy, group or \
                 built-in) -> {unique:?}; references to {base:?} keep pointing at the first holder"
            ));
        }
        taken.insert(unique.clone());
        g.name = unique;
    }
    let group_names: HashSet<String> = groups.iter().map(|g| g.name.clone()).collect();
    let _ = &group_names;
    let member_ok = |m: &str| taken.contains(m) || m == "GLOBAL";
    // 2. per-group values.
    for g in groups.iter_mut() {
        let label = format!("proxy-group {:?}", g.name);
        // type
        let ty = g.group_type.trim().to_ascii_lowercase();
        if GROUP_TYPES.contains(&ty.as_str()) {
            if ty != g.group_type {
                cx.fix(format!(
                    "{label}: `type` {:?} -> {ty:?} (whitespace/case normalized)",
                    g.group_type
                ));
                g.group_type = ty;
            }
        } else {
            cx.fix(format!(
                "{label}: unknown `type` {:?} -> \"select\"",
                g.group_type
            ));
            g.group_type = "select".into();
        }
        if let Some(st) = g.strategy.clone() {
            let f = st.trim().to_ascii_lowercase();
            if !LB_STRATEGIES.contains(&f.as_str()) && !f.is_empty() {
                cx.fix(format!(
                    "{label}: unknown `strategy` {st:?} -> \"consistent-hashing\" (default)"
                ));
                g.strategy = None;
            } else if f != st {
                cx.fix(format!("{label}: `strategy` {st:?} -> {f:?}"));
                g.strategy = Some(f);
            }
        }
        if let Some(u) = g.url.clone() {
            let t = u.trim();
            if t.is_empty() || !url_ok(t) {
                cx.fix(format!(
                    "{label}: `url` {u:?} is not an http(s) URL -> default test URL"
                ));
                g.url = None;
            } else if t != u {
                cx.fix(format!(
                    "{label}: `url` {u:?} -> {t:?} (whitespace trimmed)"
                ));
                g.url = Some(t.to_string());
            }
        }
        if let Some(i) = g.interval {
            if i > meow_common::MAX_DURATION_SECS {
                cx.fix(format!(
                    "{label}: `interval` {i} exceeds the {}s ceiling -> default",
                    meow_common::MAX_DURATION_SECS
                ));
                g.interval = None;
            }
        }
        if let Some(es) = g.expected_status.clone() {
            if !expected_status_ok(&es) {
                cx.fix(format!(
                    "{label}: `expected-status` {es:?} is not a status range list -> unset (any status)"
                ));
                g.expected_status = None;
            }
        }
        for (field, slot) in [
            ("filter", &mut g.filter),
            ("exclude-filter", &mut g.exclude_filter),
        ] {
            if let Some(f) = slot.clone() {
                if let Some(bad) = f
                    .split('`')
                    .find_map(|part| fancy_regex::Regex::new(part).err().map(|e| e.to_string()))
                {
                    cx.fix(format!(
                        "{label}: `{field}` {f:?} is not a valid regex ({bad}) -> removed"
                    ));
                    *slot = None;
                }
            }
        }
        // members
        if let Some(members) = g.proxies.take() {
            let mut kept = Vec::with_capacity(members.len());
            for m in members {
                let t = m.trim();
                if t != m && member_ok(t) {
                    cx.fix(format!(
                        "{label}: member {m:?} -> {t:?} (whitespace trimmed)"
                    ));
                    kept.push(t.to_string());
                } else if member_ok(&m) {
                    kept.push(m);
                } else {
                    cx.fix(format!(
                        "{label}: member {m:?} names no proxy, group or built-in -> dropped"
                    ));
                }
            }
            g.proxies = Some(kept);
        }
        if let Some(uses) = g.use_providers.take() {
            let mut kept = Vec::with_capacity(uses.len());
            for p in uses {
                let t = p.trim();
                if providers.contains(t) {
                    if t != p {
                        cx.fix(format!(
                            "{label}: `use` {p:?} -> {t:?} (whitespace trimmed)"
                        ));
                    }
                    kept.push(t.to_string());
                } else {
                    cx.fix(format!(
                        "{label}: `use` {p:?} names no proxy-provider -> dropped"
                    ));
                }
            }
            g.use_providers = Some(kept);
        }
    }
    // 3. cycles through group membership: drop the member that closes one.
    let index: HashMap<String, usize> = groups
        .iter()
        .enumerate()
        .map(|(i, g)| (g.name.clone(), i))
        .collect();
    fn dfs(
        i: usize,
        groups: &mut [crate::raw::RawProxyGroup],
        index: &HashMap<String, usize>,
        state: &mut [u8],
        stack: &mut Vec<String>,
        cx: &mut Cx<'_>,
    ) {
        state[i] = 1;
        stack.push(groups[i].name.clone());
        let members = groups[i].proxies.clone().unwrap_or_default();
        let mut keep = Vec::with_capacity(members.len());
        for m in members {
            match index.get(&m) {
                Some(&j) if state[j] == 1 => {
                    cx.fix(format!(
                        "proxy-group {:?}: member {m:?} closes a group cycle ({} -> {m}) -> dropped",
                        groups[i].name,
                        stack.join(" -> ")
                    ));
                }
                Some(&j) => {
                    if state[j] == 0 {
                        dfs(j, groups, index, state, stack, cx);
                    }
                    keep.push(m);
                }
                None => keep.push(m),
            }
        }
        if groups[i].proxies.is_some() {
            groups[i].proxies = Some(keep);
        }
        stack.pop();
        state[i] = 2;
    }
    let mut state = vec![0u8; groups.len()];
    for i in 0..groups.len() {
        if state[i] == 0 {
            dfs(i, groups, &index, &mut state, &mut Vec::new(), cx);
        }
    }
    // 4. a group with no way left to get a member: single REJECT (fail closed).
    for g in groups.iter_mut() {
        let dynamic = g.include_all.unwrap_or(false)
            || g.include_all_proxies.unwrap_or(false)
            || g.include_all_providers.unwrap_or(false);
        let has_members = g.proxies.as_ref().is_some_and(|p| !p.is_empty())
            || g.use_providers.as_ref().is_some_and(|u| !u.is_empty());
        if !dynamic && !has_members {
            cx.fix(format!(
                "proxy-group {:?}: no valid member left -> single member REJECT (fail closed; \
                 add real members to the group)",
                g.name
            ));
            g.proxies = Some(vec!["REJECT".into()]);
        }
    }
}

/// Names a `dialer-proxy` / listener `proxy:` / rule target may resolve to
/// from the document alone: proxies, groups, built-ins, `GLOBAL`.
pub(crate) fn declared_target_names(raw: &RawConfig) -> HashSet<String> {
    let mut names: HashSet<String> = BUILTIN_TARGETS.iter().map(|s| (*s).to_string()).collect();
    for p in raw.proxies.as_deref().unwrap_or(&[]) {
        if let Some(n) = p.get("name").and_then(|v| v.as_str()) {
            names.insert(n.to_string());
        }
    }
    for g in raw.proxy_groups.as_deref().unwrap_or(&[]) {
        names.insert(g.name.clone());
    }
    names
}

fn repair_dialer_proxies(raw: &mut RawConfig, cx: &mut Cx<'_>) {
    let names = declared_target_names(raw);
    let Some(proxies) = raw.proxies.as_mut() else {
        return;
    };
    // 1. trim / unknown / self.
    for p in proxies.iter_mut() {
        let Some(me) = p.get("name").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let Some(serde_json::Value::String(d)) = p.get("dialer-proxy") else {
            continue;
        };
        let d = d.clone();
        let t = d.trim();
        if t.is_empty() {
            continue; // `""` unsets the chain in mihomo
        }
        if t == me {
            cx.fix(format!(
                "proxy {me:?}: `dialer-proxy` points to itself -> removed (dials directly)"
            ));
            p.remove("dialer-proxy");
        } else if !names.contains(t) {
            cx.fix(format!(
                "proxy {me:?}: `dialer-proxy` {t:?} names no proxy or group -> removed (dials directly)"
            ));
            p.remove("dialer-proxy");
        } else if t != d {
            cx.fix(format!(
                "proxy {me:?}: `dialer-proxy` {d:?} -> {t:?} (whitespace trimmed)"
            ));
            p.insert(
                "dialer-proxy".into(),
                serde_json::Value::String(t.to_string()),
            );
        }
    }
    // 2. leaf -> leaf cycles: break at the edge that closes the loop.
    let edge_of = |p: &HashMap<String, serde_json::Value>| -> Option<(String, String)> {
        Some((
            p.get("name")?.as_str()?.to_string(),
            p.get("dialer-proxy")?.as_str()?.trim().to_string(),
        ))
        .filter(|(_, d)| !d.is_empty())
    };
    for start in 0..proxies.len() {
        let mut path: Vec<String> = Vec::new();
        let mut cur = start;
        loop {
            let Some((name, dialer)) = edge_of(&proxies[cur]) else {
                break;
            };
            if path.contains(&dialer) || dialer == name {
                cx.fix(format!(
                    "proxy {name:?}: `dialer-proxy` {dialer:?} closes a cycle ({} -> {dialer}) \
                     -> removed (dials directly)",
                    path.join(" -> ")
                ));
                proxies[cur].remove("dialer-proxy");
                break;
            }
            path.push(name);
            match proxies
                .iter()
                .position(|p| p.get("name").and_then(|v| v.as_str()) == Some(dialer.as_str()))
            {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
}

/// Repair `value` into something `parse_optional_socket_addr` accepts, or
/// `None` when it cannot be (the caller then disables the endpoint).
fn repair_socket_addr(value: &str) -> Option<String> {
    let v = value.trim();
    let probe = v
        .strip_prefix(':')
        .map_or_else(|| v.to_string(), |p| format!("0.0.0.0:{p}"));
    if probe.parse::<std::net::SocketAddr>().is_ok() {
        return Some(v.to_string());
    }
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return Some(format!("127.0.0.1:{v}"))
            .filter(|s| s.parse::<std::net::SocketAddr>().is_ok());
    }
    if let Some(port) = v.strip_prefix("localhost:") {
        return Some(format!("127.0.0.1:{port}"))
            .filter(|s| s.parse::<std::net::SocketAddr>().is_ok());
    }
    None
}

fn repair_addr_field(field: &str, slot: &mut Option<String>, cx: &mut Cx<'_>) {
    let Some(v) = slot.clone() else { return };
    if v.is_empty() {
        return;
    }
    match repair_socket_addr(&v) {
        Some(fixed) if fixed == v => {}
        Some(fixed) => {
            cx.fix(format!("{field}: {v:?} -> {fixed:?}"));
            *slot = Some(fixed);
        }
        None => {
            cx.fix(format!(
                "{field}: {v:?} is not a socket address -> disabled (the endpoint is not started)"
            ));
            *slot = None;
        }
    }
}

fn repair_auth_and_addresses(raw: &mut RawConfig, cx: &mut Cx<'_>) {
    if let Some(auth) = raw.authentication.take() {
        let mut kept = Vec::with_capacity(auth.len());
        for entry in auth {
            if entry.trim().is_empty() {
                kept.push(entry);
                continue;
            }
            match entry.find(':') {
                None => cx.fix(
                    "authentication: malformed entry (no ':') -> entry dropped (Go ignores it too)"
                        .to_string(),
                ),
                Some(0) => cx.fix(
                    "authentication: entry with an empty username -> entry dropped".to_string(),
                ),
                Some(_) => kept.push(entry),
            }
        }
        raw.authentication = Some(kept);
    }
    repair_addr_field("external-controller", &mut raw.external_controller, cx);
    if let Some(dns) = raw.dns.as_mut() {
        repair_addr_field("dns.listen", &mut dns.listen, cx);
        for (field, list) in [
            ("dns.nameserver", &mut dns.nameserver),
            ("dns.fallback", &mut dns.fallback),
            (
                "dns.proxy-server-nameserver",
                &mut dns.proxy_server_nameserver,
            ),
            ("dns.direct-nameserver", &mut dns.direct_nameserver),
        ] {
            let Some(servers) = list.take() else { continue };
            let mut kept = Vec::with_capacity(servers.len());
            for s in servers {
                match meow_dns::upstream::NameServerEntry::parse(&s) {
                    Err(e) => cx.fix(format!(
                        "{field}: entry {s:?} is not a usable nameserver ({e}) -> entry dropped"
                    )),
                    Ok(_) => kept.push(s),
                }
            }
            *list = Some(kept);
        }
    }
}

fn repair_listeners(raw: &mut RawConfig, cx: &mut Cx<'_>) {
    // Duplicate ports: the later claimant is dropped (Go starts and the
    // second bind fails at runtime; here the config simply never asks).
    let mut used: HashMap<u16, String> = HashMap::new();
    let mut claim = |port: u16, who: &str, cx: &mut Cx<'_>| -> bool {
        if port == 0 {
            return true;
        }
        if let Some(first) = used.get(&port) {
            cx.fix(format!(
                "{who}: port {port} is already used by {first} -> {who} dropped"
            ));
            return false;
        }
        used.insert(port, who.to_string());
        true
    };
    for (key, slot) in [
        ("mixed-port", &mut raw.mixed_port),
        ("socks-port", &mut raw.socks_port),
        ("port", &mut raw.port),
        ("redir-port", &mut raw.redir_port),
        ("tproxy-port", &mut raw.tproxy_port),
    ] {
        if let Some(p) = *slot {
            if !claim(p, key, cx) {
                *slot = None;
            }
        }
    }
    let declared = declared_target_names(raw);
    let sub_rules: HashSet<String> = raw
        .sub_rules
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let providers: HashSet<String> = raw
        .proxy_providers
        .as_ref()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let Some(listeners) = raw.listeners.as_mut() else {
        return;
    };
    let mut names: HashSet<String> = HashSet::new();
    let mut keep = Vec::with_capacity(listeners.len());
    for mut l in std::mem::take(listeners) {
        let t = l.name.trim().to_string();
        if t != l.name {
            cx.fix(format!(
                "listener {:?}: name -> {t:?} (whitespace trimmed)",
                l.name
            ));
            l.name = t.clone();
        }
        let mut unique = t.clone();
        let mut n = 2;
        while names.contains(&unique) {
            unique = format!("{t}-{n}");
            n += 1;
        }
        if unique != t {
            cx.fix(format!("listener {t:?}: duplicate name -> {unique:?}"));
            l.name = unique.clone();
        }
        names.insert(unique.clone());
        if l.port.as_ref().map_or(0, |p| p.ports().len()) <= 1 {
            if let Some(p) = l.single_port() {
                if !claim(p, &format!("listener {unique:?}"), cx) {
                    continue;
                }
            }
        }
        if let Some(p) = l.proxy.clone().filter(|s| !s.is_empty()) {
            let tp = p.trim();
            if !declared.contains(tp) && !providers.contains(tp) {
                cx.fix(format!(
                    "listener {unique:?}: `proxy` {tp:?} names no proxy or group -> REJECT \
                     (fail closed; Go fails each connection with 'proxy not found')"
                ));
                l.proxy = Some("REJECT".into());
            } else if tp != p {
                cx.fix(format!(
                    "listener {unique:?}: `proxy` {p:?} -> {tp:?} (whitespace trimmed)"
                ));
                l.proxy = Some(tp.to_string());
            }
        }
        if let Some(r) = l.rule.clone().filter(|s| !s.is_empty()) {
            let tr = r.trim();
            if !sub_rules.contains(tr) {
                cx.fix(format!(
                    "listener {unique:?}: `rule` {tr:?} names no sub-rules block -> cleared \
                     (the listener uses the main rules)"
                ));
                l.rule = None;
            } else if tr != r {
                l.rule = Some(tr.to_string());
            }
        }
        keep.push(l);
    }
    *listeners = keep;
}

#[cfg(test)]
mod tests;
