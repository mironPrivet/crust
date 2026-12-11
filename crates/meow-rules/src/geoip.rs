//! `GEOIP` rule — match on the **destination** IP's country.
//!
//! At parse time the country's CIDR list is materialised into a shared
//! [`crate::ip_set::IpRangeSet`] via [`crate::country_index::CountryIndex`].
//! Match becomes one binary search — no MMDB lookup, no allocation.
//!
//! upstream: `rules/common/geoip.go::Rule` (the `isSource = false` path)

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};

use crate::adapter::{intern_adapter, Adapter};
use smol_str::SmolStr;

use crate::country_index::CountryRanges;
use crate::ip_set::IpRangeSet;
use std::sync::Arc;

/// Go's `lan` pseudo-country (`rules/common/geoip.go::isLan`): private,
/// unspecified, loopback, multicast and link-local-unicast addresses of
/// both families. Needs no GeoIP database.
pub fn lan_ranges() -> CountryRanges {
    static LAN: std::sync::OnceLock<CountryRanges> = std::sync::OnceLock::new();
    Arc::clone(LAN.get_or_init(|| {
        Arc::new(IpRangeSet::from_nets(
            [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "0.0.0.0/32",
                "::/128",
                "127.0.0.0/8",
                "::1/128",
                "224.0.0.0/4",
                "ff00::/8",
                "169.254.0.0/16",
                "fe80::/10",
            ]
            .iter()
            .map(|n| n.parse().expect("static CIDR")),
        ))
    }))
}

/// Whether a `GEOIP`/`SRC-GEOIP` payload is the `lan` pseudo-country.
pub fn is_lan_country(country: &str) -> bool {
    country.eq_ignore_ascii_case("lan")
}

pub struct GeoIpRule {
    country: SmolStr,
    adapter: Adapter,
    no_resolve: bool,
    ranges: CountryRanges,
}

impl GeoIpRule {
    pub fn new(country: &str, adapter: &str, no_resolve: bool, ranges: CountryRanges) -> Self {
        Self {
            // Go lower-cases the payload (`NewGEOIP`), so `/connections`
            // reports `cn`/`lan`.
            country: country.to_lowercase().into(),
            adapter: intern_adapter(adapter),
            no_resolve,
            ranges,
        }
    }
}

impl GeoIpRule {
    pub fn ranges(&self) -> &CountryRanges {
        &self.ranges
    }
}

impl Rule for GeoIpRule {
    fn rule_type(&self) -> RuleType {
        RuleType::GeoIp
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        metadata.dst_ip.is_some_and(|ip| self.ranges.contains(ip))
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.country
    }

    /// The country's coalesced IPv4+IPv6 range count — mihomo's
    /// `GetRecodeSize` for `GET /rules`'s `size`.
    fn size(&self) -> i64 {
        // Go skips the `lan` pseudo-rule in `GetRecodeSize`.
        if is_lan_country(&self.country) {
            return 0;
        }
        let (v4, v6) = self.ranges.interval_counts();
        (v4 + v6) as i64
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve
    }

    fn never_matches(&self) -> bool {
        // A payload absent from the loaded index materialises as an
        // empty range set — the rule can never fire (same precedent as
        // `GeoSiteRule`; #625).
        self.ranges.is_empty()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_set::IpRangeSetBuilder;
    use std::net::IpAddr;
    use std::sync::Arc;

    fn helper() -> RuleMatchHelper {
        RuleMatchHelper
    }

    #[test]
    fn geoip_empty_ranges_never_matches() {
        // A country code absent from the loaded index materialises as an
        // empty set — the rule is provably dead and must not pin a
        // resolution demand (#625).
        let r = GeoIpRule::new("ZZ", "P", false, Arc::new(IpRangeSetBuilder::new().build()));
        assert!(r.never_matches());
        let meta = Metadata {
            dst_ip: Some("10.0.0.1".parse::<IpAddr>().unwrap()),
            ..Default::default()
        };
        assert!(!r.match_metadata(&meta, &helper()));
    }

    #[test]
    fn lan_matches_like_go_is_lan() {
        let r = GeoIpRule::new("LAN", "P", true, lan_ranges());
        assert_eq!(r.payload(), "lan");
        assert_eq!(r.size(), 0);
        assert!(!r.never_matches());
        for ip in [
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "239.255.255.255",
            "::1",
            "fe80::1",
            "::",
            "fd00::1",
            "ff02::1",
        ] {
            let meta = Metadata {
                dst_ip: Some(ip.parse::<IpAddr>().unwrap()),
                ..Default::default()
            };
            assert!(r.match_metadata(&meta, &helper()), "{ip} must be LAN");
        }
        for ip in [
            "8.8.8.8",
            "172.32.0.1",
            "192.169.0.1",
            "100.64.0.1",
            "255.255.255.255",
            "2001:db8::1",
            "240.0.0.1",
        ] {
            let meta = Metadata {
                dst_ip: Some(ip.parse::<IpAddr>().unwrap()),
                ..Default::default()
            };
            assert!(!r.match_metadata(&meta, &helper()), "{ip} is not LAN");
        }
    }

    #[test]
    fn geoip_non_empty_ranges_stays_live() {
        let mut b = IpRangeSetBuilder::new();
        b.add_v4("10.0.0.0/8".parse().unwrap());
        let r = GeoIpRule::new("US", "P", false, Arc::new(b.build()));
        assert!(!r.never_matches());
        assert!(r.should_resolve_ip());
    }
}
