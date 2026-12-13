//! Embedded offline catalogs for IEEE OUIs, major CDN/Cloud prefixes, IXPs,
//! and estimated submarine cable paths.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::OnceLock;

use ipnet::IpNet;
use serde::Deserialize;

use crate::model::SubmarineCable;

/// Embedded IEEE OUI prefix table (`"xx:yy:zz"` lowercase -> vendor name).
const OUI_JSON: &str = include_str!("../data/oui_prefixes.json");
/// Embedded curated CDN / Cloud / Anycast IPv4 and IPv6 CIDR prefixes.
const CDN_JSON: &str = include_str!("../data/cdn_cloud_prefixes.json");
/// Embedded curated major Internet Exchange Point peering prefixes.
const IXP_JSON: &str = include_str!("../data/ixp_prefixes.json");
/// Embedded estimated global submarine cable landings and waypoints.
const CABLES_JSON: &str = include_str!("../data/submarine_cables.json");

#[derive(Debug, Clone, PartialEq)]
pub struct IxpEntry {
    pub name: String,
    pub city: String,
    pub country: String,
    pub lat: f64,
    pub lon: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdnCloudEntry {
    pub provider: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
struct RawCdnEntry {
    cidr: String,
    provider: String,
    role: String,
}

#[derive(Debug, Deserialize)]
struct RawIxpEntry {
    cidr: String,
    name: String,
    city: String,
    country: String,
    lat: f64,
    lon: f64,
}

struct ParsedCdnRule {
    net: IpNet,
    entry: CdnCloudEntry,
}

struct ParsedIxpRule {
    net: IpNet,
    entry: IxpEntry,
}

static OUI_MAP: OnceLock<HashMap<String, String>> = OnceLock::new();
static CDN_RULES: OnceLock<Vec<ParsedCdnRule>> = OnceLock::new();
static IXP_RULES: OnceLock<Vec<ParsedIxpRule>> = OnceLock::new();
static CABLES: OnceLock<Vec<SubmarineCable>> = OnceLock::new();

fn oui_map() -> &'static HashMap<String, String> {
    OUI_MAP.get_or_init(|| {
        serde_json::from_str::<HashMap<String, String>>(OUI_JSON).unwrap_or_default()
    })
}

fn cdn_rules() -> &'static [ParsedCdnRule] {
    CDN_RULES.get_or_init(|| {
        let raw: Vec<RawCdnEntry> = serde_json::from_str(CDN_JSON).unwrap_or_default();
        raw.into_iter()
            .filter_map(|item| {
                let net: IpNet = item.cidr.parse().ok()?;
                Some(ParsedCdnRule {
                    net,
                    entry: CdnCloudEntry {
                        provider: item.provider,
                        role: item.role,
                    },
                })
            })
            .collect()
    })
}

fn ixp_rules() -> &'static [ParsedIxpRule] {
    IXP_RULES.get_or_init(|| {
        let raw: Vec<RawIxpEntry> = serde_json::from_str(IXP_JSON).unwrap_or_default();
        raw.into_iter()
            .filter_map(|item| {
                let net: IpNet = item.cidr.parse().ok()?;
                Some(ParsedIxpRule {
                    net,
                    entry: IxpEntry {
                        name: item.name,
                        city: item.city,
                        country: item.country,
                        lat: item.lat,
                        lon: item.lon,
                    },
                })
            })
            .collect()
    })
}

/// Looks up an IEEE OUI vendor name from a MAC address string (e.g. `"00:15:5d:01:02:03"`).
pub fn lookup_oui_vendor(mac: &str) -> Option<String> {
    let cleaned: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() < 6 {
        return None;
    }
    let prefix = format!("{}:{}:{}", &cleaned[0..2], &cleaned[2..4], &cleaned[4..6]);
    oui_map().get(&prefix).cloned()
}

/// Matches an IP address against the embedded CDN/Cloud/Anycast prefix catalog.
pub fn lookup_cdn_or_cloud(ip: IpAddr) -> Option<CdnCloudEntry> {
    cdn_rules()
        .iter()
        .filter(|r| r.net.contains(&ip))
        .max_by_key(|r| r.net.prefix_len())
        .map(|r| r.entry.clone())
}

/// Matches an IP address against the embedded Internet Exchange Point prefix catalog.
pub fn lookup_ixp(ip: IpAddr) -> Option<&'static IxpEntry> {
    ixp_rules()
        .iter()
        .filter(|r| r.net.contains(&ip))
        .max_by_key(|r| r.net.prefix_len())
        .map(|r| &r.entry)
}

/// Returns the embedded catalog of estimated submarine cable systems.
pub fn submarine_cables() -> &'static [SubmarineCable] {
    CABLES.get_or_init(|| serde_json::from_str::<Vec<SubmarineCable>>(CABLES_JSON).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalogs_parse_valid_cidrs_ouis_and_cables() {
        assert_eq!(
            lookup_oui_vendor("00:15:5D:aa:bb:cc").as_deref(),
            Some("Microsoft Hyper-V")
        );
        assert_eq!(
            lookup_oui_vendor("00-15-5d-01-02-03").as_deref(),
            Some("Microsoft Hyper-V")
        );
        assert_eq!(lookup_oui_vendor("02:ff:ee:00:00:01"), None);

        let cf = lookup_cdn_or_cloud("1.1.1.1".parse().unwrap()).expect("Cloudflare prefix");
        assert_eq!(cf.provider, "Cloudflare");
        assert_eq!(lookup_cdn_or_cloud("192.0.2.55".parse().unwrap()), None);

        let ixp = lookup_ixp("80.81.192.10".parse().unwrap()).expect("DE-CIX prefix");
        assert_eq!(ixp.name, "DE-CIX Frankfurt");

        let cables = submarine_cables();
        assert!(cables.len() >= 10);
        assert!(cables.iter().all(|c| !c.coordinates.is_empty()));
    }
}
