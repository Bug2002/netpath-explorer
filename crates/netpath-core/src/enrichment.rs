//! Offline MaxMind MMDB, local rDNS, CDN/IXP catalog matching, and explicit
//! opt-in online enrichment (RDAP, RIPEstat, RIPE Atlas).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use maxminddb::{geoip2, Reader};
use serde_json::Value;
use uuid::Uuid;

use crate::catalogs::{lookup_cdn_or_cloud, lookup_ixp};
use crate::model::{Confidence, CoreError, GeoRecord, ProbeProtocol, RouteHop, RouteTrace};

const ONLINE_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const RDAP_DEFAULT_BASE: &str = "https://rdap.org";
const RIPESTAT_DEFAULT_BASE: &str = "https://stat.ripe.net";
const ATLAS_DEFAULT_BASE: &str = "https://atlas.ripe.net";

/// Local-first IP enrichment engine opening optional MaxMind MMDB files.
pub struct EnrichmentEngine {
    city_reader: Option<Reader<Vec<u8>>>,
    asn_reader: Option<Reader<Vec<u8>>>,
}

impl std::fmt::Debug for EnrichmentEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrichmentEngine")
            .field("has_city_mmdb", &self.city_reader.is_some())
            .field("has_asn_mmdb", &self.asn_reader.is_some())
            .finish()
    }
}

impl Default for EnrichmentEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl EnrichmentEngine {
    /// Opens `GeoLite2-City.mmdb` / `GeoIP2-City.mmdb` and `GeoLite2-ASN.mmdb` / `GeoIP2-ASN.mmdb`
    /// if present under `geoip_dir`. Missing files leave those readers `None` cleanly.
    pub fn new(geoip_dir: Option<PathBuf>) -> Self {
        let Some(dir) = geoip_dir else {
            return Self {
                city_reader: None,
                asn_reader: None,
            };
        };

        let city_reader = open_first_existing(&dir, &["GeoLite2-City.mmdb", "GeoIP2-City.mmdb"]);
        let asn_reader = open_first_existing(&dir, &["GeoLite2-ASN.mmdb", "GeoIP2-ASN.mmdb"]);

        Self {
            city_reader,
            asn_reader,
        }
    }

    /// Returns whether a local City MMDB database is loaded.
    pub fn has_city_db(&self) -> bool {
        self.city_reader.is_some()
    }

    /// Returns whether a local ASN MMDB database is loaded.
    pub fn has_asn_db(&self) -> bool {
        self.asn_reader.is_some()
    }

    /// Enriches `ip` strictly using local/offline data (MMDBs + bundled CDN/IXP catalogs + optional local PTR rDNS).
    ///
    /// Missing MMDB coordinates remain `None` rather than fabricated.
    pub fn enrich_offline(&self, ip: IpAddr, resolve_rdns: bool) -> (GeoRecord, Option<String>) {
        let now = now_ns();
        let rdns = if resolve_rdns {
            resolve_rdns_ptr(ip)
        } else {
            None
        };

        if !is_public_routable(ip) {
            return (
                GeoRecord {
                    ip: ip.to_string(),
                    lat: None,
                    lon: None,
                    accuracy_radius_km: None,
                    country: None,
                    city: None,
                    asn: None,
                    as_org: None,
                    cdn_provider: None,
                    ixp_name: None,
                    is_anycast_or_cdn: false,
                    is_private_or_reserved: true,
                    source: "local_classification".to_string(),
                    confidence: Confidence::Exact,
                    observed_at_ns: now,
                },
                rdns,
            );
        }

        let mut lat = None;
        let mut lon = None;
        let mut accuracy_radius_km = None;
        let mut country = None;
        let mut city = None;
        let mut asn = None;
        let mut as_org = None;
        let mut source_parts: Vec<&'static str> = Vec::new();

        if let Some(ref reader) = self.city_reader {
            if let Ok(lookup) = reader.lookup(ip) {
                if let Ok(Some(rec)) = lookup.decode::<geoip2::City<'_>>() {
                    lat = rec.location.latitude;
                    lon = rec.location.longitude;
                    accuracy_radius_km = rec.location.accuracy_radius.map(u32::from);
                    country = rec.country.iso_code.map(str::to_string);
                    city = rec.city.names.english.map(str::to_string);
                    if lat.is_some() || country.is_some() || city.is_some() {
                        source_parts.push("maxmind_city");
                    }
                }
            }
        }

        if let Some(ref reader) = self.asn_reader {
            if let Ok(lookup) = reader.lookup(ip) {
                if let Ok(Some(rec)) = lookup.decode::<geoip2::Asn<'_>>() {
                    asn = rec.autonomous_system_number;
                    as_org = rec.autonomous_system_organization.map(str::to_string);
                    if asn.is_some() || as_org.is_some() {
                        source_parts.push("maxmind_asn");
                    }
                }
            }
        }

        let cdn_match = lookup_cdn_or_cloud(ip);
        let ixp_match = lookup_ixp(ip);

        let cdn_provider = cdn_match.as_ref().map(|c| c.provider.clone());
        let is_anycast_or_cdn = cdn_match.is_some();
        if cdn_match.is_some() {
            source_parts.push("cdn_catalog");
        }

        let ixp_name = ixp_match.map(|ixp| {
            if lat.is_none() || lon.is_none() {
                lat = Some(ixp.lat);
                lon = Some(ixp.lon);
                accuracy_radius_km = Some(25);
                if country.is_none() {
                    country = Some(ixp.country.clone());
                }
                if city.is_none() {
                    city = Some(ixp.city.clone());
                }
            }
            source_parts.push("ixp_catalog");
            ixp.name.clone()
        });

        let confidence = if source_parts
            .iter()
            .any(|s| *s == "maxmind_city" || *s == "maxmind_asn" || *s == "ixp_catalog")
        {
            Confidence::Verified
        } else if cdn_match.is_some() {
            Confidence::Estimated
        } else {
            Confidence::Unknown
        };

        let source = if source_parts.is_empty() {
            "offline_none".to_string()
        } else {
            source_parts.join("+")
        };

        (
            GeoRecord {
                ip: ip.to_string(),
                lat,
                lon,
                accuracy_radius_km,
                country,
                city,
                asn,
                as_org,
                cdn_provider,
                ixp_name,
                is_anycast_or_cdn,
                is_private_or_reserved: false,
                source,
                confidence,
                observed_at_ns: now,
            },
            rdns,
        )
    }
}

fn open_first_existing(dir: &Path, names: &[&str]) -> Option<Reader<Vec<u8>>> {
    for name in names {
        let p = dir.join(name);
        if p.is_file() {
            if let Ok(reader) = Reader::open_readfile(&p) {
                return Some(reader);
            }
        }
    }
    None
}

/// Returns `true` strictly for globally routable unicast IPv4/IPv6 addresses.
///
/// Rejects RFC1918, CGNAT (`100.64/10`), loopback, link-local, multicast,
/// unspecified, documentation/benchmarking, and IPv6 ULA/link-local blocks.
pub fn is_public_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_public_v4(mapped_v4);
            }
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Unique local (fc00::/7)
            if (seg[0] & 0xfe00) == 0xfc00 {
                return false;
            }
            // Link-local unicast (fe80::/10)
            if (seg[0] & 0xffc0) == 0xfe80 {
                return false;
            }
            // Documentation (2001:db8::/32)
            if seg[0] == 0x2001 && seg[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    if v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_multicast()
        || v4.is_unspecified()
    {
        return false;
    }
    let o = v4.octets();
    // "This network" 0.0.0.0/8
    if o[0] == 0 {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return false;
    }
    // IETF Protocol Assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Reserved future use 240.0.0.0/4
    if o[0] >= 240 {
        return false;
    }
    true
}

/// Performs a reverse DNS PTR query using the OS DNS resolver (`DnsQuery_W` on Windows).
pub fn resolve_rdns_ptr(ip: IpAddr) -> Option<String> {
    #[cfg(windows)]
    {
        resolve_rdns_ptr_windows(ip)
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

#[cfg(windows)]
fn resolve_rdns_ptr_windows(ip: IpAddr) -> Option<String> {
    use std::ptr::null_mut;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::Dns::{
        DnsFree, DnsQuery_W, DnsFreeRecordList, DNS_QUERY_STANDARD, DNS_RECORDW, DNS_TYPE_PTR,
    };

    let ptr_name = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut nibbles = String::with_capacity(73);
            for byte in v6.octets().iter().rev() {
                nibbles.push_str(&format!("{:x}.{:x}.", byte & 0x0f, (byte >> 4) & 0x0f));
            }
            nibbles.push_str("ip6.arpa");
            nibbles
        }
    };

    let wide: Vec<u16> = ptr_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut results: *mut DNS_RECORDW = null_mut();
    // SAFETY: `wide` is null-terminated UTF-16; `results` receives an OS-allocated DNS_RECORDW list freed by `DnsFree`.
    let status = unsafe {
        DnsQuery_W(
            PCWSTR(wide.as_ptr()),
            DNS_TYPE_PTR,
            DNS_QUERY_STANDARD,
            None,
            (&mut results as *mut *mut DNS_RECORDW).cast(),
            None,
        )
    };
    if status != NO_ERROR || results.is_null() {
        if !results.is_null() {
            // SAFETY: Allocated by `DnsQuery_W`.
            unsafe { DnsFree(Some(results.cast()), DnsFreeRecordList) };
        }
        return None;
    }

    struct DnsListGuard(*mut DNS_RECORDW);
    impl Drop for DnsListGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Allocated by `DnsQuery_W`.
                unsafe { DnsFree(Some(self.0.cast()), DnsFreeRecordList) };
            }
        }
    }
    let _guard = DnsListGuard(results);

    let mut cur = results;
    let mut hops = 0usize;
    while !cur.is_null() && hops < 32 {
        hops += 1;
        // SAFETY: `cur` is a valid node in the linked list owned by `_guard`.
        let rec = unsafe { &*cur };
        if rec.wType == DNS_TYPE_PTR.0 {
            // SAFETY: `wType == DNS_TYPE_PTR` selects `Data.PTR`.
            let host_pwstr = unsafe { rec.Data.PTR.pNameHost };
            if !host_pwstr.is_null() {
                // SAFETY: `pNameHost` is a null-terminated UTF-16 string within the DNS record.
                if let Ok(host) = unsafe { host_pwstr.to_string() } {
                    let trimmed = host.trim().trim_end_matches('.').to_string();
                    if !trimmed.is_empty() {
                        return Some(trimmed);
                    }
                }
            }
        }
        cur = rec.pNext;
    }
    None
}

fn build_http_agent() -> ureq::Agent {
    let config = ureq::config::Config::builder()
        .timeout_global(Some(ONLINE_HTTP_TIMEOUT))
        .user_agent("netpath-explorer/0.1")
        .build();
    ureq::Agent::new_with_config(config)
}

/// Queries RDAP + RIPEstat for a single public IP (explicit user opt-in only).
///
/// Rejects private/reserved IPs with `CoreError::InvalidConfig`.
pub fn enrich_online_rdap_ripestat(
    ip: IpAddr,
    rdap_base_url: Option<&str>,
    ripestat_base_url: Option<&str>,
) -> Result<(GeoRecord, Option<String>), CoreError> {
    if !is_public_routable(ip) {
        return Err(CoreError::InvalidConfig(format!(
            "Refusing external online enrichment for non-routable IP {ip}"
        )));
    }

    let now = now_ns();
    let agent = build_http_agent();
    let rdap_base = rdap_base_url
        .unwrap_or(RDAP_DEFAULT_BASE)
        .trim_end_matches('/');
    let ripe_base = ripestat_base_url
        .unwrap_or(RIPESTAT_DEFAULT_BASE)
        .trim_end_matches('/');

    let mut asn: Option<u32> = None;
    let mut as_org: Option<String> = None;
    let mut country: Option<String> = None;
    let mut city: Option<String> = None;
    let mut lat: Option<f64> = None;
    let mut lon: Option<f64> = None;
    let mut accuracy_radius_km: Option<u32> = None;
    let mut sources: Vec<&'static str> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    // 1. RIPEstat prefix-overview (ASN + holder)
    let prefix_url = format!("{ripe_base}/data/prefix-overview/data.json?resource={ip}");
    match http_get_json(&agent, &prefix_url) {
        Ok(val) => {
            if let Some(first_asn) = val
                .pointer("/data/asns/0")
                .and_then(|v| v.as_object())
            {
                asn = first_asn
                    .get("asn")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u32::try_from(n).ok());
                as_org = first_asn
                    .get("holder")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if asn.is_some() || as_org.is_some() {
                    sources.push("ripestat");
                }
            }
        }
        Err(e) => errors.push(format!("RIPEstat prefix-overview: {e}")),
    }

    // 2. RIPEstat maxmind-geo-lite
    let geo_url = format!("{ripe_base}/data/maxmind-geo-lite/data.json?resource={ip}");
    match http_get_json(&agent, &geo_url) {
        Ok(val) => {
            if let Some(loc) = val.pointer("/data/located_resources/0/locations/0") {
                city = loc
                    .get("city")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                country = loc
                    .get("country")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                lat = loc.get("latitude").and_then(|v| v.as_f64());
                lon = loc.get("longitude").and_then(|v| v.as_f64());
                if lat.is_some() && lon.is_some() {
                    accuracy_radius_km = Some(50);
                    if !sources.contains(&"ripestat") {
                        sources.push("ripestat");
                    }
                }
            }
        }
        Err(e) => errors.push(format!("RIPEstat geo: {e}")),
    }

    // 3. RDAP IP ownership / country fallback
    let rdap_url = format!("{rdap_base}/ip/{ip}");
    match http_get_json(&agent, &rdap_url) {
        Ok(val) => {
            if country.is_none() {
                country = val
                    .get("country")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
            if as_org.is_none() {
                as_org = extract_rdap_org(&val);
            }
            sources.push("rdap");
        }
        Err(e) => errors.push(format!("RDAP: {e}")),
    }

    if sources.is_empty() && !errors.is_empty() {
        return Err(CoreError::Platform(format!(
            "Online enrichment failed for {ip}: {}",
            errors.join("; ")
        )));
    }

    let cdn_match = lookup_cdn_or_cloud(ip);
    let ixp_match = lookup_ixp(ip);
    let rdns = resolve_rdns_ptr(ip);

    Ok((
        GeoRecord {
            ip: ip.to_string(),
            lat,
            lon,
            accuracy_radius_km,
            country,
            city,
            asn,
            as_org,
            cdn_provider: cdn_match.as_ref().map(|c| c.provider.clone()),
            ixp_name: ixp_match.map(|i| i.name.clone()),
            is_anycast_or_cdn: cdn_match.is_some(),
            is_private_or_reserved: false,
            source: sources.join("+"),
            confidence: Confidence::Verified,
            observed_at_ns: now,
        },
        rdns,
    ))
}

fn extract_rdap_org(val: &Value) -> Option<String> {
    if let Some(entities) = val.get("entities").and_then(|e| e.as_array()) {
        for ent in entities {
            if let Some(vcard) = ent.get("vcardArray").and_then(|v| v.as_array()) {
                if let Some(items) = vcard.get(1).and_then(|v| v.as_array()) {
                    for row in items {
                        if let Some(arr) = row.as_array() {
                            if arr.first().and_then(|v| v.as_str()) == Some("fn") {
                                if let Some(name) = arr.get(3).and_then(|v| v.as_str()) {
                                    let trimmed = name.trim();
                                    if !trimmed.is_empty() {
                                        return Some(trimmed.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    val.get("name")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

/// Queries public RIPE Atlas traceroute measurements targeting `target_ip` (explicit opt-in only).
pub fn query_ripe_atlas_for_target(
    target_ip: IpAddr,
    atlas_base_url: Option<&str>,
    api_key: Option<&str>,
) -> Result<Vec<RouteTrace>, CoreError> {
    if !is_public_routable(target_ip) {
        return Err(CoreError::InvalidConfig(format!(
            "Refusing RIPE Atlas query for non-routable IP {target_ip}"
        )));
    }

    let agent = build_http_agent();
    let base = atlas_base_url
        .unwrap_or(ATLAS_DEFAULT_BASE)
        .trim_end_matches('/');

    let list_url = format!(
        "{base}/api/v2/measurements/?target_ip={target_ip}&type=traceroute&status=2,4&page_size=3"
    );
    let list_json = http_get_json_with_auth(&agent, &list_url, api_key)?;
    let measurement_ids: Vec<u64> = list_json
        .get("results")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("id").and_then(|v| v.as_u64()))
                .take(3)
                .collect()
        })
        .unwrap_or_default();

    let now = now_ns();
    let mut traces = Vec::new();
    for msm_id in measurement_ids {
        let res_url = format!("{base}/api/v2/measurements/{msm_id}/results/?limit=2");
        let Ok(res_json) = http_get_json_with_auth(&agent, &res_url, api_key) else {
            continue;
        };
        let Some(entries) = res_json.as_array() else {
            continue;
        };
        for entry in entries.iter().take(2) {
            if let Some(trace) = parse_atlas_traceroute_entry(entry, target_ip, msm_id, now) {
                traces.push(trace);
            }
        }
    }

    Ok(traces)
}

fn parse_atlas_traceroute_entry(
    entry: &Value,
    target_ip: IpAddr,
    msm_id: u64,
    fallback_ns: i64,
) -> Option<RouteTrace> {
    let raw_hops = entry.get("result")?.as_array()?;
    let trace_id = Uuid::new_v4().to_string();
    let ts_ns = entry
        .get("timestamp")
        .and_then(|v| v.as_i64())
        .map(|s| s.saturating_mul(1_000_000_000))
        .unwrap_or(fallback_ns);
    let prb_id = entry.get("prb_id").and_then(|v| v.as_u64());

    let mut hops = Vec::new();
    let mut reached_target = false;
    let target_str = target_ip.to_string();

    for hop_val in raw_hops {
        let Some(ttl_u64) = hop_val.get("hop").and_then(|v| v.as_u64()) else {
            continue;
        };
        let Ok(ttl) = u8::try_from(ttl_u64) else {
            continue;
        };
        let probes = hop_val
            .get("result")
            .and_then(|v| v.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut from_counts: HashMap<String, usize> = HashMap::new();
        let mut rtts = Vec::new();
        for probe in probes {
            if let Some(from) = probe.get("from").and_then(|v| v.as_str()) {
                *from_counts.entry(from.to_string()).or_insert(0) += 1;
            }
            if let Some(rtt) = probe.get("rtt").and_then(|v| v.as_f64()) {
                if rtt >= 0.0 {
                    rtts.push(rtt);
                }
            }
        }

        let chosen_ip = from_counts
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(ip, _)| ip);

        if chosen_ip.as_deref() == Some(target_str.as_str()) {
            reached_target = true;
        }

        if let Some(ip_str) = chosen_ip {
            let rtt_min_ms = rtts.iter().copied().reduce(f64::min);
            let rtt_max_ms = rtts.iter().copied().reduce(f64::max);
            let rtt_avg_ms = if rtts.is_empty() {
                None
            } else {
                Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
            };
            hops.push(RouteHop {
                hop_id: Uuid::new_v4().to_string(),
                trace_id: trace_id.clone(),
                ttl,
                hop_ip: Some(ip_str),
                rdns_hostname: None,
                rtt_min_ms,
                rtt_avg_ms,
                rtt_max_ms,
                probes_sent: probes.len().min(255) as u8,
                probes_received: rtts.len().min(255) as u8,
                is_unknown_hop: false,
                asn: None,
                as_org: None,
                geo: None,
                estimated_cable: None,
                ixp_name: None,
                confidence: Confidence::Verified,
            });
        } else {
            let mut unk = RouteHop::unknown_hop(&trace_id, ttl);
            unk.probes_sent = probes.len().min(255) as u8;
            hops.push(unk);
        }
    }

    let max_hops = hops.iter().map(|h| h.ttl).max().unwrap_or(0);
    Some(RouteTrace {
        trace_id,
        session_id: None,
        flow_id: None,
        target_ip: target_str,
        target_host: prb_id.map(|id| format!("RIPE Atlas Probe #{id} (msm {msm_id})")),
        probe_protocol: ProbeProtocol::RipeAtlas,
        tcp_reachable: None,
        tcp_probe_port: None,
        tcp_connect_ms: None,
        max_hops,
        reached_target,
        asymmetric_divergence: false,
        divergence_note: None,
        started_at_ns: ts_ns,
        ended_at_ns: ts_ns,
        source: format!("ripe_atlas:msm:{msm_id}"),
        hops,
    })
}

fn http_get_json(agent: &ureq::Agent, url: &str) -> Result<Value, CoreError> {
    http_get_json_with_auth(agent, url, None)
}

fn http_get_json_with_auth(
    agent: &ureq::Agent,
    url: &str,
    api_key: Option<&str>,
) -> Result<Value, CoreError> {
    let mut req = agent.get(url);
    if let Some(key) = api_key.filter(|k| !k.trim().is_empty()) {
        req = req.header("Authorization", &format!("Key {}", key.trim()));
    }
    let mut resp = req
        .call()
        .map_err(|e| CoreError::Platform(format!("HTTP request failed ({url}): {e}")))?;
    resp.body_mut()
        .read_json::<Value>()
        .map_err(|e| CoreError::Parse(format!("Invalid JSON response from {url}: {e}")))
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn private_and_reserved_ips_are_blocked_from_online_enrichment() {
        let non_routable = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "192.0.2.10",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
        ];
        for raw in non_routable {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(!is_public_routable(ip), "{raw} should not be routable");
            assert!(matches!(
                enrich_online_rdap_ripestat(ip, None, None),
                Err(CoreError::InvalidConfig(_))
            ));
            assert!(matches!(
                query_ripe_atlas_for_target(ip, None, None),
                Err(CoreError::InvalidConfig(_))
            ));
        }
        assert!(is_public_routable("1.1.1.1".parse().unwrap()));
        assert!(is_public_routable("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn missing_mmdb_returns_none_coords_and_matches_offline_cdn() {
        let engine = EnrichmentEngine::new(Some(PathBuf::from(r"C:\nonexistent\geoip_dir")));
        assert!(!engine.has_city_db());
        assert!(!engine.has_asn_db());
        let (geo, rdns) = engine.enrich_offline("1.1.1.1".parse().unwrap(), false);
        assert_eq!(rdns, None);
        assert_eq!(geo.lat, None);
        assert_eq!(geo.lon, None);
        assert_eq!(geo.cdn_provider.as_deref(), Some("Cloudflare"));
        assert!(geo.is_anycast_or_cdn);
        assert!(!geo.is_private_or_reserved);

        let (priv_geo, _) = engine.enrich_offline("192.168.1.1".parse().unwrap(), false);
        assert!(priv_geo.is_private_or_reserved);
        assert_eq!(priv_geo.lat, None);
    }

    #[test]
    fn mock_http_parses_rdap_ripestat_and_ripe_atlas_measurements() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");

        let handle = std::thread::spawn(move || {
            for _ in 0..5 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 4096];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let body = if path.starts_with("/ip/") {
                    r#"{"handle":"NET-1-1-1-0-1","name":"APNIC-LABS","country":"AU","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Cloudflare, Inc."]]]}]}"#
                } else if path.contains("prefix-overview") {
                    r#"{"data":{"asns":[{"asn":13335,"holder":"CLOUDFLARENET"}]}}"#
                } else if path.contains("maxmind-geo-lite") {
                    r#"{"data":{"located_resources":[{"locations":[{"city":"Sydney","country":"AU","latitude":-33.8688,"longitude":151.2093}]}]}}"#
                } else if path.starts_with("/api/v2/measurements/?") {
                    r#"{"results":[{"id":424242}]}"#
                } else if path.starts_with("/api/v2/measurements/424242/results") {
                    r#"[{"prb_id":999,"dst_addr":"8.8.8.8","timestamp":1700000000,"result":[{"hop":1,"result":[{"from":"192.0.2.1","rtt":1.5}]},{"hop":2,"result":[{"x":"*"}]},{"hop":3,"result":[{"from":"8.8.8.8","rtt":12.2}]}]}]"#
                } else {
                    r#"{}"#
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let (geo, _rdns) =
            enrich_online_rdap_ripestat("1.1.1.1".parse().unwrap(), Some(&base), Some(&base))
                .expect("online enrichment succeeds against mock");
        assert_eq!(geo.asn, Some(13335));
        assert_eq!(geo.as_org.as_deref(), Some("CLOUDFLARENET"));
        assert_eq!(geo.country.as_deref(), Some("AU"));
        assert_eq!(geo.city.as_deref(), Some("Sydney"));
        assert!(geo.lat.is_some() && geo.lon.is_some());

        let atlas_traces =
            query_ripe_atlas_for_target("8.8.8.8".parse().unwrap(), Some(&base), None)
                .expect("atlas mock query succeeds");
        assert_eq!(atlas_traces.len(), 1);
        assert_eq!(atlas_traces[0].probe_protocol, ProbeProtocol::RipeAtlas);
        assert!(atlas_traces[0].reached_target);
        assert_eq!(atlas_traces[0].hops.len(), 3);
        assert!(atlas_traces[0].hops[1].is_unknown_hop);
        assert_eq!(atlas_traces[0].hops[2].hop_ip.as_deref(), Some("8.8.8.8"));

        let _ = handle.join();
    }
}
