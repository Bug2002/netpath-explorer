//! Unprivileged Windows ICMP/ICMPv6 traceroute, TCP reachability probing,
//! submarine cable estimation, and asymmetric divergence comparison.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::catalogs::submarine_cables;
use crate::enrichment::EnrichmentEngine;
use crate::model::{
    Confidence, CoreError, GeoRecord, ProbeProtocol, RouteHop, RouteTrace, SubmarineCable,
};

const MAX_CONCURRENT_TTL_WORKERS: usize = 6;
const PING_PAYLOAD: [u8; 32] = *b"NETPATH-EXPLORER-PROBE-000000001";

/// Configuration for executing an unprivileged ICMP traceroute and optional TCP probe.
#[derive(Debug, Clone)]
pub struct TracerouteConfig {
    pub max_hops: u8,
    pub timeout_ms: u32,
    pub probes_per_hop: u8,
    pub max_concurrency: usize,
    pub tcp_probe_port: Option<u16>,
    pub resolve_rdns: bool,
}

impl Default for TracerouteConfig {
    fn default() -> Self {
        Self {
            max_hops: 30,
            timeout_ms: 1200,
            probes_per_hop: 3,
            max_concurrency: MAX_CONCURRENT_TTL_WORKERS,
            tcp_probe_port: None,
            resolve_rdns: true,
        }
    }
}

/// Outcome of an unprivileged TCP `connect_timeout` reachability probe.
#[derive(Debug, Clone, PartialEq)]
pub struct TcpProbeResult {
    pub port: u16,
    pub reachable: bool,
    pub connect_ms: Option<f64>,
}

/// Traces hop-by-hop toward `target_ip` with bounded concurrency and optional TCP verification.
pub fn traceroute_target(
    target_ip: IpAddr,
    target_host: Option<String>,
    session_id: Option<String>,
    flow_id: Option<String>,
    config: &TracerouteConfig,
    enrichment: &EnrichmentEngine,
) -> Result<RouteTrace, CoreError> {
    #[cfg(windows)]
    {
        traceroute_target_windows(
            target_ip,
            target_host,
            session_id,
            flow_id,
            config,
            enrichment,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (
            target_ip,
            target_host,
            session_id,
            flow_id,
            config,
            enrichment,
        );
        Err(CoreError::Platform(
            "ICMP traceroute is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
fn traceroute_target_windows(
    target_ip: IpAddr,
    target_host: Option<String>,
    session_id: Option<String>,
    flow_id: Option<String>,
    config: &TracerouteConfig,
    enrichment: &EnrichmentEngine,
) -> Result<RouteTrace, CoreError> {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{
        Icmp6CreateFile, IcmpCloseHandle, IcmpCreateFile,
    };

    struct IcmpHandleGuard(HANDLE);

    impl Drop for IcmpHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Handle was returned by `IcmpCreateFile` or `Icmp6CreateFile`.
                unsafe {
                    let _ = IcmpCloseHandle(self.0);
                }
            }
        }
    }

    let started_at_ns = now_ns();
    let trace_id = Uuid::new_v4().to_string();
    let max_hops = config.max_hops.clamp(1, 64);
    let probes_per_hop = config.probes_per_hop.clamp(1, 5);
    let timeout_ms = config.timeout_ms.clamp(100, 10_000);
    let workers = config
        .max_concurrency
        .clamp(1, MAX_CONCURRENT_TTL_WORKERS)
        .min(max_hops as usize);

    type HopSampleMap = BTreeMap<u8, (bool, Vec<(IpAddr, f64)>)>;

    let next_ttl = AtomicU8::new(1);
    let reached_ttl = AtomicU8::new(u8::MAX);
    let results: Mutex<HopSampleMap> = Mutex::new(BTreeMap::new());
    let first_error: Mutex<Option<CoreError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let handle_res = match target_ip {
                    // SAFETY: Opens a thread-local unprivileged ICMP handle.
                    IpAddr::V4(_) => unsafe { IcmpCreateFile() },
                    // SAFETY: Opens a thread-local unprivileged ICMPv6 handle.
                    IpAddr::V6(_) => unsafe { Icmp6CreateFile() },
                };
                let handle = match handle_res {
                    Ok(h) => IcmpHandleGuard(h),
                    Err(e) => {
                        if let Ok(mut guard) = first_error.lock() {
                            if guard.is_none() {
                                *guard = Some(CoreError::Platform(format!(
                                    "Failed to open Windows ICMP handle: {e}"
                                )));
                            }
                        }
                        return;
                    }
                };

                loop {
                    let ttl = next_ttl.fetch_add(1, Ordering::Relaxed);
                    if ttl > max_hops {
                        break;
                    }
                    if ttl > reached_ttl.load(Ordering::Acquire) {
                        break;
                    }

                    let mut hop_samples = Vec::new();
                    let mut hit_target = false;
                    for _ in 0..probes_per_hop {
                        let sample = match target_ip {
                            IpAddr::V4(v4) => probe_v4_once(handle.0, v4, ttl, timeout_ms),
                            IpAddr::V6(v6) => probe_v6_once(handle.0, v6, ttl, timeout_ms),
                        };
                        if let Some((responder, rtt_ms, is_target)) = sample {
                            if is_target || responder == target_ip {
                                hit_target = true;
                            }
                            hop_samples.push((responder, rtt_ms));
                        }
                    }

                    if hit_target {
                        reached_ttl.fetch_min(ttl, Ordering::AcqRel);
                    }
                    if let Ok(mut map) = results.lock() {
                        map.insert(ttl, (hit_target, hop_samples));
                    }
                }
            });
        }
    });

    if let Some(err) = first_error.into_inner().ok().flatten() {
        let collected_empty = results
            .lock()
            .map(|m| m.is_empty())
            .unwrap_or(true);
        if collected_empty {
            return Err(err);
        }
    }

    let raw_map = results.into_inner().unwrap_or_default();
    let final_reached_ttl = raw_map
        .iter()
        .find_map(|(&ttl, (hit, _))| if *hit { Some(ttl) } else { None });
    let reached_target = final_reached_ttl.is_some();
    let cutoff_ttl = final_reached_ttl.unwrap_or(max_hops);

    let mut hops: Vec<RouteHop> = (1..=cutoff_ttl)
        .map(|ttl| {
            let samples = raw_map
                .get(&ttl)
                .map(|(_, s)| s.as_slice())
                .unwrap_or(&[]);
            build_hop_from_samples(
                &trace_id,
                ttl,
                probes_per_hop,
                samples,
                enrichment,
                config.resolve_rdns,
            )
        })
        .collect();

    // Estimate potential submarine cable crossings between consecutive geolocated hops.
    for idx in 1..hops.len() {
        let prev_geo = hops[idx - 1].geo.clone();
        let next_geo = hops[idx].geo.clone();
        if let Some(cable_name) = estimate_cable_crossing(prev_geo.as_ref(), next_geo.as_ref()) {
            hops[idx].estimated_cable = Some(cable_name);
        }
    }

    let tcp_probe = config
        .tcp_probe_port
        .map(|port| probe_tcp_reachability(target_ip, port, Duration::from_millis(timeout_ms as u64)));

    let ended_at_ns = now_ns();
    Ok(RouteTrace {
        trace_id,
        session_id,
        flow_id,
        target_ip: target_ip.to_string(),
        target_host,
        probe_protocol: ProbeProtocol::Icmp,
        tcp_reachable: tcp_probe.as_ref().map(|p| p.reachable),
        tcp_probe_port: tcp_probe.as_ref().map(|p| p.port),
        tcp_connect_ms: tcp_probe.and_then(|p| p.connect_ms),
        max_hops,
        reached_target,
        asymmetric_divergence: false,
        divergence_note: None,
        started_at_ns,
        ended_at_ns,
        source: "windows_icmp".to_string(),
        hops,
    })
}

#[cfg(windows)]
fn probe_v4_once(
    handle: windows::Win32::Foundation::HANDLE,
    target: Ipv4Addr,
    ttl: u8,
    timeout_ms: u32,
) -> Option<(IpAddr, f64, bool)> {
    use windows::Win32::NetworkManagement::IpHelper::{
        IcmpSendEcho, ICMP_ECHO_REPLY, IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE,
        IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE, IP_OPTION_INFORMATION,
        IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_REASSEM, IP_TTL_EXPIRED_TRANSIT,
    };

    let options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        ..Default::default()
    };
    let mut reply_buf = [0u64; 32]; // 256 bytes, 8-byte aligned (>= ICMP_ECHO_REPLY + payload + 8)
    let started = Instant::now();
    // SAFETY: `handle` is open, `reply_buf` is 256 bytes, and `options` points to stack `IP_OPTION_INFORMATION`.
    let replies = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(target.octets()),
            PING_PAYLOAD.as_ptr().cast(),
            PING_PAYLOAD.len() as u16,
            Some(&options),
            reply_buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&reply_buf) as u32,
            timeout_ms,
        )
    };
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if replies == 0 {
        return None;
    }

    // SAFETY: `replies >= 1` guarantees `ICMP_ECHO_REPLY` header was written to `reply_buf`.
    let reply = unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMP_ECHO_REPLY>()) };
    if reply.Status == IP_REQ_TIMED_OUT {
        return None;
    }

    if !is_traceable_icmp_status(
        reply.Status,
        IP_SUCCESS,
        IP_TTL_EXPIRED_TRANSIT,
        IP_TTL_EXPIRED_REASSEM,
        IP_DEST_NET_UNREACHABLE,
        IP_DEST_HOST_UNREACHABLE,
        IP_DEST_PROT_UNREACHABLE,
        IP_DEST_PORT_UNREACHABLE,
    ) {
        return None;
    }

    let responder = Ipv4Addr::from(reply.Address.to_ne_bytes());
    if responder.is_unspecified() && !target.is_unspecified() {
        return None;
    }
    let rtt_ms = if reply.RoundTripTime > 0 {
        reply.RoundTripTime as f64
    } else {
        elapsed_ms.max(0.01)
    };
    let is_target = responder == target
        && (reply.Status == IP_SUCCESS || reply.Status == IP_DEST_PORT_UNREACHABLE);
    Some((IpAddr::V4(responder), rtt_ms, is_target))
}

#[cfg(windows)]
fn probe_v6_once(
    handle: windows::Win32::Foundation::HANDLE,
    target: Ipv6Addr,
    ttl: u8,
    timeout_ms: u32,
) -> Option<(IpAddr, f64, bool)> {
    use windows::Win32::NetworkManagement::IpHelper::{
        Icmp6SendEcho2, ICMPV6_ECHO_REPLY_LH, IP_DEST_HOST_UNREACHABLE, IP_DEST_NET_UNREACHABLE,
        IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE, IP_OPTION_INFORMATION,
        IP_REQ_TIMED_OUT, IP_SUCCESS, IP_TTL_EXPIRED_REASSEM, IP_TTL_EXPIRED_TRANSIT,
    };
    use windows::Win32::Networking::WinSock::{AF_INET6, SOCKADDR_IN6};

    let src_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    let mut dst_sa = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    dst_sa.sin6_addr.u.Byte = target.octets();

    let options = IP_OPTION_INFORMATION {
        Ttl: ttl,
        ..Default::default()
    };
    let mut reply_buf = [0u64; 32];
    let started = Instant::now();
    // SAFETY: `handle` is open, both `SOCKADDR_IN6` structs are valid stack values, and `reply_buf` is 256 bytes.
    let replies = unsafe {
        Icmp6SendEcho2(
            handle,
            None,
            None,
            None,
            &src_sa,
            &dst_sa,
            PING_PAYLOAD.as_ptr().cast(),
            PING_PAYLOAD.len() as u16,
            Some(&options),
            reply_buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&reply_buf) as u32,
            timeout_ms,
        )
    };
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    if replies == 0 {
        return None;
    }

    // SAFETY: `replies >= 1` guarantees `ICMPV6_ECHO_REPLY_LH` was written to `reply_buf`.
    let reply =
        unsafe { std::ptr::read_unaligned(reply_buf.as_ptr().cast::<ICMPV6_ECHO_REPLY_LH>()) };
    if reply.Status == IP_REQ_TIMED_OUT {
        return None;
    }

    if !is_traceable_icmp_status(
        reply.Status,
        IP_SUCCESS,
        IP_TTL_EXPIRED_TRANSIT,
        IP_TTL_EXPIRED_REASSEM,
        IP_DEST_NET_UNREACHABLE,
        IP_DEST_HOST_UNREACHABLE,
        IP_DEST_PROT_UNREACHABLE,
        IP_DEST_PORT_UNREACHABLE,
    ) {
        return None;
    }

    // SAFETY: Reads packed 16-byte IPv6 address without creating an unaligned reference.
    let addr_bytes = unsafe {
        std::ptr::read_unaligned(std::ptr::addr_of!(reply.Address.sin6_addr).cast::<[u8; 16]>())
    };
    let responder = Ipv6Addr::from(addr_bytes);
    if responder.is_unspecified() && !target.is_unspecified() {
        return None;
    }
    let rtt_ms = if reply.RoundTripTime > 0 {
        reply.RoundTripTime as f64
    } else {
        elapsed_ms.max(0.01)
    };
    let is_target = responder == target
        && (reply.Status == IP_SUCCESS || reply.Status == IP_DEST_PORT_UNREACHABLE);
    Some((IpAddr::V6(responder), rtt_ms, is_target))
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
fn is_traceable_icmp_status(
    status: u32,
    ip_success: u32,
    ip_ttl_transit: u32,
    ip_ttl_reassem: u32,
    ip_net_unreach: u32,
    ip_host_unreach: u32,
    ip_prot_unreach: u32,
    ip_port_unreach: u32,
) -> bool {
    status == ip_success
        || status == ip_ttl_transit
        || status == ip_ttl_reassem
        || status == ip_net_unreach
        || status == ip_host_unreach
        || status == ip_prot_unreach
        || status == ip_port_unreach
}

/// Probes whether `target_ip:port` accepts a TCP connection within `timeout`.
pub fn probe_tcp_reachability(target_ip: IpAddr, port: u16, timeout: Duration) -> TcpProbeResult {
    let addr = SocketAddr::new(target_ip, port);
    let started = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_stream) => TcpProbeResult {
            port,
            reachable: true,
            connect_ms: Some((started.elapsed().as_secs_f64() * 1000.0).max(0.01)),
        },
        Err(_) => TcpProbeResult {
            port,
            reachable: false,
            connect_ms: None,
        },
    }
}

/// Builds a `RouteHop` from TTL probe samples, preserving `* * *` silence as an unknown hop.
pub(crate) fn build_hop_from_samples(
    trace_id: &str,
    ttl: u8,
    probes_sent: u8,
    samples: &[(IpAddr, f64)],
    enrichment: &EnrichmentEngine,
    resolve_rdns: bool,
) -> RouteHop {
    if samples.is_empty() {
        let mut hop = RouteHop::unknown_hop(trace_id, ttl);
        hop.probes_sent = probes_sent;
        return hop;
    }

    let mut counts: HashMap<IpAddr, usize> = HashMap::new();
    for &(ip, _) in samples {
        *counts.entry(ip).or_insert(0) += 1;
    }
    let primary_ip = samples
        .iter()
        .map(|&(ip, _)| ip)
        .max_by_key(|ip| counts.get(ip).copied().unwrap_or(0))
        .unwrap_or(samples[0].0);

    let rtts: Vec<f64> = samples
        .iter()
        .filter(|&&(ip, _)| ip == primary_ip)
        .map(|&(_, rtt)| rtt)
        .collect();
    let rtt_min = rtts.iter().copied().reduce(f64::min);
    let rtt_max = rtts.iter().copied().reduce(f64::max);
    let rtt_avg = if rtts.is_empty() {
        None
    } else {
        Some(rtts.iter().sum::<f64>() / rtts.len() as f64)
    };

    let (geo, rdns) = enrichment.enrich_offline(primary_ip, resolve_rdns);
    RouteHop {
        hop_id: Uuid::new_v4().to_string(),
        trace_id: trace_id.to_string(),
        ttl,
        hop_ip: Some(primary_ip.to_string()),
        rdns_hostname: rdns,
        rtt_min_ms: rtt_min,
        rtt_avg_ms: rtt_avg,
        rtt_max_ms: rtt_max,
        probes_sent,
        probes_received: samples.len().min(u8::MAX as usize) as u8,
        is_unknown_hop: false,
        asn: geo.asn,
        as_org: geo.as_org.clone(),
        ixp_name: geo.ixp_name.clone(),
        geo: Some(geo),
        estimated_cable: None,
        confidence: Confidence::Verified,
    }
}

/// Estimates whether consecutive geolocated hops cross a bundled submarine cable corridor.
pub fn estimate_cable_crossing(
    prev_geo: Option<&GeoRecord>,
    next_geo: Option<&GeoRecord>,
) -> Option<String> {
    let (Some(prev), Some(next)) = (prev_geo, next_geo) else {
        return None;
    };
    if prev.is_private_or_reserved || next.is_private_or_reserved {
        return None;
    }
    let (Some(lat1), Some(lon1), Some(lat2), Some(lon2)) =
        (prev.lat, prev.lon, next.lat, next.lon)
    else {
        return None;
    };
    let c1 = prev.country.as_deref()?.trim().to_ascii_uppercase();
    let c2 = next.country.as_deref()?.trim().to_ascii_uppercase();
    if c1 == c2 || haversine_km(lat1, lon1, lat2, lon2) < 250.0 {
        return None;
    }

    let mut best_match: Option<(&SubmarineCable, f64)> = None;
    for cable in submarine_cables() {
        let has_c1 = cable
            .landing_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&c1));
        let has_c2 = cable
            .landing_countries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&c2));
        if !(has_c1 && has_c2) || cable.coordinates.is_empty() {
            continue;
        }
        let d1 = min_cable_distance_km(lat1, lon1, &cable.coordinates);
        let d2 = min_cable_distance_km(lat2, lon2, &cable.coordinates);
        let score = d1 + d2;
        match best_match {
            Some((_, best_score)) if score >= best_score => {}
            _ => best_match = Some((cable, score)),
        }
    }

    best_match.map(|(cable, _)| cable.name.clone())
}

/// Detects path or reachability asymmetry between a local trace and an external vantage trace.
pub fn detect_trace_divergence(local: &RouteTrace, external: &RouteTrace) -> (bool, Option<String>) {
    if local.reached_target != external.reached_target {
        return (
            true,
            Some(format!(
                "Reachability mismatch: local={}, external={}",
                local.reached_target, external.reached_target
            )),
        );
    }

    let local_transit_asns = collect_transit_asns(&local.hops);
    let external_transit_asns = collect_transit_asns(&external.hops);

    if !local_transit_asns.is_empty() && !external_transit_asns.is_empty() {
        let overlap = local_transit_asns.intersection(&external_transit_asns).count();
        let union = local_transit_asns.union(&external_transit_asns).count();
        if union > 0 && (overlap as f64 / union as f64) < 0.4 {
            return (
                true,
                Some(format!(
                    "Asymmetric transit ASN path: local {:?} vs external {:?}",
                    local_transit_asns, external_transit_asns
                )),
            );
        }
    }

    let local_public_ips = collect_public_ips(&local.hops);
    let external_public_ips = collect_public_ips(&external.hops);
    if local_public_ips.len() >= 2 && external_public_ips.len() >= 2 {
        let overlap = local_public_ips.intersection(&external_public_ips).count();
        let union = local_public_ips.union(&external_public_ips).count();
        if union > 0 && (overlap as f64 / union as f64) < 0.35 {
            return (
                true,
                Some(format!(
                    "Divergent intermediate hops ({overlap}/{union} shared public IPs)"
                )),
            );
        }
    }

    (false, None)
}

fn collect_transit_asns(hops: &[RouteHop]) -> HashSet<u32> {
    let len = hops.len();
    hops.iter()
        .enumerate()
        .filter(|(idx, hop)| *idx + 1 < len && !hop.is_unknown_hop)
        .filter_map(|(_, hop)| hop.asn)
        .collect()
}

fn collect_public_ips(hops: &[RouteHop]) -> HashSet<String> {
    hops.iter()
        .filter(|h| !h.is_unknown_hop && h.ttl > 1)
        .filter_map(|h| h.hop_ip.as_deref())
        .filter(|ip_str| {
            ip_str
                .parse::<IpAddr>()
                .map(crate::enrichment::is_public_routable)
                .unwrap_or(false)
        })
        .map(str::to_string)
        .collect()
}

fn min_cable_distance_km(lat: f64, lon: f64, coords: &[[f64; 2]]) -> f64 {
    coords
        .iter()
        .map(|&[c_lon, c_lat]| haversine_km(lat, lon, c_lat, c_lon))
        .fold(f64::INFINITY, f64::min)
}

fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let r = 6371.0_f64;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * r * a.sqrt().asin()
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
    use crate::model::{Confidence, ProbeProtocol};
    use std::net::TcpListener;

    fn mk_geo(ip: &str, country: &str, lat: f64, lon: f64, asn: Option<u32>) -> GeoRecord {
        GeoRecord {
            ip: ip.to_string(),
            lat: Some(lat),
            lon: Some(lon),
            accuracy_radius_km: Some(25),
            country: Some(country.to_string()),
            city: None,
            asn,
            as_org: None,
            cdn_provider: None,
            ixp_name: None,
            is_anycast_or_cdn: false,
            is_private_or_reserved: false,
            source: "test".to_string(),
            confidence: Confidence::Estimated,
            observed_at_ns: 100,
        }
    }

    fn mk_hop(trace_id: &str, ttl: u8, ip: &str, asn: Option<u32>) -> RouteHop {
        RouteHop {
            hop_id: format!("h-{ttl}"),
            trace_id: trace_id.to_string(),
            ttl,
            hop_ip: Some(ip.to_string()),
            rdns_hostname: None,
            rtt_min_ms: Some(1.0),
            rtt_avg_ms: Some(1.5),
            rtt_max_ms: Some(2.0),
            probes_sent: 3,
            probes_received: 3,
            is_unknown_hop: false,
            asn,
            as_org: None,
            geo: None,
            estimated_cable: None,
            ixp_name: None,
            confidence: Confidence::Verified,
        }
    }

    #[test]
    fn loopback_icmp_traceroute_reaches_127_0_0_1_and_tcp_probe_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback TCP listener");
        let port = listener.local_addr().unwrap().port();
        let engine = EnrichmentEngine::new(None);
        let cfg = TracerouteConfig {
            max_hops: 4,
            timeout_ms: 800,
            probes_per_hop: 3,
            max_concurrency: 4,
            tcp_probe_port: Some(port),
            resolve_rdns: false,
        };

        let trace = traceroute_target(
            "127.0.0.1".parse().unwrap(),
            Some("localhost".to_string()),
            None,
            None,
            &cfg,
            &engine,
        )
        .expect("loopback ICMP traceroute should succeed without elevation");

        assert!(trace.reached_target);
        assert_eq!(trace.tcp_reachable, Some(true));
        assert_eq!(trace.tcp_probe_port, Some(port));
        assert!(trace.tcp_connect_ms.is_some());
        assert_eq!(trace.hops.len(), 1);
        assert_eq!(trace.hops[0].hop_ip.as_deref(), Some("127.0.0.1"));
        assert!(!trace.hops[0].is_unknown_hop);
        assert!(trace.hops[0].probes_received >= 1);

        drop(listener);
        let closed_probe = probe_tcp_reachability(
            "127.0.0.1".parse().unwrap(),
            port,
            Duration::from_millis(250),
        );
        assert!(!closed_probe.reachable);
    }

    #[test]
    fn timeout_hop_builds_unknown_network_hop_and_detects_asymmetric_divergence() {
        let engine = EnrichmentEngine::new(None);
        let unknown = build_hop_from_samples("trace-1", 5, 3, &[], &engine, false);
        assert!(unknown.is_unknown_hop);
        assert_eq!(unknown.hop_ip, None);
        assert_eq!(unknown.probes_sent, 3);
        assert_eq!(unknown.probes_received, 0);
        assert_eq!(unknown.confidence, Confidence::Unknown);

        let us_geo = mk_geo("198.51.100.1", "US", 36.85, -75.98, Some(174));
        let es_geo = mk_geo("203.0.113.1", "ES", 43.38, -2.93, Some(3356));
        let cable = estimate_cable_crossing(Some(&us_geo), Some(&es_geo))
            .expect("US -> ES transoceanic hop pair should match an estimated submarine cable");
        assert!(cable.contains("Estimated Cable Path"));

        let mut local = RouteTrace {
            trace_id: "local".to_string(),
            session_id: None,
            flow_id: None,
            target_ip: "1.1.1.1".to_string(),
            target_host: None,
            probe_protocol: ProbeProtocol::Icmp,
            tcp_reachable: Some(true),
            tcp_probe_port: Some(443),
            tcp_connect_ms: Some(12.0),
            max_hops: 30,
            reached_target: true,
            asymmetric_divergence: false,
            divergence_note: None,
            started_at_ns: 1,
            ended_at_ns: 2,
            source: "windows_icmp".to_string(),
            hops: vec![
                mk_hop("local", 1, "192.0.2.1", Some(64500)),
                mk_hop("local", 2, "198.51.100.2", Some(3356)),
                mk_hop("local", 3, "1.1.1.1", Some(13335)),
            ],
        };
        let remote = RouteTrace {
            trace_id: "atlas".to_string(),
            session_id: None,
            flow_id: None,
            target_ip: "1.1.1.1".to_string(),
            target_host: None,
            probe_protocol: ProbeProtocol::RipeAtlas,
            tcp_reachable: None,
            tcp_probe_port: None,
            tcp_connect_ms: None,
            max_hops: 30,
            reached_target: true,
            asymmetric_divergence: false,
            divergence_note: None,
            started_at_ns: 1,
            ended_at_ns: 2,
            source: "ripe_atlas".to_string(),
            hops: vec![
                mk_hop("atlas", 1, "203.0.113.10", Some(1299)),
                mk_hop("atlas", 2, "203.0.113.20", Some(174)),
                mk_hop("atlas", 3, "1.1.1.1", Some(13335)),
            ],
        };
        let (diverged, note) = detect_trace_divergence(&local, &remote);
        assert!(diverged);
        assert!(note.is_some());

        local.asymmetric_divergence = diverged;
        assert!(local.asymmetric_divergence);
    }
}
