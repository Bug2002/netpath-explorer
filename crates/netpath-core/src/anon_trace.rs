//! Stage 5 ANON TRACE & Data Leak Investigation engine.
//!
//! Correlates virtual/VPN adapters, tunnel ports, offline-imported anonymizer/Tor lists,
//! embedded CDN/Cloud prefixes, `geo_cache` records, host baselines, process lineage, and
//! operator-imported file-access events. Never claims to deanonymize traffic beyond the
//! last visible endpoint.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde_json::Value;
use uuid::Uuid;

use crate::catalogs::lookup_cdn_or_cloud;
use crate::model::{
    AlertSeverity, AnonHopRole, AnonTraceHop, AnonTraceReport, AnonymizerEntry, AnonymizerKind,
    Confidence, CoreError, DataLeakIncident, DnsEvent, FileAccessEvent, FlowRecord, GeoRecord,
    HostBaseline, LeakReportFilter, ProcessRecord,
};

const FILE_LOOKBACK_NS: i64 = 120_000_000_000; // 120s before flow start
const FILE_LOOKAHEAD_NS: i64 = 30_000_000_000; // 30s after flow end
const LEAK_MIN_BYTES_TX: u64 = 262_144; // 256 KiB
const CLOUD_LEAK_MIN_BYTES_TX: u64 = 65_536; // 64 KiB
const OUTER_LINK_WINDOW_NS: i64 = 15_000_000_000; // 15s overlap grace

/// Input bundle evaluated by [`build_anon_traces`] and [`build_data_leak_incidents`].
#[derive(Debug, Clone)]
pub struct Stage5Input<'a> {
    pub flows: &'a [FlowRecord],
    pub dns_events: &'a [DnsEvent],
    pub processes: &'a [ProcessRecord],
    pub geo_by_ip: &'a HashMap<String, GeoRecord>,
    pub baselines: &'a [HostBaseline],
    pub anonymizer_entries: &'a [AnonymizerEntry],
    pub file_events: &'a [FileAccessEvent],
}

/// Identifies virtual / VPN tunnel adapters by interface name or alias.
pub fn is_vpn_adapter_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    const PATTERNS: [(&str, &str); 14] = [
        ("wireguard", "WireGuard"),
        ("wintun", "Wintun VPN Tunnel"),
        ("nordlynx", "NordLynx (WireGuard)"),
        ("tailscale", "Tailscale Mesh VPN"),
        ("zerotier", "ZeroTier Virtual LAN"),
        ("protonvpn", "ProtonVPN Tunnel"),
        ("mullvad", "Mullvad VPN Tunnel"),
        ("openvpn", "OpenVPN TAP/TUN"),
        ("anyconnect", "Cisco AnyConnect VPN"),
        ("globalprotect", "GlobalProtect VPN"),
        ("fortinet", "Fortinet SSL VPN"),
        ("tap-", "TAP Virtual Adapter"),
        ("tun", "TUN Virtual Tunnel"),
        ("ppp", "PPP Tunnel"),
    ];
    for (needle, label) in PATTERNS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

/// Classifies common VPN, proxy, and Tor ports/protocols strictly as metadata hints.
pub fn classify_tunnel_port(protocol: &str, dst_port: u16) -> Option<(&'static str, AnonymizerKind)> {
    let is_udp = protocol.eq_ignore_ascii_case("UDP");
    let is_tcp = protocol.eq_ignore_ascii_case("TCP");
    if is_udp && dst_port == 51_820 {
        return Some(("WireGuard", AnonymizerKind::Vpn));
    }
    if is_udp && matches!(dst_port, 500 | 4500) {
        return Some(("IKEv2 / IPsec", AnonymizerKind::Vpn));
    }
    if dst_port == 1194 && (is_udp || is_tcp) {
        return Some(("OpenVPN", AnonymizerKind::Vpn));
    }
    if is_udp && dst_port == 1701 {
        return Some(("L2TP", AnonymizerKind::Vpn));
    }
    if is_tcp && dst_port == 1080 {
        return Some(("SOCKS5 Proxy", AnonymizerKind::Proxy));
    }
    if is_tcp && dst_port == 3128 {
        return Some(("HTTP Proxy", AnonymizerKind::Proxy));
    }
    if is_tcp && matches!(dst_port, 9001 | 9030 | 9050 | 9150) {
        return Some(("Tor Relay / SOCKS", AnonymizerKind::TorExit));
    }
    None
}

/// Detects well-known cloud storage or paste endpoints from an observed SNI or DNS query.
pub fn classify_cloud_storage_host(host: &str) -> Option<&'static str> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    const DOMAINS: [(&str, &str); 10] = [
        ("s3.amazonaws.com", "AWS S3"),
        ("blob.core.windows.net", "Azure Blob Storage"),
        ("storage.googleapis.com", "Google Cloud Storage"),
        ("drive.google.com", "Google Drive"),
        ("dropbox.com", "Dropbox"),
        ("onedrive", "Microsoft OneDrive"),
        ("box.com", "Box Storage"),
        ("mega.nz", "MEGA"),
        ("wetransfer.com", "WeTransfer"),
        ("pastebin.com", "Pastebin"),
    ];
    for (needle, label) in DOMAINS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

/// Parses an operator-imported anonymizer / Tor exit / VPN list (`.txt`, `.csv`, or `.json`).
pub fn parse_anonymizer_list_file(
    path: &Path,
    default_kind: Option<AnonymizerKind>,
) -> Result<Vec<AnonymizerEntry>, CoreError> {
    let raw = fs::read_to_string(path)?;
    let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let ts = now_ns();
    let fallback_kind = default_kind.unwrap_or(AnonymizerKind::Vpn);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut out = Vec::new();
    let source_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "anonymizer_import".to_string());

    if ext == "json" || content.trim_start().starts_with('[') {
        let val: Value = serde_json::from_str(content)?;
        let Some(arr) = val.as_array() else {
            return Err(CoreError::Parse(
                "JSON anonymizer list must be an array of strings or objects".to_string(),
            ));
        };
        for item in arr {
            match item {
                Value::String(s) => {
                    if let Some(ip_or_cidr) = normalize_ip_or_cidr(s) {
                        out.push(make_entry(ip_or_cidr, fallback_kind, None, &source_name, ts));
                    }
                }
                Value::Object(map) => {
                    let raw_ip = map
                        .get("ip_or_cidr")
                        .or_else(|| map.get("ip"))
                        .or_else(|| map.get("cidr"))
                        .and_then(Value::as_str);
                    if let Some(ip_or_cidr) = raw_ip.and_then(normalize_ip_or_cidr) {
                        let kind = map
                            .get("kind")
                            .or_else(|| map.get("type"))
                            .and_then(Value::as_str)
                            .map(parse_kind_str)
                            .unwrap_or(fallback_kind);
                        let label = map.get("label").and_then(Value::as_str).map(str::to_string);
                        let src = map
                            .get("source")
                            .and_then(Value::as_str)
                            .unwrap_or(&source_name)
                            .to_string();
                        out.push(make_entry(ip_or_cidr, kind, label, &src, ts));
                    }
                }
                _ => {}
            }
        }
        return Ok(out);
    }

    if ext == "csv" {
        let mut rdr = csv::ReaderBuilder::new()
            .flexible(true)
            .from_reader(content.as_bytes());
        let headers: Vec<String> = rdr
            .headers()
            .map_err(|e| CoreError::Parse(format!("Invalid anonymizer CSV headers: {e}")))?
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        for rec_res in rdr.records() {
            let rec = match rec_res {
                Ok(r) => r,
                Err(_) => continue,
            };
            let get = |names: &[&str]| -> Option<String> {
                headers
                    .iter()
                    .position(|h| names.contains(&h.as_str()))
                    .and_then(|i| rec.get(i))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            };
            let Some(ip_or_cidr) = get(&["ip_or_cidr", "ip", "cidr", "address"])
                .and_then(|s| normalize_ip_or_cidr(&s))
            else {
                continue;
            };
            let kind = get(&["kind", "type", "category"])
                .map(|s| parse_kind_str(&s))
                .unwrap_or(fallback_kind);
            let label = get(&["label", "name", "provider"]);
            let src = get(&["source"]).unwrap_or_else(|| source_name.clone());
            out.push(make_entry(ip_or_cidr, kind, label, &src, ts));
        }
        return Ok(out);
    }

    // Plain-text IP/CIDR or Tor Project `ExitAddress <ip> ...` format.
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("ExitAddress ") {
            if let Some(ip_tok) = rest.split_whitespace().next() {
                if let Some(ip_or_cidr) = normalize_ip_or_cidr(ip_tok) {
                    out.push(make_entry(
                        ip_or_cidr,
                        AnonymizerKind::TorExit,
                        Some("Tor Exit Node".to_string()),
                        &source_name,
                        ts,
                    ));
                }
            }
            continue;
        }
        if let Some(tok) = trimmed.split_whitespace().next() {
            if let Some(ip_or_cidr) = normalize_ip_or_cidr(tok) {
                out.push(make_entry(ip_or_cidr, fallback_kind, None, &source_name, ts));
            }
        }
    }

    Ok(out)
}

/// Parses operator-imported CSV/JSON file-access / Sysmon Event 11 metadata logs.
pub fn parse_file_access_log(path: &Path) -> Result<Vec<FileAccessEvent>, CoreError> {
    let raw = fs::read_to_string(path)?;
    let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let ts_default = now_ns();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let source_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file_log_import".to_string());

    let mut events = Vec::new();
    if ext == "json" || content.trim_start().starts_with('[') {
        let val: Value = serde_json::from_str(content)?;
        let Some(arr) = val.as_array() else {
            return Err(CoreError::Parse(
                "JSON file-access log must be an array".to_string(),
            ));
        };
        for item in arr {
            let Some(obj) = item.as_object() else {
                continue;
            };
            let Some(file_path) = obj
                .get("file_path")
                .or_else(|| obj.get("path"))
                .or_else(|| obj.get("target_filename"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let pid = obj
                .get("pid")
                .or_else(|| obj.get("process_id"))
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let process_name = obj
                .get("process_name")
                .or_else(|| obj.get("image"))
                .and_then(Value::as_str)
                .and_then(basename_opt);
            let timestamp_ns = obj
                .get("timestamp_ns")
                .and_then(Value::as_i64)
                .unwrap_or(ts_default);
            let action = obj
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("read")
                .to_string();
            let size_bytes = obj.get("size_bytes").and_then(Value::as_u64);
            let sha256 = obj
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let source = obj
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or(&source_name)
                .to_string();

            events.push(FileAccessEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp_ns,
                pid,
                process_name,
                file_path: file_path.to_string(),
                action,
                size_bytes,
                sha256,
                source,
            });
        }
        return Ok(events);
    }

    let mut rdr = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content.as_bytes());
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|e| CoreError::Parse(format!("Invalid file-access CSV headers: {e}")))?
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    for rec_res in rdr.records() {
        let rec = match rec_res {
            Ok(r) => r,
            Err(_) => continue,
        };
        let get = |names: &[&str]| -> Option<String> {
            headers
                .iter()
                .position(|h| names.contains(&h.as_str()))
                .and_then(|i| rec.get(i))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let Some(file_path) = get(&["file_path", "path", "target_filename"]) else {
            continue;
        };
        let pid = get(&["pid", "process_id"]).and_then(|s| s.parse::<u32>().ok());
        let process_name = get(&["process_name", "image"]).and_then(|s| basename_opt(&s));
        let timestamp_ns = get(&["timestamp_ns"])
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(ts_default);
        let action = get(&["action", "event"]).unwrap_or_else(|| "read".to_string());
        let size_bytes = get(&["size_bytes", "size"]).and_then(|s| s.parse::<u64>().ok());
        let sha256 = get(&["sha256", "hash"]);
        let source = get(&["source"]).unwrap_or_else(|| source_name.clone());

        events.push(FileAccessEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp_ns,
            pid,
            process_name,
            file_path,
            action,
            size_bytes,
            sha256,
            source,
        });
    }

    Ok(events)
}

/// Builds honest multi-hop ANON TRACE visibility reports for VPN, proxy, Tor, and virtual-tunnel flows.
pub fn build_anon_traces(input: &Stage5Input<'_>) -> Vec<AnonTraceReport> {
    let matcher = AnonymizerMatcher::new(input.anonymizer_entries);
    let dns_by_flow: HashMap<&str, &DnsEvent> = input
        .dns_events
        .iter()
        .filter_map(|d| d.flow_id.as_deref().map(|fid| (fid, d)))
        .collect();

    // Index candidate outer physical VPN/proxy flows for inner-vs-outer correlation.
    let outer_candidates: Vec<&FlowRecord> = input
        .flows
        .iter()
        .filter(|f| {
            is_vpn_adapter_name(&f.interface_name).is_none()
                && (classify_tunnel_port(&f.protocol, f.dst_port).is_some()
                    || matcher.match_ip(&f.dst_ip).is_some())
        })
        .collect();

    let mut reports = Vec::new();
    for f in input.flows {
        let virt_adapter_label = is_vpn_adapter_name(&f.interface_name);
        let port_match = classify_tunnel_port(&f.protocol, f.dst_port);
        let list_match = matcher.match_ip(&f.dst_ip);
        let dns_query = dns_by_flow.get(f.flow_id.as_str()).map(|d| d.query_name.as_str());
        let host_hint = f.tls_sni.as_deref().or(dns_query);
        let cloud_storage = host_hint.and_then(classify_cloud_storage_host);

        let is_interesting = virt_adapter_label.is_some()
            || port_match.is_some()
            || list_match.is_some()
            || cloud_storage.is_some();
        if !is_interesting {
            continue;
        }

        let geo = input.geo_by_ip.get(&f.dst_ip);
        let cdn_cloud = f
            .dst_ip
            .parse::<IpAddr>()
            .ok()
            .and_then(lookup_cdn_or_cloud);

        let (detected_kind, tunnel_protocol, provider_label) = if let Some(entry) = list_match {
            (
                entry.kind,
                port_match.map(|(p, _)| p.to_string()),
                entry.label.clone().or_else(|| Some(entry.source.clone())),
            )
        } else if let Some((proto_name, kind)) = port_match {
            (
                kind,
                Some(proto_name.to_string()),
                cdn_cloud
                    .as_ref()
                    .map(|c| c.provider.clone())
                    .or_else(|| geo.and_then(|g| g.as_org.clone())),
            )
        } else if virt_adapter_label.is_some() {
            (
                AnonymizerKind::Vpn,
                virt_adapter_label.map(str::to_string),
                cdn_cloud
                    .as_ref()
                    .map(|c| c.provider.clone())
                    .or_else(|| geo.and_then(|g| g.as_org.clone())),
            )
        } else {
            (
                AnonymizerKind::CloudStorage,
                None,
                cloud_storage.map(str::to_string),
            )
        };

        let outer_flow = if virt_adapter_label.is_some() {
            find_matching_outer_flow(f, &outer_candidates)
        } else {
            None
        };

        let correlated_files = match_file_events(f, input.file_events);
        let mut hops = Vec::new();
        let mut unknowns = Vec::new();

        hops.push(AnonTraceHop {
            role: AnonHopRole::LocalEndpoint,
            label: f
                .process_name
                .clone()
                .unwrap_or_else(|| format!("Local Host ({})", f.src_ip)),
            ip: Some(f.src_ip.clone()),
            port: Some(f.src_port),
            protocol: Some(f.protocol.clone()),
            provider: None,
            asn: None,
            as_org: None,
            interface_name: Some(f.interface_name.clone()),
            confidence: f.attribution_confidence,
            evidence_note: format!("Observed egress on interface '{}'", f.interface_name),
            is_opaque: false,
        });

        let last_observed_host;
        let mut inferred_relay: Option<String> = None;
        let final_visible_destination: Option<String>;

        if let Some(vlabel) = virt_adapter_label {
            hops.push(AnonTraceHop {
                role: AnonHopRole::VirtualTunnel,
                label: format!("{} ({})", vlabel, f.interface_name),
                ip: None,
                port: None,
                protocol: tunnel_protocol.clone(),
                provider: Some(vlabel.to_string()),
                asn: None,
                as_org: None,
                interface_name: Some(f.interface_name.clone()),
                confidence: Confidence::Verified,
                evidence_note: format!("Virtual tunnel interface '{}' detected", f.interface_name),
                is_opaque: false,
            });
            if let Some(outer) = outer_flow {
                let outer_geo = input.geo_by_ip.get(&outer.dst_ip);
                let outer_proto = classify_tunnel_port(&outer.protocol, outer.dst_port)
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_else(|| outer.protocol.clone());
                last_observed_host = format!("{}:{} ({outer_proto})", outer.dst_ip, outer.dst_port);
                inferred_relay = Some(format!(
                    "Encrypted outer tunnel relay {} (unverified downstream path)",
                    outer.dst_ip
                ));
                hops.push(AnonTraceHop {
                    role: AnonHopRole::OuterRelay,
                    label: last_observed_host.clone(),
                    ip: Some(outer.dst_ip.clone()),
                    port: Some(outer.dst_port),
                    protocol: Some(outer_proto),
                    provider: outer_geo.and_then(|g| g.as_org.clone()),
                    asn: outer_geo.and_then(|g| g.asn),
                    as_org: outer_geo.and_then(|g| g.as_org.clone()),
                    interface_name: Some(outer.interface_name.clone()),
                    confidence: Confidence::Estimated,
                    evidence_note: format!(
                        "Concurrent encrypted outer flow {} on '{}'",
                        outer.flow_id, outer.interface_name
                    ),
                    is_opaque: false,
                });
                hops.push(AnonTraceHop {
                    role: AnonHopRole::OpaqueBoundary,
                    label: "Opaque Encrypted Tunnel Segment".to_string(),
                    ip: None,
                    port: None,
                    protocol: None,
                    provider: None,
                    asn: None,
                    as_org: None,
                    interface_name: None,
                    confidence: Confidence::Unknown,
                    evidence_note: "No visibility past outer VPN endpoint without provider logs".to_string(),
                    is_opaque: true,
                });
                unknowns.push(
                    "VPN inner-to-outer correlation is time/adapter-based; any further relay behind the VPN exit is unobservable."
                        .to_string(),
                );
            } else {
                last_observed_host = format!("Virtual adapter '{}'", f.interface_name);
                unknowns.push(
                    "No concurrent physical outer VPN flow observed; tunnel server IP remains unknown."
                        .to_string(),
                );
            }
            final_visible_destination = Some(
                host_hint
                    .map(|h| format!("{h} ({})", f.dst_ip))
                    .unwrap_or_else(|| f.dst_ip.clone()),
            );
            hops.push(AnonTraceHop {
                role: AnonHopRole::FinalDestination,
                label: final_visible_destination.clone().unwrap_or_default(),
                ip: Some(f.dst_ip.clone()),
                port: Some(f.dst_port),
                protocol: Some(f.protocol.clone()),
                provider: provider_label.clone(),
                asn: geo.and_then(|g| g.asn),
                as_org: geo.and_then(|g| g.as_org.clone()),
                interface_name: Some(f.interface_name.clone()),
                confidence: Confidence::Verified,
                evidence_note: "Inner flow observed on virtual adapter before encryption".to_string(),
                is_opaque: false,
            });
        } else {
            last_observed_host = match (&provider_label, &tunnel_protocol) {
                (Some(prov), Some(tp)) => format!("{} ({prov} · {tp})", f.dst_ip),
                (None, Some(tp)) => format!("{} ({tp})", f.dst_ip),
                (Some(prov), None) => format!("{} ({prov})", f.dst_ip),
                (None, None) => f.dst_ip.clone(),
            };
            hops.push(AnonTraceHop {
                role: if matches!(detected_kind, AnonymizerKind::CloudStorage) {
                    AnonHopRole::FinalDestination
                } else {
                    AnonHopRole::OuterRelay
                },
                label: last_observed_host.clone(),
                ip: Some(f.dst_ip.clone()),
                port: Some(f.dst_port),
                protocol: Some(tunnel_protocol.clone().unwrap_or_else(|| f.protocol.clone())),
                provider: provider_label.clone(),
                asn: geo.and_then(|g| g.asn),
                as_org: geo.and_then(|g| g.as_org.clone()),
                interface_name: Some(f.interface_name.clone()),
                confidence: if list_match.is_some() {
                    Confidence::Verified
                } else {
                    Confidence::Estimated
                },
                evidence_note: if let Some(entry) = list_match {
                    format!("Matched imported anonymizer entry '{}' ({})", entry.ip_or_cidr, entry.source)
                } else if let Some(tp) = &tunnel_protocol {
                    format!("Classified by tunnel port/protocol heuristic ({tp})")
                } else {
                    "Matched cloud storage endpoint from observed SNI/DNS".to_string()
                },
                is_opaque: false,
            });

            if matches!(
                detected_kind,
                AnonymizerKind::Vpn | AnonymizerKind::TorExit | AnonymizerKind::Proxy
            ) {
                hops.push(AnonTraceHop {
                    role: AnonHopRole::OpaqueBoundary,
                    label: "Opaque Downstream Path (??)".to_string(),
                    ip: None,
                    port: None,
                    protocol: None,
                    provider: None,
                    asn: None,
                    as_org: None,
                    interface_name: None,
                    confidence: Confidence::Unknown,
                    evidence_note: "Traffic beyond last observed relay/exit cannot be deanonymized locally".to_string(),
                    is_opaque: true,
                });
                final_visible_destination = host_hint.map(str::to_string);
                unknowns.push(
                    "Encrypted tunnel / relay destination beyond last observed endpoint is opaque; NETPATH does not claim to deanonymize past this hop."
                        .to_string(),
                );
            } else {
                final_visible_destination = Some(
                    host_hint
                        .map(|h| format!("{h} ({})", f.dst_ip))
                        .unwrap_or_else(|| f.dst_ip.clone()),
                );
            }
        }

        if f.tls_sni.is_none() && f.dst_port == 443 {
            unknowns.push("TLS SNI absent or encrypted (ECH); hostname unobservable.".to_string());
        }

        reports.push(AnonTraceReport {
            flow_id: f.flow_id.clone(),
            session_id: f.session_id.clone(),
            detected_kind,
            tunnel_protocol,
            virtual_adapter: virt_adapter_label.map(|_| f.interface_name.clone()),
            last_observed_host,
            inferred_relay,
            final_visible_destination,
            outer_flow_id: outer_flow.map(|o| o.flow_id.clone()),
            bytes_tx: f.bytes_tx,
            bytes_rx: f.bytes_rx,
            process_id: f.process_id,
            process_name: f.process_name.clone(),
            file_events: correlated_files,
            unknowns,
            confidence: if list_match.is_some() || virt_adapter_label.is_some() {
                Confidence::Verified
            } else {
                Confidence::Estimated
            },
            hops,
            observed_at_ns: f.start_ns,
        });
    }

    reports.sort_by(|a, b| b.bytes_tx.cmp(&a.bytes_tx).then(b.observed_at_ns.cmp(&a.observed_at_ns)));
    reports
}

/// Correlates large/anomalous outbound flows with file-access events, baselines, and anonymizers.
pub fn build_data_leak_incidents(
    input: &Stage5Input<'_>,
    filter: Option<&LeakReportFilter>,
) -> Vec<DataLeakIncident> {
    let matcher = AnonymizerMatcher::new(input.anonymizer_entries);
    let baseline_by_host: HashMap<&str, &HostBaseline> = input
        .baselines
        .iter()
        .map(|b| (b.host_ip.as_str(), b))
        .collect();
    let proc_by_pid: HashMap<u32, &ProcessRecord> =
        input.processes.iter().map(|p| (p.pid, p)).collect();
    let dns_by_flow: HashMap<&str, &DnsEvent> = input
        .dns_events
        .iter()
        .filter_map(|d| d.flow_id.as_deref().map(|fid| (fid, d)))
        .collect();

    let min_bytes_override = filter.and_then(|flt| flt.min_bytes_tx);
    let anon_only = filter.and_then(|flt| flt.anonymizer_only).unwrap_or(false);
    let search = filter
        .and_then(|flt| flt.search.as_deref())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let limit = filter
        .and_then(|flt| flt.limit)
        .unwrap_or(200)
        .min(1000) as usize;

    let mut incidents = Vec::new();
    for f in input.flows {
        if let Some(sid) = filter.and_then(|flt| flt.session_id.as_deref()).filter(|s| !s.is_empty()) {
            if f.session_id != sid {
                continue;
            }
        }
        if let Some(min_b) = min_bytes_override {
            if f.bytes_tx < min_b {
                continue;
            }
        }

        let dns_query = dns_by_flow
            .get(f.flow_id.as_str())
            .map(|d| d.query_name.clone());
        let host_hint = f.tls_sni.as_deref().or(dns_query.as_deref());
        let cloud_storage = host_hint.and_then(classify_cloud_storage_host);
        let list_match = matcher.match_ip(&f.dst_ip);
        let port_match = classify_tunnel_port(&f.protocol, f.dst_port);
        let virt_adapter = is_vpn_adapter_name(&f.interface_name);

        let anonymizer_kind = if let Some(e) = list_match {
            e.kind
        } else if let Some((_, k)) = port_match {
            k
        } else if virt_adapter.is_some() {
            AnonymizerKind::Vpn
        } else if cloud_storage.is_some() {
            AnonymizerKind::CloudStorage
        } else {
            AnonymizerKind::None
        };

        if anon_only && anonymizer_kind == AnonymizerKind::None {
            continue;
        }

        let correlated_files = match_file_events(f, input.file_events);
        let baseline_ratio = baseline_by_host.get(f.src_ip.as_str()).and_then(|b| {
            if b.flow_count >= 3 && b.avg_bytes_tx > 0.0 {
                Some(f.bytes_tx as f64 / b.avg_bytes_tx)
            } else {
                None
            }
        });

        let should_include = f.bytes_tx >= LEAK_MIN_BYTES_TX
            || !correlated_files.is_empty()
            || matches!(
                anonymizer_kind,
                AnonymizerKind::Vpn | AnonymizerKind::TorExit | AnonymizerKind::Proxy
            )
            || (anonymizer_kind == AnonymizerKind::CloudStorage && f.bytes_tx >= CLOUD_LEAK_MIN_BYTES_TX)
            || baseline_ratio.is_some_and(|r| r >= 3.0);
        if !should_include {
            continue;
        }

        let geo = input.geo_by_ip.get(&f.dst_ip);
        let cdn_cloud = f
            .dst_ip
            .parse::<IpAddr>()
            .ok()
            .and_then(lookup_cdn_or_cloud);
        let provider = cloud_storage
            .map(str::to_string)
            .or_else(|| list_match.and_then(|e| e.label.clone()))
            .or_else(|| cdn_cloud.map(|c| c.provider))
            .or_else(|| geo.and_then(|g| g.as_org.clone()));

        let parent_process_name = f
            .process_id
            .and_then(|pid| proc_by_pid.get(&pid))
            .and_then(|p| p.parent_pid)
            .and_then(|ppid| proc_by_pid.get(&ppid))
            .and_then(|pp| pp.name.clone());

        let mut score = 0u8;
        if f.bytes_tx >= 1_048_576 {
            score += 2;
        } else if f.bytes_tx >= LEAK_MIN_BYTES_TX {
            score += 1;
        }
        if !correlated_files.is_empty() {
            score += 2;
        }
        if matches!(anonymizer_kind, AnonymizerKind::TorExit | AnonymizerKind::Vpn | AnonymizerKind::Proxy) {
            score += 2;
        } else if anonymizer_kind == AnonymizerKind::CloudStorage {
            score += 1;
        }
        if baseline_ratio.is_some_and(|r| r >= 5.0) {
            score += 2;
        }
        let risk_level = match score {
            6.. => AlertSeverity::Critical,
            4..=5 => AlertSeverity::High,
            2..=3 => AlertSeverity::Medium,
            _ => AlertSeverity::Low,
        };

        let mut unknowns = Vec::new();
        if f.process_id.is_none() {
            unknowns.push("Originating process PID unavailable for this flow.".to_string());
        }
        if correlated_files.is_empty() {
            unknowns.push(
                "No local file-access metadata linked (import Sysmon-11/audit log to correlate accessed files)."
                    .to_string(),
            );
        }
        if matches!(anonymizer_kind, AnonymizerKind::TorExit | AnonymizerKind::Vpn | AnonymizerKind::Proxy) {
            unknowns.push(
                "Destination path past anonymizer/tunnel endpoint is opaque and encrypted."
                    .to_string(),
            );
        } else if f.dst_port == 443 {
            unknowns.push("TLS payload contents are encrypted (only metadata/SNI visible).".to_string());
        }

        let target_label = f
            .tls_sni
            .as_deref()
            .or(dns_query.as_deref())
            .or(provider.as_deref())
            .unwrap_or(&f.dst_ip);
        let title = if !correlated_files.is_empty() {
            format!("File-Correlated Outbound Transfer -> {target_label}")
        } else if matches!(anonymizer_kind, AnonymizerKind::TorExit) {
            format!("Outbound Transfer via Tor Exit -> {}", f.dst_ip)
        } else if matches!(anonymizer_kind, AnonymizerKind::Vpn) {
            format!("VPN-Tunneled Outbound Transfer -> {target_label}")
        } else if matches!(anonymizer_kind, AnonymizerKind::CloudStorage) {
            format!("Cloud Storage Upload -> {target_label}")
        } else {
            format!("Large Outbound Transfer -> {target_label}")
        };

        if let Some(ref q) = search {
            let hay = format!(
                "{} {} {} {} {} {} {}",
                title,
                f.src_ip,
                f.dst_ip,
                f.process_name.as_deref().unwrap_or(""),
                f.tls_sni.as_deref().unwrap_or(""),
                provider.as_deref().unwrap_or(""),
                correlated_files
                    .iter()
                    .map(|cf| cf.file_path.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            )
            .to_ascii_lowercase();
            if !hay.contains(q) {
                continue;
            }
        }

        let duration_ms = f.end_ns.saturating_sub(f.start_ns) as f64 / 1_000_000.0;
        let confidence = if !correlated_files.is_empty() && f.process_id.is_some() {
            Confidence::Verified
        } else {
            Confidence::Estimated
        };

        incidents.push(DataLeakIncident {
            incident_id: format!("leak:{}", f.flow_id),
            session_id: f.session_id.clone(),
            flow_id: f.flow_id.clone(),
            title,
            risk_level,
            src_ip: f.src_ip.clone(),
            dst_ip: f.dst_ip.clone(),
            dst_port: f.dst_port,
            protocol: f.protocol.clone(),
            sni: f.tls_sni.clone(),
            provider,
            anonymizer_kind,
            bytes_tx: f.bytes_tx,
            bytes_rx: f.bytes_rx,
            duration_ms,
            baseline_ratio,
            process_id: f.process_id,
            process_name: f.process_name.clone(),
            parent_process_name,
            correlated_files,
            dns_query,
            unknowns,
            confidence,
            observed_at_ns: f.start_ns,
        });
    }

    incidents.sort_by(|a, b| {
        b.risk_level
            .cmp(&a.risk_level)
            .then(b.bytes_tx.cmp(&a.bytes_tx))
            .then(b.observed_at_ns.cmp(&a.observed_at_ns))
    });
    incidents.truncate(limit);
    incidents
}

struct AnonymizerMatcher<'a> {
    exact_ips: HashMap<IpAddr, &'a AnonymizerEntry>,
    cidrs: Vec<(IpNet, &'a AnonymizerEntry)>,
}

impl<'a> AnonymizerMatcher<'a> {
    fn new(entries: &'a [AnonymizerEntry]) -> Self {
        let mut exact_ips = HashMap::new();
        let mut cidrs = Vec::new();
        for e in entries {
            if let Ok(ip) = e.ip_or_cidr.parse::<IpAddr>() {
                exact_ips.insert(ip, e);
            } else if let Ok(net) = e.ip_or_cidr.parse::<IpNet>() {
                cidrs.push((net, e));
            }
        }
        Self { exact_ips, cidrs }
    }

    fn match_ip(&self, raw: &str) -> Option<&'a AnonymizerEntry> {
        let ip: IpAddr = raw.parse().ok()?;
        if let Some(hit) = self.exact_ips.get(&ip) {
            return Some(hit);
        }
        for (net, entry) in &self.cidrs {
            if net.contains(&ip) {
                return Some(entry);
            }
        }
        None
    }
}

fn find_matching_outer_flow<'a>(
    inner: &FlowRecord,
    outers: &[&'a FlowRecord],
) -> Option<&'a FlowRecord> {
    outers
        .iter()
        .copied()
        .filter(|o| {
            o.flow_id != inner.flow_id
                && o.start_ns <= inner.end_ns.saturating_add(OUTER_LINK_WINDOW_NS)
                && o.end_ns >= inner.start_ns.saturating_sub(OUTER_LINK_WINDOW_NS)
        })
        .max_by_key(|o| o.bytes_tx)
}

fn match_file_events(flow: &FlowRecord, files: &[FileAccessEvent]) -> Vec<FileAccessEvent> {
    let win_start = flow.start_ns.saturating_sub(FILE_LOOKBACK_NS);
    let win_end = flow.end_ns.saturating_add(FILE_LOOKAHEAD_NS);
    let flow_proc = flow
        .process_name
        .as_deref()
        .map(|s| s.to_ascii_lowercase());
    files
        .iter()
        .filter(|fe| {
            if fe.timestamp_ns < win_start || fe.timestamp_ns > win_end {
                return false;
            }
            if let (Some(fp), Some(fep)) = (flow.process_id, fe.pid) {
                return fp == fep;
            }
            if let (Some(ref fp_name), Some(ref fe_name)) = (&flow_proc, &fe.process_name) {
                return fp_name == &fe_name.to_ascii_lowercase();
            }
            false
        })
        .take(25)
        .cloned()
        .collect()
}

fn normalize_ip_or_cidr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Some(net.trunc().to_string());
    }
    None
}

fn parse_kind_str(raw: &str) -> AnonymizerKind {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tor" | "tor_exit" | "torexit" => AnonymizerKind::TorExit,
        "vpn" => AnonymizerKind::Vpn,
        "proxy" | "socks" | "socks5" => AnonymizerKind::Proxy,
        "datacenter" | "dc" | "hosting" => AnonymizerKind::Datacenter,
        "cloud" | "cloud_storage" | "storage" => AnonymizerKind::CloudStorage,
        "unknown" => AnonymizerKind::Unknown,
        _ => AnonymizerKind::Vpn,
    }
}

fn make_entry(
    ip_or_cidr: String,
    kind: AnonymizerKind,
    label: Option<String>,
    source: &str,
    imported_at_ns: i64,
) -> AnonymizerEntry {
    AnonymizerEntry {
        entry_key: format!("{kind:?}:{ip_or_cidr}").to_ascii_lowercase(),
        ip_or_cidr,
        kind,
        label,
        source: source.to_string(),
        imported_at_ns,
    }
}

fn basename_opt(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .map(str::to_string)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn mk_flow(
        id: &str,
        iface: &str,
        proto: &str,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u16,
        start_ns: i64,
        bytes_tx: u64,
        pid: Option<u32>,
        proc_name: Option<&str>,
        sni: Option<&str>,
    ) -> FlowRecord {
        FlowRecord {
            flow_id: id.to_string(),
            session_id: "sess-5".to_string(),
            interface_name: iface.to_string(),
            protocol: proto.to_string(),
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port: 52_000,
            dst_port,
            start_ns,
            end_ns: start_ns + 5_000_000_000,
            bytes_tx,
            bytes_rx: 2_000,
            packet_count: 10,
            retransmits: 0,
            handshake_rtt_ms: None,
            tcp_state: None,
            process_id: pid,
            process_name: proc_name.map(str::to_string),
            attribution_source: pid.map(|_| "iphelper".to_string()),
            attribution_confidence: if pid.is_some() {
                Confidence::Exact
            } else {
                Confidence::Unknown
            },
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: sni.map(str::to_string),
        }
    }

    #[test]
    fn classifies_vpn_adapters_ports_tor_exit_list_and_builds_inner_outer_chain_honestly() {
        assert!(is_vpn_adapter_name("WireGuard Tunnel").is_some());
        assert!(is_vpn_adapter_name("Wi-Fi").is_none());
        assert_eq!(classify_tunnel_port("UDP", 51820).unwrap().1, AnonymizerKind::Vpn);
        assert_eq!(classify_tunnel_port("TCP", 9050).unwrap().1, AnonymizerKind::TorExit);

        let inner = mk_flow(
            "f-inner",
            "wg0 WireGuard",
            "TCP",
            "10.8.0.2",
            "203.0.113.200",
            443,
            10_000_000_000,
            500_000,
            Some(4242),
            Some("chrome.exe"),
            Some("bucket.s3.amazonaws.com"),
        );
        let outer = mk_flow(
            "f-outer",
            "Ethernet",
            "UDP",
            "192.168.1.10",
            "198.51.100.34",
            51_820,
            10_500_000_000,
            540_000,
            None,
            None,
            None,
        );
        let tor_flow = mk_flow(
            "f-tor",
            "Ethernet",
            "TCP",
            "192.168.1.10",
            "198.51.100.99",
            443,
            20_000_000_000,
            100_000,
            Some(777),
            Some("tor.exe"),
            None,
        );
        let entries = vec![AnonymizerEntry {
            entry_key: "torexit:198.51.100.99".to_string(),
            ip_or_cidr: "198.51.100.99".to_string(),
            kind: AnonymizerKind::TorExit,
            label: Some("Tor Exit Node".to_string()),
            source: "exit.txt".to_string(),
            imported_at_ns: 1,
        }];
        let geo_by_ip = HashMap::new();
        let reports = build_anon_traces(&Stage5Input {
            flows: &[inner, outer, tor_flow],
            dns_events: &[],
            processes: &[],
            geo_by_ip: &geo_by_ip,
            baselines: &[],
            anonymizer_entries: &entries,
            file_events: &[],
        });

        let wg_rep = reports.iter().find(|r| r.flow_id == "f-inner").unwrap();
        assert_eq!(wg_rep.outer_flow_id.as_deref(), Some("f-outer"));
        assert!(wg_rep.hops.iter().any(|h| h.is_opaque));
        assert!(!wg_rep.unknowns.is_empty());

        let tor_rep = reports.iter().find(|r| r.flow_id == "f-tor").unwrap();
        assert_eq!(tor_rep.detected_kind, AnonymizerKind::TorExit);
        assert!(tor_rep.unknowns.iter().any(|u| u.contains("opaque")));
    }

    #[test]
    fn correlates_file_access_events_with_outbound_cloud_transfer_without_deanonymizing() {
        let f = mk_flow(
            "f-leak",
            "Ethernet",
            "TCP",
            "10.0.0.5",
            "54.231.0.5",
            443,
            50_000_000_000,
            2_000_000,
            Some(5000),
            Some("rclone.exe"),
            Some("finance.s3.amazonaws.com"),
        );
        let fe = FileAccessEvent {
            event_id: "fe-1".to_string(),
            timestamp_ns: 45_000_000_000,
            pid: Some(5000),
            process_name: Some("rclone.exe".to_string()),
            file_path: r"C:\Confidential\q4.xlsx".to_string(),
            action: "read".to_string(),
            size_bytes: Some(1_950_000),
            sha256: Some("deadbeef".to_string()),
            source: "sysmon11.csv".to_string(),
        };
        let proc_parent = ProcessRecord {
            record_id: "p-parent".to_string(),
            session_id: "sess-5".to_string(),
            pid: 1000,
            parent_pid: None,
            exe_path: Some(r"C:\Windows\explorer.exe".to_string()),
            name: Some("explorer.exe".to_string()),
            username: None,
            first_seen_ns: 1,
            last_seen_ns: 1,
            source: "iphelper".to_string(),
            confidence: Confidence::Exact,
        };
        let proc_child = ProcessRecord {
            record_id: "p-child".to_string(),
            session_id: "sess-5".to_string(),
            pid: 5000,
            parent_pid: Some(1000),
            exe_path: Some(r"C:\Tools\rclone.exe".to_string()),
            name: Some("rclone.exe".to_string()),
            username: None,
            first_seen_ns: 1,
            last_seen_ns: 1,
            source: "iphelper".to_string(),
            confidence: Confidence::Exact,
        };
        let incidents = build_data_leak_incidents(
            &Stage5Input {
                flows: &[f],
                dns_events: &[],
                processes: &[proc_parent, proc_child],
                geo_by_ip: &HashMap::new(),
                baselines: &[],
                anonymizer_entries: &[],
                file_events: &[fe],
            },
            None,
        );
        assert_eq!(incidents.len(), 1);
        let inc = &incidents[0];
        assert_eq!(inc.anonymizer_kind, AnonymizerKind::CloudStorage);
        assert_eq!(inc.correlated_files.len(), 1);
        assert_eq!(inc.parent_process_name.as_deref(), Some("explorer.exe"));
        assert!(inc.risk_level >= AlertSeverity::High);
    }

    #[test]
    fn parses_anonymizer_txt_tor_exit_and_csv_file_access_logs() {
        let dir = std::env::temp_dir().join(format!("netpath-s5-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let tor_path = dir.join("tor_exit.txt");
        fs::write(
            &tor_path,
            "# Tor exit list\nExitAddress 198.51.100.77 2026-12-14\n203.0.113.0/24\n",
        )
        .unwrap();
        let entries = parse_anonymizer_list_file(&tor_path, Some(AnonymizerKind::Vpn)).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, AnonymizerKind::TorExit);
        assert_eq!(entries[0].ip_or_cidr, "198.51.100.77");
        assert_eq!(entries[1].ip_or_cidr, "203.0.113.0/24");

        let csv_path = dir.join("files.csv");
        fs::write(
            &csv_path,
            "\u{feff}timestamp_ns,pid,image,target_filename,action,size_bytes,sha256\n\
             5000,4242,C:\\Tools\\curl.exe,C:\\Secrets\\db.dump,read,1048576,abcd1234\n",
        )
        .unwrap();
        let files = parse_file_access_log(&csv_path).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].pid, Some(4242));
        assert_eq!(files[0].process_name.as_deref(), Some("curl.exe"));
        assert_eq!(files[0].sha256.as_deref(), Some("abcd1234"));

        let _ = fs::remove_dir_all(&dir);
    }
}
