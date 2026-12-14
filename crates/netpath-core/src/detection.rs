//! Pure-Rust Stage 4 threat detection, behavioral baseline, and Sysmon correlation engine.
//!
//! Runs completely unprivileged with zero external binary dependencies. Every emitted
//! [`AlertRecord`] references observed entity IDs (`flow_ids`, `packet_ids`, `dns_ids`,
//! `conflict_ids`, `process_id`), records an honest [`Confidence`], and skips payload-derived
//! rules safely when fields are absent (for example `HttpRequest.path == None` under
//! `PrivacyMode::MetadataFirst`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;

use uuid::Uuid;

use crate::ipc::{SysmonEvent, SysmonEventKind};
use crate::model::{
    AlertRecord, AlertSeverity, AlertSource, AlertStatus, ArpConflict, Confidence, DetectionRule,
    DnsEvent, FlowRecord, HostBaseline, HttpRequest, MitreMapping, TlsSession,
};

pub const RULE_ARP_MAC_FLIP: &str = "nx-arp-mac-flip";
pub const RULE_DNS_TUNNELING: &str = "nx-dns-tunneling";
pub const RULE_DNS_BURST: &str = "nx-dns-burst";
pub const RULE_PORT_SCAN: &str = "nx-port-scan";
pub const RULE_LATERAL_MOVEMENT: &str = "nx-lateral-movement";
pub const RULE_HTTP_SUSPICIOUS_URI: &str = "nx-http-suspicious-uri";
pub const RULE_C2_BEACONING: &str = "nx-c2-beaconing";
pub const RULE_OUTBOUND_SPIKE: &str = "nx-outbound-spike";
pub const RULE_TLS_LEGACY_VERSION: &str = "nx-tls-legacy-version";
pub const RULE_SYSMON_CORRELATION: &str = "nx-sysmon-correlation";

const MAX_BASELINE_KNOWN_DST_IPS: usize = 128;
const OUTBOUND_SPIKE_MIN_BYTES: u64 = 1_048_576; // 1 MiB
const OUTBOUND_SPIKE_MIN_SAMPLES: u64 = 3;
const OUTBOUND_SPIKE_RATIO: f64 = 5.0;
const PORT_SCAN_WINDOW_NS: i64 = 60_000_000_000;
const PORT_SCAN_THRESHOLD: usize = 10;
const DNS_BURST_WINDOW_NS: i64 = 15_000_000_000;
const DNS_BURST_NXDOMAIN_THRESHOLD: usize = 15;
const DNS_BURST_TOTAL_THRESHOLD: usize = 40;
const BEACON_MIN_FLOWS: usize = 5;
const BEACON_MAX_FLOW_BYTES: u64 = 2048;
const BEACON_MAX_CV: f64 = 0.25;
const BEACON_MIN_MEAN_INTERVAL_NS: f64 = 100_000_000.0; // 100 ms

/// Input batch evaluated by [`evaluate_detection`].
#[derive(Debug, Clone)]
pub struct DetectionInput<'a> {
    pub session_id: Option<&'a str>,
    pub flows: &'a [FlowRecord],
    pub dns_events: &'a [DnsEvent],
    pub tls_sessions: &'a [TlsSession],
    pub http_requests: &'a [HttpRequest],
    pub arp_conflicts: &'a [ArpConflict],
    pub sysmon_events: &'a [SysmonEvent],
    pub existing_baselines: &'a [HostBaseline],
    /// Optional rule enable/disable overrides keyed by `rule_id`. Absent rules default to `true`.
    pub rule_enabled: &'a HashMap<String, bool>,
    pub now_ns: i64,
}

/// Output produced by [`evaluate_detection`].
#[derive(Debug, Clone, Default)]
pub struct DetectionOutput {
    pub alerts: Vec<AlertRecord>,
    pub updated_baselines: Vec<HostBaseline>,
}

/// Returns the catalog of built-in Stage 4 pure-Rust detection rules with MITRE mappings.
pub fn default_detection_rules() -> Vec<DetectionRule> {
    vec![
        DetectionRule {
            rule_id: RULE_ARP_MAC_FLIP.to_string(),
            name: "ARP / NDP IP-to-MAC Flip".to_string(),
            category: "Local Network".to_string(),
            description: "Flags local LAN IP addresses whose observed MAC address changes between discovery polls (possible ARP spoofing or rogue host).".to_string(),
            severity: AlertSeverity::High,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Credential Access".to_string(),
                technique_id: "T1557.002".to_string(),
                technique_name: "ARP Cache Poisoning".to_string(),
            }),
            source: AlertSource::NativeRule,
        },
        DetectionRule {
            rule_id: RULE_DNS_TUNNELING.to_string(),
            name: "High-Entropy / Oversized DNS Query".to_string(),
            category: "DNS / Exfiltration".to_string(),
            description: "Detects DNS queries with long or high-entropy subdomains consistent with DNS tunneling or encoded data exfiltration.".to_string(),
            severity: AlertSeverity::High,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Command and Control".to_string(),
                technique_id: "T1071.004".to_string(),
                technique_name: "Application Layer Protocol: DNS".to_string(),
            }),
            source: AlertSource::NativeRule,
        },
        DetectionRule {
            rule_id: RULE_DNS_BURST.to_string(),
            name: "DNS Query / NXDOMAIN Burst".to_string(),
            category: "DNS Anomaly".to_string(),
            description: "Flags sudden bursts of NXDOMAIN responses or high query volume in a 15-second window.".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Command and Control".to_string(),
                technique_id: "T1071.004".to_string(),
                technique_name: "Application Layer Protocol: DNS".to_string(),
            }),
            source: AlertSource::Behavioral,
        },
        DetectionRule {
            rule_id: RULE_PORT_SCAN.to_string(),
            name: "Multi-Port / Host Scan Fan-Out".to_string(),
            category: "Discovery".to_string(),
            description: "Detects a single source IP probing 10 or more distinct destination IP:port pairs within 60 seconds.".to_string(),
            severity: AlertSeverity::High,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Discovery".to_string(),
                technique_id: "T1046".to_string(),
                technique_name: "Network Service Discovery".to_string(),
            }),
            source: AlertSource::Behavioral,
        },
        DetectionRule {
            rule_id: RULE_LATERAL_MOVEMENT.to_string(),
            name: "Internal Lateral Service Access".to_string(),
            category: "Lateral Movement".to_string(),
            description: "Flags non-loopback private-to-private connections targeting SMB (445), RDP (3389), WinRM (5985/5986), or SSH (22).".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Lateral Movement".to_string(),
                technique_id: "T1021".to_string(),
                technique_name: "Remote Services".to_string(),
            }),
            source: AlertSource::NativeRule,
        },
        DetectionRule {
            rule_id: RULE_HTTP_SUSPICIOUS_URI.to_string(),
            name: "Suspicious Cleartext HTTP URI".to_string(),
            category: "Web Attack".to_string(),
            description: "Checks captured HTTP request paths for SQLi, XSS, path-traversal, or command-injection indicators (skipped in Metadata-First privacy mode).".to_string(),
            severity: AlertSeverity::High,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Initial Access".to_string(),
                technique_id: "T1190".to_string(),
                technique_name: "Exploit Public-Facing Application".to_string(),
            }),
            source: AlertSource::NativeRule,
        },
        DetectionRule {
            rule_id: RULE_C2_BEACONING.to_string(),
            name: "Periodic Small-Payload Beaconing".to_string(),
            category: "Command and Control".to_string(),
            description: "Flags repeated small flows to the same endpoint with low inter-arrival timing variance (CV <= 0.25).".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Command and Control".to_string(),
                technique_id: "T1071.001".to_string(),
                technique_name: "Application Layer Protocol: Web Protocols".to_string(),
            }),
            source: AlertSource::Behavioral,
        },
        DetectionRule {
            rule_id: RULE_OUTBOUND_SPIKE.to_string(),
            name: "Outbound Data Volume Spike".to_string(),
            category: "Exfiltration".to_string(),
            description: "Detects outbound flows >= 1 MiB that exceed 5x the host's learned baseline average (requires >= 3 baseline samples).".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Exfiltration".to_string(),
                technique_id: "T1041".to_string(),
                technique_name: "Exfiltration Over C2 Channel".to_string(),
            }),
            source: AlertSource::Behavioral,
        },
        DetectionRule {
            rule_id: RULE_TLS_LEGACY_VERSION.to_string(),
            name: "Legacy / Downgraded TLS Protocol".to_string(),
            category: "MitM / Cryptography".to_string(),
            description: "Flags observed SSLv3, TLS 1.0, or TLS 1.1 sessions that may indicate interception, downgrade, or legacy exposure.".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Credential Access".to_string(),
                technique_id: "T1557".to_string(),
                technique_name: "Adversary-in-the-Middle".to_string(),
            }),
            source: AlertSource::NativeRule,
        },
        DetectionRule {
            rule_id: RULE_SYSMON_CORRELATION.to_string(),
            name: "Sysmon Process-Network / DNS Alert".to_string(),
            category: "Endpoint Correlation".to_string(),
            description: "Correlates Windows Sysmon Event ID 3 (NetworkConnect) and Event ID 22 (DnsQuery) with suspicious ports or high-entropy domains, preserving PID/image lineage.".to_string(),
            severity: AlertSeverity::Medium,
            enabled: true,
            mitre: Some(MitreMapping {
                tactic: "Command and Control".to_string(),
                technique_id: "T1071".to_string(),
                technique_name: "Application Layer Protocol".to_string(),
            }),
            source: AlertSource::Sysmon,
        },
    ]
}

/// Computes Shannon entropy in bits per character for `s`.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = HashMap::<char, usize>::new();
    let mut total = 0usize;
    for ch in s.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let len = total as f64;
    counts
        .values()
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Checks whether a DNS query name looks like tunneling/encoded exfiltration.
pub fn is_suspicious_dns_query(query_name: &str) -> Option<(f64, usize, &'static str)> {
    let trimmed = query_name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    let longest_label = labels.iter().map(|l| l.len()).max().unwrap_or(0);
    let subdomain = if labels.len() > 2 {
        labels[..labels.len() - 2].join("")
    } else {
        labels[0].to_string()
    };
    let entropy = shannon_entropy(&subdomain.to_ascii_lowercase());
    if longest_label >= 24 && entropy >= 3.6 {
        return Some((entropy, longest_label, "high-entropy long subdomain label"));
    }
    if trimmed.len() >= 60 && entropy >= 3.5 {
        return Some((entropy, longest_label, "oversized high-entropy DNS query"));
    }
    None
}

/// Converts a detected [`ArpConflict`] into an alert when the ARP rule is enabled.
pub fn evaluate_arp_conflict(conflict: &ArpConflict, rule_enabled: bool) -> Option<AlertRecord> {
    if !rule_enabled {
        return None;
    }
    let fingerprint = format!(
        "nx-arp-mac-flip:{}:{}:{}",
        conflict.interface_alias, conflict.ip_address, conflict.observed_mac
    );
    Some(AlertRecord {
        alert_id: Uuid::new_v4().to_string(),
        session_id: None,
        fingerprint,
        title: format!("ARP MAC Flip on {}", conflict.ip_address),
        description: format!(
            "Observed MAC address for {} on '{}' changed from {} to {}.",
            conflict.ip_address,
            conflict.interface_alias,
            conflict.previous_mac,
            conflict.observed_mac
        ),
        severity: AlertSeverity::High,
        status: AlertStatus::Open,
        source: AlertSource::NativeRule,
        rule_id: RULE_ARP_MAC_FLIP.to_string(),
        mitre: Some(MitreMapping {
            tactic: "Credential Access".to_string(),
            technique_id: "T1557.002".to_string(),
            technique_name: "ARP Cache Poisoning".to_string(),
        }),
        confidence: conflict.confidence,
        src_ip: Some(conflict.ip_address.clone()),
        dst_ip: None,
        dst_port: None,
        protocol: Some("ARP".to_string()),
        process_id: None,
        process_name: None,
        flow_ids: Vec::new(),
        packet_ids: Vec::new(),
        dns_ids: Vec::new(),
        conflict_ids: vec![conflict.conflict_id.clone()],
        evidence_summary: format!(
            "interface={} ip={} previous_mac={} observed_mac={} source={}",
            conflict.interface_alias,
            conflict.ip_address,
            conflict.previous_mac,
            conflict.observed_mac,
            conflict.source
        ),
        analyst_note: None,
        observed_at_ns: conflict.detected_at_ns,
        updated_at_ns: conflict.detected_at_ns,
    })
}

/// Evaluates a single Windows Sysmon event (Event ID 3 or 22) for immediate process-attributed alerts.
pub fn evaluate_sysmon_event(
    event: &SysmonEvent,
    session_id: Option<&str>,
    rule_enabled: bool,
) -> Option<AlertRecord> {
    if !rule_enabled {
        return None;
    }
    let proc_name = event
        .image
        .as_deref()
        .and_then(|p| Path::new(p).file_name())
        .map(|n| n.to_string_lossy().into_owned());

    match event.kind {
        SysmonEventKind::NetworkConnect => {
            let dst_ip = event.dst_ip.as_deref()?;
            let dst_port = event.dst_port?;
            let is_c2_like_port = matches!(dst_port, 4444 | 1337 | 6667 | 31337);
            let is_lateral_port =
                is_private_non_loopback_str(dst_ip) && is_lateral_service_port(dst_port);
            if !is_c2_like_port && !is_lateral_port {
                return None;
            }
            let (title, severity, technique_id, technique_name, tactic) = if is_c2_like_port {
                (
                    format!("Sysmon Event 3: Suspicious Outbound Port {dst_port}"),
                    AlertSeverity::High,
                    "T1571",
                    "Non-Standard Port",
                    "Command and Control",
                )
            } else {
                (
                    format!("Sysmon Event 3: Internal Remote Service Port {dst_port}"),
                    AlertSeverity::Medium,
                    "T1021",
                    "Remote Services",
                    "Lateral Movement",
                )
            };
            let proc_label = proc_name.as_deref().unwrap_or("unknown process");
            let fp = format!(
                "nx-sysmon:3:{}:{}:{}:{}",
                event.pid.unwrap_or(0),
                event.src_ip.as_deref().unwrap_or(""),
                dst_ip,
                dst_port
            );
            Some(AlertRecord {
                alert_id: Uuid::new_v4().to_string(),
                session_id: session_id.map(str::to_string),
                fingerprint: fp,
                title,
                description: format!(
                    "Process '{proc_label}' (PID {}) initiated a {} connection to {dst_ip}:{dst_port}.",
                    event.pid.map_or_else(|| "unknown".to_string(), |p| p.to_string()),
                    event.protocol.as_deref().unwrap_or("TCP")
                ),
                severity,
                status: AlertStatus::Open,
                source: AlertSource::Sysmon,
                rule_id: RULE_SYSMON_CORRELATION.to_string(),
                mitre: Some(MitreMapping {
                    tactic: tactic.to_string(),
                    technique_id: technique_id.to_string(),
                    technique_name: technique_name.to_string(),
                }),
                confidence: Confidence::Exact,
                src_ip: event.src_ip.clone(),
                dst_ip: Some(dst_ip.to_string()),
                dst_port: Some(dst_port),
                protocol: event.protocol.clone(),
                process_id: event.pid,
                process_name: proc_name,
                flow_ids: Vec::new(),
                packet_ids: Vec::new(),
                dns_ids: Vec::new(),
                conflict_ids: Vec::new(),
                evidence_summary: format!(
                    "Sysmon EventId=3 image={} pid={} dst={dst_ip}:{dst_port} proto={}",
                    event.image.as_deref().unwrap_or("Unknown"),
                    event.pid.map_or_else(|| "Unknown".to_string(), |p| p.to_string()),
                    event.protocol.as_deref().unwrap_or("Unknown")
                ),
                analyst_note: None,
                observed_at_ns: event.timestamp_ns,
                updated_at_ns: event.timestamp_ns,
            })
        }
        SysmonEventKind::DnsQuery => {
            let query = event.query_name.as_deref()?;
            let (entropy, label_len, reason) = is_suspicious_dns_query(query)?;
            let proc_label = proc_name.as_deref().unwrap_or("unknown process");
            let fp = format!(
                "nx-sysmon:22:{}:{}",
                event.pid.unwrap_or(0),
                parent_domain(query)
            );
            Some(AlertRecord {
                alert_id: Uuid::new_v4().to_string(),
                session_id: session_id.map(str::to_string),
                fingerprint: fp,
                title: format!("Sysmon Event 22: Suspicious DNS Query ({})", parent_domain(query)),
                description: format!(
                    "Process '{proc_label}' queried '{query}' ({reason}, entropy {entropy:.2}, max label {label_len})."
                ),
                severity: AlertSeverity::High,
                status: AlertStatus::Open,
                source: AlertSource::Sysmon,
                rule_id: RULE_SYSMON_CORRELATION.to_string(),
                mitre: Some(MitreMapping {
                    tactic: "Command and Control".to_string(),
                    technique_id: "T1071.004".to_string(),
                    technique_name: "Application Layer Protocol: DNS".to_string(),
                }),
                confidence: Confidence::Exact,
                src_ip: None,
                dst_ip: None,
                dst_port: Some(53),
                protocol: Some("DNS".to_string()),
                process_id: event.pid,
                process_name: proc_name,
                flow_ids: Vec::new(),
                packet_ids: Vec::new(),
                dns_ids: Vec::new(),
                conflict_ids: Vec::new(),
                evidence_summary: format!(
                    "Sysmon EventId=22 image={} pid={} query={query} entropy={entropy:.2}",
                    event.image.as_deref().unwrap_or("Unknown"),
                    event.pid.map_or_else(|| "Unknown".to_string(), |p| p.to_string())
                ),
                analyst_note: None,
                observed_at_ns: event.timestamp_ns,
                updated_at_ns: event.timestamp_ns,
            })
        }
        SysmonEventKind::ProcessCreate => None,
    }
}

/// Evaluates all built-in rules, behavioral detectors, and Sysmon correlations over `input`.
pub fn evaluate_detection(input: &DetectionInput<'_>) -> DetectionOutput {
    let is_enabled = |rule_id: &str| -> bool {
        input.rule_enabled.get(rule_id).copied().unwrap_or(true)
    };

    let mut alerts_by_fp: BTreeMap<String, AlertRecord> = BTreeMap::new();
    let push_alert = |map: &mut BTreeMap<String, AlertRecord>, alert: AlertRecord| {
        map.entry(alert.fingerprint.clone()).or_insert(alert);
    };

    let flow_by_id: HashMap<&str, &FlowRecord> = input
        .flows
        .iter()
        .map(|f| (f.flow_id.as_str(), f))
        .collect();

    // 1. ARP/NDP IP-to-MAC flips.
    if is_enabled(RULE_ARP_MAC_FLIP) {
        for conflict in input.arp_conflicts {
            if let Some(alert) = evaluate_arp_conflict(conflict, true) {
                push_alert(&mut alerts_by_fp, alert);
            }
        }
    }

    // 2. Sysmon Event ID 3 / 22 correlation.
    if is_enabled(RULE_SYSMON_CORRELATION) {
        for sys_ev in input.sysmon_events {
            if let Some(alert) = evaluate_sysmon_event(sys_ev, input.session_id, true) {
                push_alert(&mut alerts_by_fp, alert);
            }
        }
    }

    // 3. DNS high-entropy / tunneling queries.
    if is_enabled(RULE_DNS_TUNNELING) {
        for ev in input.dns_events {
            if let Some((entropy, label_len, reason)) = is_suspicious_dns_query(&ev.query_name) {
                let domain = parent_domain(&ev.query_name);
                let flow = ev.flow_id.as_deref().and_then(|id| flow_by_id.get(id).copied());
                let fp = format!("nx-dns-tunneling:{domain}");
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: Some(ev.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Possible DNS Tunneling ({domain})"),
                        description: format!(
                            "Observed DNS query '{}' ({reason}; Shannon entropy {entropy:.2}, max label {label_len} chars).",
                            ev.query_name
                        ),
                        severity: AlertSeverity::High,
                        status: AlertStatus::Open,
                        source: AlertSource::NativeRule,
                        rule_id: RULE_DNS_TUNNELING.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Command and Control".to_string(),
                            technique_id: "T1071.004".to_string(),
                            technique_name: "Application Layer Protocol: DNS".to_string(),
                        }),
                        confidence: Confidence::Estimated,
                        src_ip: flow.map(|f| f.src_ip.clone()),
                        dst_ip: flow.map(|f| f.dst_ip.clone()),
                        dst_port: flow.map(|f| f.dst_port).or(Some(53)),
                        protocol: Some("DNS".to_string()),
                        process_id: ev.process_id.or_else(|| flow.and_then(|f| f.process_id)),
                        process_name: flow.and_then(|f| f.process_name.clone()),
                        flow_ids: ev.flow_id.clone().into_iter().collect(),
                        packet_ids: Vec::new(),
                        dns_ids: vec![ev.dns_id.clone()],
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "query={} qtype={} rcode={} entropy={entropy:.2}",
                            ev.query_name,
                            ev.query_type,
                            ev.rcode.map_or_else(|| "None".to_string(), |r| r.to_string())
                        ),
                        analyst_note: None,
                        observed_at_ns: ev.timestamp_ns,
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }
    }

    // 4. DNS query / NXDOMAIN bursts in 15s window.
    if is_enabled(RULE_DNS_BURST) {
        let mut by_domain: HashMap<String, Vec<&DnsEvent>> = HashMap::new();
        for ev in input.dns_events {
            by_domain
                .entry(parent_domain(&ev.query_name))
                .or_default()
                .push(ev);
        }
        for (domain, mut events) in by_domain {
            events.sort_by_key(|e| e.timestamp_ns);
            let mut start = 0usize;
            for end in 0..events.len() {
                while events[end].timestamp_ns - events[start].timestamp_ns > DNS_BURST_WINDOW_NS {
                    start += 1;
                }
                let slice = &events[start..=end];
                let nx_count = slice.iter().filter(|e| e.rcode == Some(3)).count();
                if nx_count >= DNS_BURST_NXDOMAIN_THRESHOLD || slice.len() >= DNS_BURST_TOTAL_THRESHOLD {
                    let trigger_ev = events[end];
                    let flow_ids: Vec<String> = slice
                        .iter()
                        .filter_map(|e| e.flow_id.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let dns_ids: Vec<String> = slice.iter().take(20).map(|e| e.dns_id.clone()).collect();
                    let fp = format!("nx-dns-burst:{domain}");
                    push_alert(
                        &mut alerts_by_fp,
                        AlertRecord {
                            alert_id: Uuid::new_v4().to_string(),
                            session_id: Some(trigger_ev.session_id.clone()),
                            fingerprint: fp,
                            title: format!("DNS Burst on {domain}"),
                            description: format!(
                                "{} DNS queries ({nx_count} NXDOMAIN) targeting '{domain}' within 15 seconds.",
                                slice.len()
                            ),
                            severity: AlertSeverity::Medium,
                            status: AlertStatus::Open,
                            source: AlertSource::Behavioral,
                            rule_id: RULE_DNS_BURST.to_string(),
                            mitre: Some(MitreMapping {
                                tactic: "Command and Control".to_string(),
                                technique_id: "T1071.004".to_string(),
                                technique_name: "Application Layer Protocol: DNS".to_string(),
                            }),
                            confidence: Confidence::Estimated,
                            src_ip: None,
                            dst_ip: None,
                            dst_port: Some(53),
                            protocol: Some("DNS".to_string()),
                            process_id: trigger_ev.process_id,
                            process_name: None,
                            flow_ids,
                            packet_ids: Vec::new(),
                            dns_ids,
                            conflict_ids: Vec::new(),
                            evidence_summary: format!(
                                "domain={domain} window_queries={} nxdomain={nx_count}",
                                slice.len()
                            ),
                            analyst_note: None,
                            observed_at_ns: trigger_ev.timestamp_ns,
                            updated_at_ns: input.now_ns,
                        },
                    );
                    break;
                }
            }
        }
    }

    // 5. Port / host scan fan-out (>= 10 distinct dst_ip:dst_port in 60s).
    if is_enabled(RULE_PORT_SCAN) {
        let mut by_src: HashMap<&str, Vec<&FlowRecord>> = HashMap::new();
        for f in input.flows {
            by_src.entry(f.src_ip.as_str()).or_default().push(f);
        }
        for (src_ip, mut flows) in by_src {
            flows.sort_by_key(|f| f.start_ns);
            let mut start = 0usize;
            for end in 0..flows.len() {
                while flows[end].start_ns - flows[start].start_ns > PORT_SCAN_WINDOW_NS {
                    start += 1;
                }
                let slice = &flows[start..=end];
                let distinct_targets: BTreeSet<(&str, u16)> = slice
                    .iter()
                    .map(|f| (f.dst_ip.as_str(), f.dst_port))
                    .collect();
                if distinct_targets.len() >= PORT_SCAN_THRESHOLD {
                    let trigger = flows[end];
                    let flow_ids: Vec<String> = slice.iter().take(25).map(|f| f.flow_id.clone()).collect();
                    let sample_ports: Vec<String> = distinct_targets
                        .iter()
                        .take(8)
                        .map(|(ip, p)| format!("{ip}:{p}"))
                        .collect();
                    let fp = format!("nx-port-scan:{src_ip}");
                    push_alert(
                        &mut alerts_by_fp,
                        AlertRecord {
                            alert_id: Uuid::new_v4().to_string(),
                            session_id: Some(trigger.session_id.clone()),
                            fingerprint: fp,
                            title: format!("Port / Host Scan Fan-Out from {src_ip}"),
                            description: format!(
                                "Source {src_ip} contacted {} distinct destination IP:port pairs within 60 seconds.",
                                distinct_targets.len()
                            ),
                            severity: AlertSeverity::High,
                            status: AlertStatus::Open,
                            source: AlertSource::Behavioral,
                            rule_id: RULE_PORT_SCAN.to_string(),
                            mitre: Some(MitreMapping {
                                tactic: "Discovery".to_string(),
                                technique_id: "T1046".to_string(),
                                technique_name: "Network Service Discovery".to_string(),
                            }),
                            confidence: Confidence::Verified,
                            src_ip: Some(src_ip.to_string()),
                            dst_ip: Some(trigger.dst_ip.clone()),
                            dst_port: Some(trigger.dst_port),
                            protocol: Some(trigger.protocol.clone()),
                            process_id: trigger.process_id,
                            process_name: trigger.process_name.clone(),
                            flow_ids,
                            packet_ids: Vec::new(),
                            dns_ids: Vec::new(),
                            conflict_ids: Vec::new(),
                            evidence_summary: format!(
                                "distinct_targets={} samples=[{}]",
                                distinct_targets.len(),
                                sample_ports.join(", ")
                            ),
                            analyst_note: None,
                            observed_at_ns: trigger.start_ns,
                            updated_at_ns: input.now_ns,
                        },
                    );
                    break;
                }
            }
        }
    }

    // 6. Internal lateral movement connections (SMB / RDP / WinRM / SSH).
    if is_enabled(RULE_LATERAL_MOVEMENT) {
        for f in input.flows {
            if is_private_non_loopback_str(&f.src_ip)
                && is_private_non_loopback_str(&f.dst_ip)
                && is_lateral_service_port(f.dst_port)
            {
                let service = match f.dst_port {
                    445 => "SMB",
                    3389 => "RDP",
                    5985 | 5986 => "WinRM",
                    22 => "SSH",
                    _ => "Remote Service",
                };
                let fp = format!(
                    "nx-lateral:{}:{}:{}",
                    f.src_ip, f.dst_ip, f.dst_port
                );
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: Some(f.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Internal {service} Connection ({} -> {})", f.src_ip, f.dst_ip),
                        description: format!(
                            "Private host {} connected to internal host {} over {service} port {}.",
                            f.src_ip, f.dst_ip, f.dst_port
                        ),
                        severity: AlertSeverity::Medium,
                        status: AlertStatus::Open,
                        source: AlertSource::NativeRule,
                        rule_id: RULE_LATERAL_MOVEMENT.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Lateral Movement".to_string(),
                            technique_id: "T1021".to_string(),
                            technique_name: "Remote Services".to_string(),
                        }),
                        confidence: f.attribution_confidence,
                        src_ip: Some(f.src_ip.clone()),
                        dst_ip: Some(f.dst_ip.clone()),
                        dst_port: Some(f.dst_port),
                        protocol: Some(f.protocol.clone()),
                        process_id: f.process_id,
                        process_name: f.process_name.clone(),
                        flow_ids: vec![f.flow_id.clone()],
                        packet_ids: Vec::new(),
                        dns_ids: Vec::new(),
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "service={service} src={} dst={}:{} bytes_tx={} bytes_rx={}",
                            f.src_ip, f.dst_ip, f.dst_port, f.bytes_tx, f.bytes_rx
                        ),
                        analyst_note: None,
                        observed_at_ns: f.start_ns,
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }
    }

    // 7. Suspicious cleartext HTTP request URIs (strictly skipped when path == None).
    if is_enabled(RULE_HTTP_SUSPICIOUS_URI) {
        for req in input.http_requests {
            let Some(path) = req.path.as_deref() else {
                continue;
            };
            if let Some(indicator) = match_suspicious_http_uri(path) {
                let flow = flow_by_id.get(req.flow_id.as_str()).copied();
                let fp = format!("nx-http-uri:{}:{indicator}", req.flow_id);
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: flow.map(|f| f.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Suspicious HTTP URI ({indicator})"),
                        description: format!(
                            "Cleartext HTTP {} request matched '{indicator}' indicator.",
                            req.method
                        ),
                        severity: AlertSeverity::High,
                        status: AlertStatus::Open,
                        source: AlertSource::NativeRule,
                        rule_id: RULE_HTTP_SUSPICIOUS_URI.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Initial Access".to_string(),
                            technique_id: "T1190".to_string(),
                            technique_name: "Exploit Public-Facing Application".to_string(),
                        }),
                        confidence: req.confidence,
                        src_ip: flow.map(|f| f.src_ip.clone()),
                        dst_ip: flow.map(|f| f.dst_ip.clone()),
                        dst_port: flow.map(|f| f.dst_port).or(Some(80)),
                        protocol: Some("HTTP".to_string()),
                        process_id: flow.and_then(|f| f.process_id),
                        process_name: flow.and_then(|f| f.process_name.clone()),
                        flow_ids: vec![req.flow_id.clone()],
                        packet_ids: Vec::new(),
                        dns_ids: Vec::new(),
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "method={} host={} indicator={indicator}",
                            req.method,
                            req.host.as_deref().unwrap_or("Unknown")
                        ),
                        analyst_note: None,
                        observed_at_ns: req.timestamp_ns,
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }
    }

    // 8. Legacy / downgraded TLS sessions.
    if is_enabled(RULE_TLS_LEGACY_VERSION) {
        for tls in input.tls_sessions {
            let Some(version) = tls.tls_version.as_deref() else {
                continue;
            };
            if is_legacy_tls_version(version) {
                let flow = flow_by_id.get(tls.flow_id.as_str()).copied();
                let dst_ip = flow.map(|f| f.dst_ip.clone());
                let fp = format!(
                    "nx-tls-legacy:{}:{}",
                    dst_ip.as_deref().unwrap_or(&tls.flow_id),
                    version
                );
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: flow.map(|f| f.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Legacy TLS Version Observed ({version})"),
                        description: format!(
                            "Session negotiated deprecated protocol {version} (SNI: {}).",
                            tls.sni.as_deref().unwrap_or("None")
                        ),
                        severity: AlertSeverity::Medium,
                        status: AlertStatus::Open,
                        source: AlertSource::NativeRule,
                        rule_id: RULE_TLS_LEGACY_VERSION.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Credential Access".to_string(),
                            technique_id: "T1557".to_string(),
                            technique_name: "Adversary-in-the-Middle".to_string(),
                        }),
                        confidence: tls.confidence,
                        src_ip: flow.map(|f| f.src_ip.clone()),
                        dst_ip,
                        dst_port: flow.map(|f| f.dst_port).or(Some(443)),
                        protocol: Some("TLS".to_string()),
                        process_id: flow.and_then(|f| f.process_id),
                        process_name: flow.and_then(|f| f.process_name.clone()),
                        flow_ids: vec![tls.flow_id.clone()],
                        packet_ids: Vec::new(),
                        dns_ids: Vec::new(),
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "tls_version={version} sni={} cipher={}",
                            tls.sni.as_deref().unwrap_or("Unknown"),
                            tls.cipher_suite.as_deref().unwrap_or("Unknown")
                        ),
                        analyst_note: None,
                        observed_at_ns: tls.timestamp_ns,
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }
    }

    // 9. Periodic small-payload C2 beaconing.
    if is_enabled(RULE_C2_BEACONING) {
        let mut groups: HashMap<(&str, &str, u16), Vec<&FlowRecord>> = HashMap::new();
        for f in input.flows {
            if f.bytes_tx.saturating_add(f.bytes_rx) <= BEACON_MAX_FLOW_BYTES {
                groups
                    .entry((f.src_ip.as_str(), f.dst_ip.as_str(), f.dst_port))
                    .or_default()
                    .push(f);
            }
        }
        for ((src_ip, dst_ip, dst_port), mut flows) in groups {
            if flows.len() < BEACON_MIN_FLOWS {
                continue;
            }
            flows.sort_by_key(|f| f.start_ns);
            let deltas: Vec<f64> = flows
                .windows(2)
                .filter_map(|w| {
                    let d = w[1].start_ns.saturating_sub(w[0].start_ns);
                    if d > 0 { Some(d as f64) } else { None }
                })
                .collect();
            if deltas.len() + 1 < BEACON_MIN_FLOWS {
                continue;
            }
            let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
            if mean < BEACON_MIN_MEAN_INTERVAL_NS {
                continue;
            }
            let var = deltas
                .iter()
                .map(|d| {
                    let diff = d - mean;
                    diff * diff
                })
                .sum::<f64>()
                / deltas.len() as f64;
            let cv = var.sqrt() / mean;
            if cv <= BEACON_MAX_CV {
                let last = flows[flows.len() - 1];
                let mean_sec = mean / 1_000_000_000.0;
                let fp = format!("nx-beacon:{src_ip}:{dst_ip}:{dst_port}");
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: Some(last.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Periodic Beaconing ({src_ip} -> {dst_ip}:{dst_port})"),
                        description: format!(
                            "Observed {} small flows every ~{mean_sec:.2}s with low jitter (CV {cv:.2}).",
                            flows.len()
                        ),
                        severity: AlertSeverity::Medium,
                        status: AlertStatus::Open,
                        source: AlertSource::Behavioral,
                        rule_id: RULE_C2_BEACONING.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Command and Control".to_string(),
                            technique_id: "T1071.001".to_string(),
                            technique_name: "Application Layer Protocol: Web Protocols".to_string(),
                        }),
                        confidence: Confidence::Estimated,
                        src_ip: Some(src_ip.to_string()),
                        dst_ip: Some(dst_ip.to_string()),
                        dst_port: Some(dst_port),
                        protocol: Some(last.protocol.clone()),
                        process_id: last.process_id,
                        process_name: last.process_name.clone(),
                        flow_ids: flows.iter().take(20).map(|f| f.flow_id.clone()).collect(),
                        packet_ids: Vec::new(),
                        dns_ids: Vec::new(),
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "flows={} mean_interval_s={mean_sec:.2} jitter_cv={cv:.3}",
                            flows.len()
                        ),
                        analyst_note: None,
                        observed_at_ns: last.start_ns,
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }
    }

    // 10. Outbound volume spikes against learned host baselines + baseline updates.
    let mut baselines: BTreeMap<String, HostBaseline> = input
        .existing_baselines
        .iter()
        .cloned()
        .map(|b| (b.baseline_key.clone(), b))
        .collect();

    let mut sorted_flows: Vec<&FlowRecord> = input.flows.iter().collect();
    sorted_flows.sort_by_key(|f| f.start_ns);
    for f in sorted_flows {
        let key = f.src_ip.clone();
        if let Some(existing) = baselines.get(&key) {
            if is_enabled(RULE_OUTBOUND_SPIKE)
                && existing.flow_count >= OUTBOUND_SPIKE_MIN_SAMPLES
                && f.bytes_tx >= OUTBOUND_SPIKE_MIN_BYTES
                && (f.bytes_tx as f64) >= existing.avg_bytes_tx * OUTBOUND_SPIKE_RATIO
            {
                let ratio = if existing.avg_bytes_tx > 0.0 {
                    f.bytes_tx as f64 / existing.avg_bytes_tx
                } else {
                    0.0
                };
                let fp = format!("nx-outbound-spike:{}:{}", f.src_ip, f.dst_ip);
                push_alert(
                    &mut alerts_by_fp,
                    AlertRecord {
                        alert_id: Uuid::new_v4().to_string(),
                        session_id: Some(f.session_id.clone()),
                        fingerprint: fp,
                        title: format!("Outbound Data Spike from {} -> {}", f.src_ip, f.dst_ip),
                        description: format!(
                            "Flow sent {} bytes ({ratio:.1}x above baseline average {:.0} bytes across {} prior flows).",
                            f.bytes_tx, existing.avg_bytes_tx, existing.flow_count
                        ),
                        severity: AlertSeverity::Medium,
                        status: AlertStatus::Open,
                        source: AlertSource::Behavioral,
                        rule_id: RULE_OUTBOUND_SPIKE.to_string(),
                        mitre: Some(MitreMapping {
                            tactic: "Exfiltration".to_string(),
                            technique_id: "T1041".to_string(),
                            technique_name: "Exfiltration Over C2 Channel".to_string(),
                        }),
                        confidence: Confidence::Estimated,
                        src_ip: Some(f.src_ip.clone()),
                        dst_ip: Some(f.dst_ip.clone()),
                        dst_port: Some(f.dst_port),
                        protocol: Some(f.protocol.clone()),
                        process_id: f.process_id,
                        process_name: f.process_name.clone(),
                        flow_ids: vec![f.flow_id.clone()],
                        packet_ids: Vec::new(),
                        dns_ids: Vec::new(),
                        conflict_ids: Vec::new(),
                        evidence_summary: format!(
                            "bytes_tx={} baseline_avg={:.0} ratio={ratio:.2}x samples={}",
                            f.bytes_tx, existing.avg_bytes_tx, existing.flow_count
                        ),
                        analyst_note: None,
                        observed_at_ns: f.end_ns.max(f.start_ns),
                        updated_at_ns: input.now_ns,
                    },
                );
            }
        }

        let entry = baselines.entry(key.clone()).or_insert_with(|| HostBaseline {
            baseline_key: key,
            host_ip: f.src_ip.clone(),
            flow_count: 0,
            avg_bytes_tx: 0.0,
            max_bytes_tx: 0,
            known_dst_ips: Vec::new(),
            updated_at_ns: input.now_ns,
        });
        let prev_total = entry.avg_bytes_tx * entry.flow_count as f64;
        entry.flow_count = entry.flow_count.saturating_add(1);
        entry.avg_bytes_tx = (prev_total + f.bytes_tx as f64) / entry.flow_count as f64;
        entry.max_bytes_tx = entry.max_bytes_tx.max(f.bytes_tx);
        if entry.known_dst_ips.len() < MAX_BASELINE_KNOWN_DST_IPS
            && !entry.known_dst_ips.iter().any(|ip| ip == &f.dst_ip)
        {
            entry.known_dst_ips.push(f.dst_ip.clone());
        }
        entry.updated_at_ns = entry.updated_at_ns.max(f.end_ns).max(input.now_ns);
    }

    DetectionOutput {
        alerts: alerts_by_fp.into_values().collect(),
        updated_baselines: baselines.into_values().collect(),
    }
}

fn parent_domain(query_name: &str) -> String {
    let trimmed = query_name.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        trimmed
    }
}

fn is_lateral_service_port(port: u16) -> bool {
    matches!(port, 22 | 445 | 3389 | 5985 | 5986)
}

fn is_private_non_loopback_str(raw: &str) -> bool {
    let Ok(ip) = raw.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && (v4.is_private() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback() && ((v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn match_suspicious_http_uri(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    const PATTERNS: [(&str, &str); 10] = [
        ("../", "path_traversal"),
        ("..\\", "path_traversal"),
        ("<script", "xss_probe"),
        ("union select", "sqli_probe"),
        ("' or 1=1", "sqli_probe"),
        ("\" or 1=1", "sqli_probe"),
        ("or 1=1--", "sqli_probe"),
        ("/etc/passwd", "lfi_probe"),
        (";cat ", "command_injection"),
        ("powershell", "command_injection"),
    ];
    for (needle, label) in PATTERNS {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    None
}

fn is_legacy_tls_version(version: &str) -> bool {
    let upper = version.to_ascii_uppercase();
    upper.contains("SSL 3")
        || upper.contains("SSLV3")
        || upper.contains("TLS 1.0")
        || upper.contains("TLSV1.0")
        || upper.contains("TLS 1.1")
        || upper.contains("TLSV1.1")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_flow(
        id: &str,
        src_ip: &str,
        dst_ip: &str,
        dst_port: u16,
        start_ns: i64,
        bytes_tx: u64,
        bytes_rx: u64,
    ) -> FlowRecord {
        FlowRecord {
            flow_id: id.to_string(),
            session_id: "sess-1".to_string(),
            interface_name: "Ethernet".to_string(),
            protocol: "TCP".to_string(),
            src_ip: src_ip.to_string(),
            dst_ip: dst_ip.to_string(),
            src_port: 50_000,
            dst_port,
            start_ns,
            end_ns: start_ns + 1_000,
            bytes_tx,
            bytes_rx,
            packet_count: 4,
            retransmits: 0,
            handshake_rtt_ms: None,
            tcp_state: None,
            process_id: Some(4242),
            process_name: Some("agent.exe".to_string()),
            attribution_source: Some("iphelper".to_string()),
            attribution_confidence: Confidence::Exact,
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: None,
        }
    }

    #[test]
    fn detects_arp_flip_dns_tunnel_port_scan_lateral_http_beacon_tls_and_spike() {
        let mut flows = Vec::new();
        // Port scan fan-out: 10 distinct ports within 60s.
        for p in 1000..1010u16 {
            flows.push(mk_flow(
                &format!("scan-{p}"),
                "192.168.1.50",
                "192.168.1.99",
                p,
                1_000_000_000 + i64::from(p) * 100_000_000,
                120,
                0,
            ));
        }
        // Internal lateral SMB movement.
        flows.push(mk_flow("lat-1", "10.0.0.10", "10.0.0.20", 445, 2_000_000_000, 500, 300));
        // C2 periodic beaconing: 5 small flows every 10s.
        for i in 0..5i64 {
            flows.push(mk_flow(
                &format!("beacon-{i}"),
                "10.0.0.30",
                "203.0.113.77",
                8443,
                10_000_000_000 + i * 10_000_000_000,
                256,
                128,
            ));
        }
        // Outbound spike flow against existing baseline.
        flows.push(mk_flow("spike-1", "10.0.0.40", "198.51.100.8", 443, 5_000_000_000, 2_500_000, 500));

        let dns_events = vec![DnsEvent {
            dns_id: "dns-1".to_string(),
            session_id: "sess-1".to_string(),
            flow_id: Some("beacon-0".to_string()),
            timestamp_ns: 1_500_000_000,
            query_name: "a9f8c7d6e5b4a3f29182736455zxywvu.exfil.example".to_string(),
            query_type: "A".to_string(),
            rcode: Some(0),
            answers: vec![],
            latency_ms: Some(12.0),
            process_id: Some(4242),
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        }];
        let tls_sessions = vec![TlsSession {
            tls_id: "tls-1".to_string(),
            flow_id: "spike-1".to_string(),
            timestamp_ns: 5_000_000_000,
            sni: Some("legacy.example".to_string()),
            tls_version: Some("TLS 1.0".to_string()),
            cipher_suite: None,
            alpn: None,
            handshake_ms: None,
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        }];
        let http_requests = vec![HttpRequest {
            http_id: "http-1".to_string(),
            flow_id: "lat-1".to_string(),
            timestamp_ns: 2_000_000_000,
            method: "GET".to_string(),
            host: Some("internal.local".to_string()),
            path: Some("/login?id=1 union select password".to_string()),
            status_code: Some(200),
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        }];
        let arp_conflicts = vec![ArpConflict {
            conflict_id: "conf-1".to_string(),
            interface_luid: 1,
            interface_alias: "Ethernet".to_string(),
            ip_address: "192.168.1.1".to_string(),
            previous_mac: "00:11:22:33:44:01".to_string(),
            observed_mac: "aa:bb:cc:dd:ee:99".to_string(),
            detected_at_ns: 3_000_000_000,
            source: "iphelper".to_string(),
            confidence: Confidence::Verified,
        }];
        let baselines = vec![HostBaseline {
            baseline_key: "10.0.0.40".to_string(),
            host_ip: "10.0.0.40".to_string(),
            flow_count: 5,
            avg_bytes_tx: 40_000.0,
            max_bytes_tx: 80_000,
            known_dst_ips: vec!["1.1.1.1".to_string()],
            updated_at_ns: 1_000_000_000,
        }];

        let disabled = HashMap::new();
        let out = evaluate_detection(&DetectionInput {
            session_id: Some("sess-1"),
            flows: &flows,
            dns_events: &dns_events,
            tls_sessions: &tls_sessions,
            http_requests: &http_requests,
            arp_conflicts: &arp_conflicts,
            sysmon_events: &[],
            existing_baselines: &baselines,
            rule_enabled: &disabled,
            now_ns: 99_000_000_000,
        });

        let rules: BTreeSet<&str> = out.alerts.iter().map(|a| a.rule_id.as_str()).collect();
        assert!(rules.contains(RULE_ARP_MAC_FLIP));
        assert!(rules.contains(RULE_DNS_TUNNELING));
        assert!(rules.contains(RULE_PORT_SCAN));
        assert!(rules.contains(RULE_LATERAL_MOVEMENT));
        assert!(rules.contains(RULE_HTTP_SUSPICIOUS_URI));
        assert!(rules.contains(RULE_C2_BEACONING));
        assert!(rules.contains(RULE_TLS_LEGACY_VERSION));
        assert!(rules.contains(RULE_OUTBOUND_SPIKE));

        let updated_40 = out
            .updated_baselines
            .iter()
            .find(|b| b.host_ip == "10.0.0.40")
            .unwrap();
        assert_eq!(updated_40.flow_count, 6);
        assert_eq!(updated_40.max_bytes_tx, 2_500_000);
    }

    #[test]
    fn metadata_first_none_http_path_skips_uri_rule_without_false_positive() {
        let http_requests = vec![HttpRequest {
            http_id: "http-redacted".to_string(),
            flow_id: "f-1".to_string(),
            timestamp_ns: 1_000,
            method: "GET".to_string(),
            host: Some("example.com".to_string()),
            path: None,
            status_code: Some(200),
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        }];
        let out = evaluate_detection(&DetectionInput {
            session_id: Some("sess-1"),
            flows: &[],
            dns_events: &[],
            tls_sessions: &[],
            http_requests: &http_requests,
            arp_conflicts: &[],
            sysmon_events: &[],
            existing_baselines: &[],
            rule_enabled: &HashMap::new(),
            now_ns: 2_000,
        });
        assert!(out.alerts.is_empty());
    }

    #[test]
    fn sysmon_event_3_and_22_correlate_with_pid_and_image_and_respect_disabled_rules() {
        let sys_3 = SysmonEvent {
            event_id: 3,
            kind: SysmonEventKind::NetworkConnect,
            timestamp_ns: 5_000,
            pid: Some(777),
            parent_pid: None,
            image: Some(r"C:\Temp\beacon.exe".to_string()),
            parent_image: None,
            user: Some("Lab".to_string()),
            protocol: Some("TCP".to_string()),
            src_ip: Some("10.0.0.5".to_string()),
            src_port: Some(51234),
            dst_ip: Some("203.0.113.5".to_string()),
            dst_port: Some(4444),
            query_name: None,
            query_status: None,
            query_results: vec![],
        };
        let sys_22 = SysmonEvent {
            event_id: 22,
            kind: SysmonEventKind::DnsQuery,
            timestamp_ns: 6_000,
            pid: Some(888),
            parent_pid: None,
            image: Some(r"C:\Windows\System32\nslookup.exe".to_string()),
            parent_image: None,
            user: Some("Lab".to_string()),
            protocol: None,
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            query_name: Some("z9y8x7w6v5u4t3s2r1q0p9o8n7m6.tunnel.example".to_string()),
            query_status: Some(0),
            query_results: vec![],
        };

        let a3 = evaluate_sysmon_event(&sys_3, Some("sess-1"), true).expect("event 3 alert");
        assert_eq!(a3.source, AlertSource::Sysmon);
        assert_eq!(a3.process_id, Some(777));
        assert_eq!(a3.process_name.as_deref(), Some("beacon.exe"));
        assert_eq!(a3.dst_port, Some(4444));

        let a22 = evaluate_sysmon_event(&sys_22, Some("sess-1"), true).expect("event 22 alert");
        assert_eq!(a22.process_id, Some(888));
        assert_eq!(a22.process_name.as_deref(), Some("nslookup.exe"));

        assert!(evaluate_sysmon_event(&sys_3, Some("sess-1"), false).is_none());

        let mut disabled = HashMap::new();
        disabled.insert(RULE_SYSMON_CORRELATION.to_string(), false);
        let out = evaluate_detection(&DetectionInput {
            session_id: Some("sess-1"),
            flows: &[],
            dns_events: &[],
            tls_sessions: &[],
            http_requests: &[],
            arp_conflicts: &[],
            sysmon_events: &[sys_3, sys_22],
            existing_baselines: &[],
            rule_enabled: &disabled,
            now_ns: 7_000,
        });
        assert!(out.alerts.is_empty());
    }

    #[test]
    fn throughput_evaluates_10000_flows_without_panicking() {
        let flows: Vec<FlowRecord> = (0..10_000u32)
            .map(|i| {
                mk_flow(
                    &format!("perf-{i}"),
                    &format!("10.0.{}.{}", (i / 256) % 250, i % 250),
                    "203.0.113.10",
                    443,
                    1_000_000_000 + i64::from(i) * 10_000,
                    512,
                    256,
                )
            })
            .collect();
        let start = std::time::Instant::now();
        let out = evaluate_detection(&DetectionInput {
            session_id: Some("perf-sess"),
            flows: &flows,
            dns_events: &[],
            tls_sessions: &[],
            http_requests: &[],
            arp_conflicts: &[],
            sysmon_events: &[],
            existing_baselines: &[],
            rule_enabled: &HashMap::new(),
            now_ns: 9_000_000_000,
        });
        let elapsed = start.elapsed();
        assert!(!out.updated_baselines.is_empty());
        assert!(
            elapsed.as_secs() < 15,
            "10k flow detection unexpectedly slow: {:?}",
            elapsed
        );
    }
}
