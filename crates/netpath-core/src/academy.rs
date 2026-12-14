//! Stage 7 isolated Academy & Sandbox Simulation Engine.
//!
//! Runs realistic synthetic scenarios strictly in memory through the real Stage 4 detection
//! and Stage 5 ANON TRACE engines without modifying SQLite sessions, flows, packets, or alerts.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::anon_trace::{build_anon_traces, build_data_leak_incidents, Stage5Input};
use crate::detection::{evaluate_detection, DetectionInput};
use crate::model::{
    AlertRecord, AnonTraceReport, AnonymizerEntry, AnonymizerKind, ArpConflict, Confidence,
    CoreError, DataLeakIncident, DnsEvent, FileAccessEvent, FlowRecord, TlsSession,
};

/// Single Learning Mode walkthrough step inside a sandbox simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationStep {
    pub step_number: u8,
    pub title: String,
    pub layer: String,
    pub explanation: String,
    pub indicator: String,
}

/// Multiple-choice quiz check verifying operator comprehension of a scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuizQuestion {
    pub prompt: String,
    pub options: Vec<String>,
    pub correct_index: usize,
    pub explanation: String,
}

/// Metadata describing an interactive sandbox simulation scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationScenarioInfo {
    pub scenario_id: String,
    pub title: String,
    pub category: String,
    pub difficulty: String,
    pub mitre_id: String,
    pub summary: String,
}

/// Complete isolated result returned after executing a sandbox scenario in memory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SimulationRunResult {
    pub scenario: SimulationScenarioInfo,
    pub sandbox_only: bool,
    pub steps: Vec<SimulationStep>,
    pub alerts: Vec<AlertRecord>,
    pub anon_traces: Vec<AnonTraceReport>,
    pub leak_incidents: Vec<DataLeakIncident>,
    pub quiz: QuizQuestion,
}

/// Lists all available Stage 7 Academy sandbox scenarios.
pub fn list_simulation_scenarios() -> Vec<SimulationScenarioInfo> {
    vec![
        SimulationScenarioInfo {
            scenario_id: "arp_spoof".to_string(),
            title: "ARP Cache Poisoning".to_string(),
            category: "Local Network".to_string(),
            difficulty: "Beginner".to_string(),
            mitre_id: "T1557.002".to_string(),
            summary: "Simulates a gateway IP changing MAC address mid-session, triggering an ARP spoof alert.".to_string(),
        },
        SimulationScenarioInfo {
            scenario_id: "dns_tunnel".to_string(),
            title: "DNS Tunneling Exfiltration".to_string(),
            category: "DNS / Exfiltration".to_string(),
            difficulty: "Intermediate".to_string(),
            mitre_id: "T1071.004".to_string(),
            summary: "Simulates high-entropy encoded DNS subdomains sent to an external resolver.".to_string(),
        },
        SimulationScenarioInfo {
            scenario_id: "port_scan".to_string(),
            title: "Multi-Port Scan Burst".to_string(),
            category: "Discovery".to_string(),
            difficulty: "Beginner".to_string(),
            mitre_id: "T1046".to_string(),
            summary: "Simulates rapid connection fan-out across 12 distinct ports on a LAN target.".to_string(),
        },
        SimulationScenarioInfo {
            scenario_id: "mitm_tls".to_string(),
            title: "Legacy TLS & SMB Lateral Move".to_string(),
            category: "MitM / Lateral".to_string(),
            difficulty: "Intermediate".to_string(),
            mitre_id: "T1557 / T1021".to_string(),
            summary: "Simulates a downgraded TLS 1.0 session paired with an internal SMB port 445 connection.".to_string(),
        },
        SimulationScenarioInfo {
            scenario_id: "vpn_exfil".to_string(),
            title: "VPN + Cloud Data Exfiltration".to_string(),
            category: "ANON TRACE".to_string(),
            difficulty: "Advanced".to_string(),
            mitre_id: "T1041".to_string(),
            summary: "Demonstrates inner/outer WireGuard correlation, file-to-flow linking, and honest opaque boundary limits.".to_string(),
        },
    ]
}

/// Executes an isolated sandbox scenario in memory through the real Rust detection and ANON TRACE engines.
pub fn run_simulation_scenario(scenario_id: &str) -> Result<SimulationRunResult, CoreError> {
    let scenario = list_simulation_scenarios()
        .into_iter()
        .find(|s| s.scenario_id == scenario_id)
        .ok_or_else(|| CoreError::InvalidConfig(format!("Unknown simulation scenario '{scenario_id}'")))?;

    let disabled = HashMap::new();
    let now_ns = 1_797_250_000_000_000_000i64;

    match scenario_id {
        "arp_spoof" => {
            let conflicts = vec![ArpConflict {
                conflict_id: "sim-conf-1".to_string(),
                interface_luid: 1,
                interface_alias: "Sandbox-Ethernet".to_string(),
                ip_address: "192.168.1.1".to_string(),
                previous_mac: "00:11:22:33:44:01".to_string(),
                observed_mac: "de:ad:be:ef:00:99".to_string(),
                detected_at_ns: now_ns,
                source: "sandbox_simulation".to_string(),
                confidence: Confidence::Verified,
            }];
            let out = evaluate_detection(&DetectionInput {
                session_id: Some("sandbox:arp_spoof"),
                flows: &[],
                dns_events: &[],
                tls_sessions: &[],
                http_requests: &[],
                arp_conflicts: &conflicts,
                sysmon_events: &[],
                existing_baselines: &[],
                rule_enabled: &disabled,
                now_ns,
            });
            Ok(SimulationRunResult {
                scenario,
                sandbox_only: true,
                steps: vec![
                    SimulationStep {
                        step_number: 1,
                        title: "Baseline Gateway Mapping".to_string(),
                        layer: "L2 ARP/NDP".to_string(),
                        explanation: "IP Helper originally maps default gateway 192.168.1.1 to vendor MAC 00:11:22:33:44:01.".to_string(),
                        indicator: "192.168.1.1 -> 00:11:22:33:44:01".to_string(),
                    },
                    SimulationStep {
                        step_number: 2,
                        title: "Unsolicited MAC Flip".to_string(),
                        layer: "L2 ARP/NDP".to_string(),
                        explanation: "A second host answers for 192.168.1.1 using de:ad:be:ef:00:99, redirecting LAN frames.".to_string(),
                        indicator: "previous=00:11:22:33:44:01 observed=de:ad:be:ef:00:99".to_string(),
                    },
                    SimulationStep {
                        step_number: 3,
                        title: "Detection Engine Fires".to_string(),
                        layer: "Stage 4 Rule".to_string(),
                        explanation: "Rule nx-arp-mac-flip raises a High-severity alert tagged MITRE T1557.002.".to_string(),
                        indicator: "nx-arp-mac-flip (T1557.002)".to_string(),
                    },
                ],
                alerts: out.alerts,
                anon_traces: Vec::new(),
                leak_incidents: Vec::new(),
                quiz: QuizQuestion {
                    prompt: "Why does NETPATH record a confidence of Verified rather than assuming malicious intent outright?".to_string(),
                    options: vec![
                        "Because legitimate router failover (e.g. VRRP/hardware swap) can also change a gateway MAC.".to_string(),
                        "Because ARP never contains MAC addresses.".to_string(),
                        "Because Windows blocks ARP tables completely.".to_string(),
                    ],
                    correct_index: 0,
                    explanation: "An IP-to-MAC flip is a factual wire observation, but hardware swaps or HA failover can cause it—so analysts triage it with context.".to_string(),
                },
            })
        }
        "dns_tunnel" => {
            let dns = vec![DnsEvent {
                dns_id: "sim-dns-1".to_string(),
                session_id: "sandbox:dns_tunnel".to_string(),
                flow_id: Some("sim-f-dns".to_string()),
                timestamp_ns: now_ns,
                query_name: "a9f8c7d6e5b4a3f29182736455zxywvu.exfil.sandbox".to_string(),
                query_type: "TXT".to_string(),
                rcode: Some(0),
                answers: vec![],
                latency_ms: Some(18.0),
                process_id: Some(4242),
                source: "sandbox_simulation".to_string(),
                confidence: Confidence::Estimated,
            }];
            let out = evaluate_detection(&DetectionInput {
                session_id: Some("sandbox:dns_tunnel"),
                flows: &[],
                dns_events: &dns,
                tls_sessions: &[],
                http_requests: &[],
                arp_conflicts: &[],
                sysmon_events: &[],
                existing_baselines: &[],
                rule_enabled: &disabled,
                now_ns,
            });
            Ok(SimulationRunResult {
                scenario,
                sandbox_only: true,
                steps: vec![
                    SimulationStep {
                        step_number: 1,
                        title: "Encoded Subdomain Label".to_string(),
                        layer: "L7 DNS".to_string(),
                        explanation: "Payload chunks are base32/hex encoded into a 32-character DNS subdomain label.".to_string(),
                        indicator: "a9f8c7d6e5b4a3f29182736455zxywvu.exfil.sandbox".to_string(),
                    },
                    SimulationStep {
                        step_number: 2,
                        title: "Shannon Entropy Threshold".to_string(),
                        layer: "Stage 4 Rule".to_string(),
                        explanation: "Because label length >= 24 and Shannon entropy >= 3.6 bits/char, nx-dns-tunneling fires.".to_string(),
                        indicator: "nx-dns-tunneling (T1071.004)".to_string(),
                    },
                ],
                alerts: out.alerts,
                anon_traces: Vec::new(),
                leak_incidents: Vec::new(),
                quiz: QuizQuestion {
                    prompt: "What statistical property flags encoded DNS tunneling subdomains?".to_string(),
                    options: vec![
                        "Low TTL values equal to zero.".to_string(),
                        "Long subdomain labels combined with high Shannon character entropy.".to_string(),
                        "Using IPv4 instead of IPv6.".to_string(),
                    ],
                    correct_index: 1,
                    explanation: "Random-looking encoded data spreads character frequencies evenly, pushing Shannon entropy above normal English hostnames.".to_string(),
                },
            })
        }
        "port_scan" => {
            let flows: Vec<FlowRecord> = (1000..1012u16)
                .map(|port| sim_flow(
                    &format!("sim-scan-{port}"),
                    "sandbox:port_scan",
                    "Sandbox-Ethernet",
                    "TCP",
                    "10.0.0.50",
                    "10.0.0.99",
                    port,
                    now_ns + i64::from(port) * 100_000_000,
                    120,
                    0,
                    Some(5555),
                    Some("scanner.exe"),
                    None,
                ))
                .collect();
            let out = evaluate_detection(&DetectionInput {
                session_id: Some("sandbox:port_scan"),
                flows: &flows,
                dns_events: &[],
                tls_sessions: &[],
                http_requests: &[],
                arp_conflicts: &[],
                sysmon_events: &[],
                existing_baselines: &[],
                rule_enabled: &disabled,
                now_ns,
            });
            Ok(SimulationRunResult {
                scenario,
                sandbox_only: true,
                steps: vec![
                    SimulationStep {
                        step_number: 1,
                        title: "Rapid Multi-Port Fan-Out".to_string(),
                        layer: "L4 TCP".to_string(),
                        explanation: "A single source IP opens short probes against 12 distinct ports in under 2 seconds.".to_string(),
                        indicator: "10.0.0.50 -> 10.0.0.99:1000..1011".to_string(),
                    },
                    SimulationStep {
                        step_number: 2,
                        title: "Sliding Window Aggregation".to_string(),
                        layer: "Stage 4 Behavioral".to_string(),
                        explanation: "Exceeding 10 distinct (dst_ip, dst_port) targets in 60 seconds triggers nx-port-scan.".to_string(),
                        indicator: "nx-port-scan (T1046)".to_string(),
                    },
                ],
                alerts: out.alerts,
                anon_traces: Vec::new(),
                leak_incidents: Vec::new(),
                quiz: QuizQuestion {
                    prompt: "Why does the port-scan rule use a sliding 60-second window instead of alerting per SYN packet?".to_string(),
                    options: vec![
                        "To detect fan-out across many distinct ports while avoiding noise from single normal connections.".to_string(),
                        "Because single SYN packets cannot be parsed.".to_string(),
                        "To hide internal IP addresses.".to_string(),
                    ],
                    correct_index: 0,
                    explanation: "Normal apps make individual connections; a rapid burst across many distinct destination IP:port pairs reveals enumeration.".to_string(),
                },
            })
        }
        "mitm_tls" => {
            let flow = sim_flow(
                "sim-lat-1",
                "sandbox:mitm_tls",
                "Sandbox-Ethernet",
                "TCP",
                "10.0.0.12",
                "10.0.0.25",
                445,
                now_ns,
                1_500,
                900,
                Some(6161),
                Some("proxy_tool.exe"),
                Some("legacy-internal.sandbox"),
            );
            let tls = vec![TlsSession {
                tls_id: "sim-tls-1".to_string(),
                flow_id: "sim-lat-1".to_string(),
                timestamp_ns: now_ns,
                sni: Some("legacy-internal.sandbox".to_string()),
                tls_version: Some("TLS 1.0".to_string()),
                cipher_suite: Some("TLS_RSA_WITH_AES_128_CBC_SHA".to_string()),
                alpn: None,
                handshake_ms: Some(25.0),
                source: "sandbox_simulation".to_string(),
                confidence: Confidence::Exact,
            }];
            let out = evaluate_detection(&DetectionInput {
                session_id: Some("sandbox:mitm_tls"),
                flows: &[flow],
                dns_events: &[],
                tls_sessions: &tls,
                http_requests: &[],
                arp_conflicts: &[],
                sysmon_events: &[],
                existing_baselines: &[],
                rule_enabled: &disabled,
                now_ns,
            });
            Ok(SimulationRunResult {
                scenario,
                sandbox_only: true,
                steps: vec![
                    SimulationStep {
                        step_number: 1,
                        title: "Deprecated Protocol Negotiation".to_string(),
                        layer: "L7 TLS".to_string(),
                        explanation: "Client negotiates deprecated TLS 1.0, consistent with downgrade or legacy interception.".to_string(),
                        indicator: "tls_version=TLS 1.0".to_string(),
                    },
                    SimulationStep {
                        step_number: 2,
                        title: "Internal SMB Lateral Probe".to_string(),
                        layer: "L4 TCP".to_string(),
                        explanation: "Private-to-private connection targets SMB port 445 inside the same LAN.".to_string(),
                        indicator: "10.0.0.12 -> 10.0.0.25:445".to_string(),
                    },
                ],
                alerts: out.alerts,
                anon_traces: Vec::new(),
                leak_incidents: Vec::new(),
                quiz: QuizQuestion {
                    prompt: "What should an analyst verify after seeing a TLS 1.0 alert on an internal host?".to_string(),
                    options: vec![
                        "Whether the endpoint is a legacy device or if an unexpected TLS interception proxy downgraded the handshake.".to_string(),
                        "Assume the submarine cable broke.".to_string(),
                        "Delete the SQLite audit log.".to_string(),
                    ],
                    correct_index: 0,
                    explanation: "TLS 1.0 can reflect legitimate legacy equipment or active downgrade interception; inspect cert issuer and peer identity.".to_string(),
                },
            })
        }
        "vpn_exfil" => {
            let inner = sim_flow(
                "sim-wg-inner",
                "sandbox:vpn_exfil",
                "wg0 WireGuard",
                "TCP",
                "10.8.0.2",
                "54.231.0.5",
                443,
                now_ns,
                2_400_000,
                4_000,
                Some(7272),
                Some("rclone.exe"),
                Some("archive.s3.amazonaws.com"),
            );
            let outer = sim_flow(
                "sim-wg-outer",
                "sandbox:vpn_exfil",
                "Ethernet",
                "UDP",
                "192.168.1.10",
                "198.51.100.34",
                51_820,
                now_ns + 200_000_000,
                2_500_000,
                5_000,
                None,
                None,
                None,
            );
            let file_events = vec![FileAccessEvent {
                event_id: "sim-fe-1".to_string(),
                timestamp_ns: now_ns - 3_000_000_000,
                pid: Some(7272),
                process_name: Some("rclone.exe".to_string()),
                file_path: r"C:\Sandbox\quarterly_export.zip".to_string(),
                action: "read".to_string(),
                size_bytes: Some(2_350_000),
                sha256: Some("sim-sha256-0001".to_string()),
                source: "sandbox_simulation".to_string(),
            }];
            let entries = vec![AnonymizerEntry {
                entry_key: "vpn:198.51.100.34".to_string(),
                ip_or_cidr: "198.51.100.34".to_string(),
                kind: AnonymizerKind::Vpn,
                label: Some("Sandbox VPN Relay".to_string()),
                source: "sandbox".to_string(),
                imported_at_ns: now_ns,
            }];
            let geo_by_ip = HashMap::new();
            let s5 = Stage5Input {
                flows: &[inner, outer],
                dns_events: &[],
                processes: &[],
                geo_by_ip: &geo_by_ip,
                baselines: &[],
                anonymizer_entries: &entries,
                file_events: &file_events,
            };
            let anon_traces = build_anon_traces(&s5);
            let leak_incidents = build_data_leak_incidents(&s5, None);
            Ok(SimulationRunResult {
                scenario,
                sandbox_only: true,
                steps: vec![
                    SimulationStep {
                        step_number: 1,
                        title: "File Read Event".to_string(),
                        layer: "Endpoint".to_string(),
                        explanation: "rclone.exe (PID 7272) reads a 2.35 MiB archive 3 seconds before egress starts.".to_string(),
                        indicator: "quarterly_export.zip (PID 7272)".to_string(),
                    },
                    SimulationStep {
                        step_number: 2,
                        title: "Inner vs. Outer Tunnel Pairing".to_string(),
                        layer: "ANON TRACE".to_string(),
                        explanation: "Virtual wg0 flow correlates with concurrent UDP/51820 WireGuard outer tunnel traffic.".to_string(),
                        indicator: "wg0 -> 198.51.100.34:51820 (WireGuard)".to_string(),
                    },
                    SimulationStep {
                        step_number: 3,
                        title: "Opaque Boundary Marked Honestly".to_string(),
                        layer: "Zero Fabrication".to_string(),
                        explanation: "NETPATH marks the downstream path inside the encrypted VPN as opaque rather than claiming false deanonymization.".to_string(),
                        indicator: "Opaque Encrypted Tunnel Segment (??)".to_string(),
                    },
                ],
                alerts: Vec::new(),
                anon_traces,
                leak_incidents,
                quiz: QuizQuestion {
                    prompt: "What does NETPATH report beyond the last visible VPN relay endpoint?".to_string(),
                    options: vec![
                        "An exact decrypted list of intermediate hops inside the provider.".to_string(),
                        "An explicit opaque boundary stating downstream hops/payloads are unobservable without out-of-band telemetry.".to_string(),
                        "A randomly generated city coordinate.".to_string(),
                    ],
                    correct_index: 1,
                    explanation: "Honest network forensics never claims to break encryption or fabricate unseen relays beyond the last observed endpoint.".to_string(),
                },
            })
        }
        _ => Err(CoreError::InvalidConfig(format!(
            "Unhandled simulation scenario '{scenario_id}'"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
fn sim_flow(
    id: &str,
    session_id: &str,
    iface: &str,
    proto: &str,
    src_ip: &str,
    dst_ip: &str,
    dst_port: u16,
    start_ns: i64,
    bytes_tx: u64,
    bytes_rx: u64,
    pid: Option<u32>,
    proc_name: Option<&str>,
    sni: Option<&str>,
) -> FlowRecord {
    FlowRecord {
        flow_id: id.to_string(),
        session_id: session_id.to_string(),
        interface_name: iface.to_string(),
        protocol: proto.to_string(),
        src_ip: src_ip.to_string(),
        dst_ip: dst_ip.to_string(),
        src_port: 54_000,
        dst_port,
        start_ns,
        end_ns: start_ns + 1_000_000_000,
        bytes_tx,
        bytes_rx,
        packet_count: 8,
        retransmits: 0,
        handshake_rtt_ms: None,
        tcp_state: None,
        process_id: pid,
        process_name: proc_name.map(str::to_string),
        attribution_source: pid.map(|_| "sandbox_simulation".to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_academy_scenarios_trigger_real_engine_outputs_without_persistence() {
        let scenarios = list_simulation_scenarios();
        assert_eq!(scenarios.len(), 5);
        for info in scenarios {
            let res = run_simulation_scenario(&info.scenario_id).expect("run scenario");
            assert!(res.sandbox_only);
            assert!(!res.steps.is_empty());
            assert!(res.quiz.correct_index < res.quiz.options.len());
            if info.scenario_id == "vpn_exfil" {
                assert!(!res.anon_traces.is_empty());
                assert!(!res.leak_incidents.is_empty());
                assert!(res.anon_traces.iter().any(|t| t.hops.iter().any(|h| h.is_opaque)));
            } else {
                assert!(!res.alerts.is_empty(), "scenario {} emitted no alerts", info.scenario_id);
            }
        }
        assert!(run_simulation_scenario("does_not_exist").is_err());
    }
}
