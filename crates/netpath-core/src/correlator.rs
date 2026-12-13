//! Interface-scoped 5-tuple flow correlator, TCP/DNS/TLS/HTTP state tracker,
//! and process attribution engine.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::decoder::DissectedFrame;
use crate::model::{
    Confidence, Direction, DnsEvent, FlowRecord, HttpRequest, L2DiscoveryEvent, PacketRecord,
    PrivacyMode, ProcessRecord, SocketSnapshot, TlsSession,
};
use crate::privacy::sanitize_http_path;

/// Default retention window (5 minutes in nanoseconds) for DNS answer -> flow correlation.
const DNS_CACHE_TTL_NS: i64 = 5 * 60 * 1_000_000_000;
/// Maximum cached DNS answer IP entries retained across all resolved IPs.
const DNS_CACHE_MAX_ENTRIES: usize = 4096;
/// Maximum in-flight pending DNS queries tracked for query->response latency.
const PENDING_DNS_MAX_ENTRIES: usize = 4096;
/// Maximum active/recent flow entries retained in RAM before idle/closed/LRU eviction.
const FLOW_CACHE_MAX_ENTRIES: usize = 16_384;
/// Idle timeout (10 minutes in nanoseconds) for flow eviction when flow cache is near capacity.
const FLOW_IDLE_TTL_NS: i64 = 10 * 60 * 1_000_000_000;
/// Maximum retention window (5 minutes in nanoseconds) for Sysmon NetworkConnect cache.
const SYSMON_CACHE_TTL_NS: i64 = 5 * 60 * 1_000_000_000;
/// Maximum cached Sysmon NetworkConnect events.
const SYSMON_CACHE_MAX_ENTRIES: usize = 4096;
/// Maximum pipelined pending HTTP requests tracked per flow for response status matching.
const MAX_PENDING_HTTP_PER_FLOW: usize = 32;

const TCP_FIN: u16 = 0x001;
const TCP_SYN: u16 = 0x002;
const TCP_RST: u16 = 0x004;
const TCP_ACK: u16 = 0x010;

/// Process-to-network connection event emitted by Windows Sysmon (Event ID 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysmonConnectInfo {
    /// Windows process ID reported by Sysmon.
    pub pid: u32,
    /// Executable image path reported by Sysmon, if available.
    pub image: Option<String>,
    /// Event timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Transport protocol label (e.g., `"TCP"`, `"UDP"`).
    pub protocol: String,
    /// Source IP address string.
    pub src_ip: String,
    /// Source port number.
    pub src_port: u16,
    /// Destination IP address string.
    pub dst_ip: String,
    /// Destination port number.
    pub dst_port: u16,
}

/// Correlated metadata bundle produced when ingesting a single dissected packet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedOutput {
    /// Dissected and attributed packet metadata record.
    pub packet: PacketRecord,
    /// Updated interface-scoped bidirectional flow record, if the packet belongs to an IP/transport flow.
    pub flow: Option<FlowRecord>,
    /// Extracted and correlated DNS query/response event, if DNS.
    pub dns_event: Option<DnsEvent>,
    /// Extracted TLS handshake session record, if TLS ClientHello/ServerHello.
    pub tls_session: Option<TlsSession>,
    /// Privacy-sanitized HTTP/1.x request record, if HTTP.
    pub http_request: Option<HttpRequest>,
    /// Passive LLDP/CDP switch/AP discovery event decoded from this frame, if any.
    #[serde(default)]
    pub l2_discovery: Option<L2DiscoveryEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Endpoint {
    ip: String,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowKey {
    interface_name: String,
    protocol: String,
    ep_a: Endpoint,
    ep_b: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SocketFiveTupleKey {
    protocol: String,
    local_ip: String,
    local_port: u16,
    remote_ip: String,
    remote_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ListenerKey {
    protocol: String,
    local_ip: String,
    local_port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SysmonTupleKey {
    protocol: String,
    ep_a: Endpoint,
    ep_b: Endpoint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PendingDnsKey {
    interface_name: String,
    ep_a: Endpoint,
    ep_b: Endpoint,
    tx_id: u16,
}

#[derive(Debug, Clone)]
struct PendingDnsEntry {
    seq_id: u64,
    timestamp_ns: i64,
    process_id: Option<u32>,
}

#[derive(Debug, Clone)]
struct DnsAnswerEntry {
    dns_id: String,
    timestamp_ns: i64,
    process_id: Option<u32>,
}

#[derive(Debug, Clone)]
struct SysmonEntry {
    seq_id: u64,
    pid: u32,
    image: Option<String>,
    timestamp_ns: i64,
}

#[derive(Debug, Clone)]
struct SocketEntry {
    pid: u32,
    process_name: Option<String>,
    exe_path: Option<String>,
    source: String,
}

#[derive(Debug, Clone)]
struct AttributionMatch {
    pid: u32,
    process_name: Option<String>,
    source: String,
    confidence: Confidence,
}

#[derive(Debug, Clone)]
struct PendingHttpReq {
    http_id: String,
    method: String,
    host: Option<String>,
    path: Option<String>,
}

struct FlowState {
    record: FlowRecord,
    init_ip_norm: String,
    init_port: u16,
    syn_ts_ns: Option<i64>,
    syn_from_init: Option<bool>,
    init_highest_next_seq: Option<u32>,
    resp_highest_next_seq: Option<u32>,
    fin_from_init: bool,
    fin_from_resp: bool,
    is_terminal: bool,
    last_activity_seq: u64,
    tls_client_hello_ts_ns: Option<i64>,
    pending_http: VecDeque<PendingHttpReq>,
}

/// Stateful per-session engine correlating dissected packets into interface-scoped flows,
/// TCP metrics, DNS/TLS/HTTP metadata, and OS process attributions.
pub struct FlowCorrelator {
    session_id: String,
    privacy_mode: PrivacyMode,
    flows: HashMap<FlowKey, FlowState>,
    flow_order: VecDeque<(FlowKey, u64)>,
    closed_flow_count: usize,
    processes_by_pid: HashMap<u32, ProcessRecord>,
    exact_sockets: HashMap<SocketFiveTupleKey, SocketEntry>,
    listener_sockets: HashMap<ListenerKey, SocketEntry>,
    sysmon_connects: HashMap<SysmonTupleKey, VecDeque<SysmonEntry>>,
    sysmon_order: VecDeque<(SysmonTupleKey, i64, u64)>,
    sysmon_count: usize,
    pending_dns_queries: HashMap<PendingDnsKey, PendingDnsEntry>,
    pending_dns_order: VecDeque<(PendingDnsKey, i64, u64)>,
    dns_answer_cache: HashMap<String, VecDeque<DnsAnswerEntry>>,
    dns_answer_order: VecDeque<(String, i64, String)>,
    dns_answer_count: usize,
    next_cache_seq: u64,
}

impl FlowCorrelator {
    /// Creates a new `FlowCorrelator` bound to `session_id` and enforcing `privacy_mode`.
    pub fn new(session_id: String, privacy_mode: PrivacyMode) -> Self {
        Self {
            session_id,
            privacy_mode,
            flows: HashMap::new(),
            flow_order: VecDeque::new(),
            closed_flow_count: 0,
            processes_by_pid: HashMap::new(),
            exact_sockets: HashMap::new(),
            listener_sockets: HashMap::new(),
            sysmon_connects: HashMap::new(),
            sysmon_order: VecDeque::new(),
            sysmon_count: 0,
            pending_dns_queries: HashMap::new(),
            pending_dns_order: VecDeque::new(),
            dns_answer_cache: HashMap::new(),
            dns_answer_order: VecDeque::new(),
            dns_answer_count: 0,
            next_cache_seq: 0,
        }
    }

    /// Replaces the current OS socket and process tables from the latest IP Helper snapshot.
    pub fn update_sockets(&mut self, sockets: &[SocketSnapshot], processes: &[ProcessRecord]) {
        self.processes_by_pid.clear();
        for proc_rec in processes {
            self.processes_by_pid.insert(proc_rec.pid, proc_rec.clone());
        }

        self.exact_sockets.clear();
        self.listener_sockets.clear();

        for sock in sockets {
            let Some(pid) = sock.pid else {
                continue;
            };
            let proto = sock.protocol.trim().to_ascii_uppercase();
            let local_ip = normalize_ip(&sock.local_ip);
            let entry = SocketEntry {
                pid,
                process_name: sock.process_name.clone(),
                exe_path: sock.exe_path.clone(),
                source: sock.source.clone(),
            };

            let is_listener = sock.remote_ip.is_none()
                || sock.remote_port.is_none()
                || sock.remote_port == Some(0)
                || sock
                    .state
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("LISTEN"))
                || sock.remote_ip.as_deref().is_some_and(is_unspecified_ip);

            if is_listener {
                self.listener_sockets.insert(
                    ListenerKey {
                        protocol: proto,
                        local_ip,
                        local_port: sock.local_port,
                    },
                    entry,
                );
            } else if let (Some(rip), Some(rport)) = (&sock.remote_ip, sock.remote_port) {
                self.exact_sockets.insert(
                    SocketFiveTupleKey {
                        protocol: proto,
                        local_ip,
                        local_port: sock.local_port,
                        remote_ip: normalize_ip(rip),
                        remote_port: rport,
                    },
                    entry,
                );
            }
        }
    }

    /// Records a Sysmon Event ID 3 (`NetworkConnect`) observation for 5-tuple attribution.
    pub fn ingest_sysmon_connect(&mut self, ev: SysmonConnectInfo) {
        self.prune_sysmon_cache(ev.timestamp_ns);

        let proto = ev.protocol.trim().to_ascii_uppercase();
        let src_ip = normalize_ip(&ev.src_ip);
        let dst_ip = normalize_ip(&ev.dst_ip);
        let (ep_a, ep_b) = canonical_endpoints(
            Endpoint {
                ip: src_ip,
                port: ev.src_port,
            },
            Endpoint {
                ip: dst_ip,
                port: ev.dst_port,
            },
        );
        let key = SysmonTupleKey {
            protocol: proto,
            ep_a,
            ep_b,
        };
        let seq_id = self.alloc_cache_seq();
        let entry = SysmonEntry {
            seq_id,
            pid: ev.pid,
            image: ev.image,
            timestamp_ns: ev.timestamp_ns,
        };

        self.sysmon_connects
            .entry(key.clone())
            .or_default()
            .push_back(entry);
        self.sysmon_order.push_back((key, ev.timestamp_ns, seq_id));
        self.sysmon_count += 1;
    }

    /// Ingests one dissected packet on `interface_name`, updating flow state and returning
    /// correlated packet, flow, DNS, TLS, and HTTP records.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_packet(
        &mut self,
        interface_name: &str,
        timestamp_ns: i64,
        orig_len: u32,
        captured_in_ram_len: u32,
        frame: &DissectedFrame,
        pcap_file: &str,
        pcap_packet_index: u32,
        stored_len: u32,
        source: &str,
    ) -> CorrelatedOutput {
        let mut flow_record: Option<FlowRecord> = None;
        let mut flow_key_opt: Option<FlowKey> = None;
        let mut is_tcp_retransmit = false;

        if let (Some(src_ip), Some(dst_ip)) = (&frame.src_ip, &frame.dst_ip) {
            if frame.l4_protocol != "ARP" {
                let norm_src = normalize_ip(src_ip);
                let norm_dst = normalize_ip(dst_ip);
                let src_port = frame.src_port.unwrap_or(0);
                let dst_port = frame.dst_port.unwrap_or(0);
                let (ep_a, ep_b) = canonical_endpoints(
                    Endpoint {
                        ip: norm_src.clone(),
                        port: src_port,
                    },
                    Endpoint {
                        ip: norm_dst.clone(),
                        port: dst_port,
                    },
                );
                let key = FlowKey {
                    interface_name: interface_name.to_string(),
                    protocol: frame.l4_protocol.clone(),
                    ep_a,
                    ep_b,
                };
                flow_key_opt = Some(key.clone());

                let attr = self.resolve_attribution(
                    &frame.l4_protocol,
                    frame.direction,
                    &norm_src,
                    src_port,
                    &norm_dst,
                    dst_port,
                    timestamp_ns,
                );

                let is_fresh_syn = frame.l4_protocol == "TCP"
                    && frame
                        .tcp_flags
                        .is_some_and(|flags| (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0);
                let should_reset_reused_flow = is_fresh_syn
                    && self
                        .flows
                        .get(&key)
                        .is_some_and(|existing| existing.is_terminal);

                if should_reset_reused_flow {
                    if let Some(removed) = self.flows.remove(&key) {
                        if removed.is_terminal {
                            self.closed_flow_count = self.closed_flow_count.saturating_sub(1);
                        }
                    }
                }

                let is_new = !self.flows.contains_key(&key);
                if is_new {
                    self.evict_flows_if_needed(timestamp_ns);
                    let mut record = FlowRecord::new_unattributed(
                        &self.session_id,
                        interface_name,
                        &frame.l4_protocol,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        timestamp_ns,
                    );
                    if let Some(m) = &attr {
                        apply_attribution(&mut record, m);
                    }
                    self.flows.insert(
                        key.clone(),
                        FlowState {
                            record,
                            init_ip_norm: norm_src.clone(),
                            init_port: src_port,
                            syn_ts_ns: None,
                            syn_from_init: None,
                            init_highest_next_seq: None,
                            resp_highest_next_seq: None,
                            fin_from_init: false,
                            fin_from_resp: false,
                            is_terminal: false,
                            last_activity_seq: 0,
                            tls_client_hello_ts_ns: None,
                            pending_http: VecDeque::new(),
                        },
                    );
                }

                // Link DNS answer IP cache (on creation or if DNS confidence can upgrade).
                let dst_ip_for_dns = self
                    .flows
                    .get(&key)
                    .map(|s| normalize_ip(&s.record.dst_ip))
                    .unwrap_or_else(|| norm_dst.clone());

                // Refresh attribution if newly available or upgraded (Unknown -> Verified/Exact, Verified -> Exact)
                if let Some(state) = self.flows.get_mut(&key) {
                    if let Some(m) = &attr {
                        if should_upgrade_attribution(
                            state.record.attribution_confidence,
                            m.confidence,
                        ) {
                            apply_attribution(&mut state.record, m);
                        }
                    }
                }

                let current_pid = self.flows.get(&key).and_then(|s| s.record.process_id);
                let current_dns_id = self
                    .flows
                    .get(&key)
                    .and_then(|s| s.record.dns_event_id.clone());
                let current_dns_conf = self.flows.get(&key).and_then(|s| s.record.dns_confidence);

                if current_dns_id.is_none() {
                    if let Some((dns_id, dns_conf)) =
                        self.lookup_dns_answer(&dst_ip_for_dns, current_pid, timestamp_ns)
                    {
                        if let Some(state) = self.flows.get_mut(&key) {
                            state.record.dns_event_id = Some(dns_id);
                            state.record.dns_confidence = Some(dns_conf);
                        }
                    }
                } else if current_dns_conf == Some(Confidence::Estimated) && current_pid.is_some() {
                    if let Some((dns_id, dns_conf)) =
                        self.lookup_dns_answer(&dst_ip_for_dns, current_pid, timestamp_ns)
                    {
                        if dns_conf == Confidence::Verified {
                            if let Some(state) = self.flows.get_mut(&key) {
                                state.record.dns_event_id = Some(dns_id);
                                state.record.dns_confidence = Some(Confidence::Verified);
                            }
                        }
                    }
                }

                let activity_seq = self.alloc_cache_seq();
                let mut became_terminal = false;
                if let Some(state) = self.flows.get_mut(&key) {
                    state.last_activity_seq = activity_seq;
                    state.record.start_ns = state.record.start_ns.min(timestamp_ns);
                    state.record.end_ns = state.record.end_ns.max(timestamp_ns);
                    state.record.packet_count += 1;

                    let is_from_init =
                        norm_src == state.init_ip_norm && src_port == state.init_port;
                    if is_from_init {
                        state.record.bytes_tx += orig_len as u64;
                    } else {
                        state.record.bytes_rx += orig_len as u64;
                    }

                    if frame.l4_protocol == "TCP" {
                        let was_terminal = state.is_terminal;
                        is_tcp_retransmit = update_tcp_state_and_metrics(
                            state,
                            frame,
                            orig_len,
                            timestamp_ns,
                            is_from_init,
                        );
                        let now_terminal =
                            matches!(state.record.tcp_state.as_deref(), Some("CLOSED" | "RESET"));
                        state.is_terminal = now_terminal;
                        became_terminal = !was_terminal && now_terminal;
                    }

                    if let Some(tls) = &frame.tls {
                        if let Some(sni) = &tls.sni {
                            state.record.tls_sni = Some(sni.clone());
                        }
                    }

                    flow_record = Some(state.record.clone());
                }
                if became_terminal {
                    self.closed_flow_count += 1;
                }
                self.flow_order.push_back((key, activity_seq));
                if self.flow_order.len() > FLOW_CACHE_MAX_ENTRIES * 2 {
                    self.compact_flow_order();
                }
            }
        }

        let dns_event = self.correlate_dns(
            interface_name,
            timestamp_ns,
            frame,
            flow_record.as_ref(),
            source,
        );

        let (tls_session, http_request) = if let Some(key) = &flow_key_opt {
            if let Some(state) = self.flows.get_mut(key) {
                let tls_sess = build_tls_session(state, frame, timestamp_ns, source);
                let http_req = if is_tcp_retransmit {
                    None
                } else {
                    build_http_request(state, frame, timestamp_ns, source, self.privacy_mode)
                };
                (tls_sess, http_req)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let packet_id = Uuid::new_v4().to_string();
        let l2_discovery = frame.l2_discovery.as_ref().map(|parsed| L2DiscoveryEvent {
            event_id: Uuid::new_v4().to_string(),
            session_id: self.session_id.clone(),
            packet_id: packet_id.clone(),
            interface_name: interface_name.to_string(),
            protocol: parsed.protocol,
            src_mac: frame
                .src_mac
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
            chassis_id: parsed.chassis_id.clone(),
            system_name: parsed.system_name.clone(),
            system_description: parsed.system_description.clone(),
            port_id: parsed.port_id.clone(),
            port_description: parsed.port_description.clone(),
            management_ip: parsed.management_ip.clone(),
            native_vlan: parsed.native_vlan,
            capabilities: parsed.capabilities.clone(),
            observed_at_ns: timestamp_ns,
            confidence: Confidence::Verified,
        });

        let confidence = if let Some(f) = flow_record.as_ref() {
            f.attribution_confidence
        } else if l2_discovery.is_some() {
            Confidence::Verified
        } else {
            Confidence::Unknown
        };

        let packet = PacketRecord {
            packet_id,
            session_id: self.session_id.clone(),
            flow_id: flow_record.as_ref().map(|f| f.flow_id.clone()),
            pcap_file: pcap_file.to_string(),
            pcap_packet_index,
            raw_evicted: false,
            timestamp_ns,
            interface_name: interface_name.to_string(),
            direction: frame.direction,
            src_mac: frame.src_mac.clone(),
            dst_mac: frame.dst_mac.clone(),
            src_ip: frame.src_ip.clone(),
            dst_ip: frame.dst_ip.clone(),
            src_port: frame.src_port,
            dst_port: frame.dst_port,
            l4_protocol: frame.l4_protocol.clone(),
            app_protocol: frame.app_protocol.clone(),
            orig_len,
            captured_in_ram_len,
            stored_len,
            tcp_flags: frame.tcp_flags,
            seq_num: frame.seq_num,
            ack_num: frame.ack_num,
            payload_sha256: frame.payload_sha256.clone(),
            summary: frame.summary.clone(),
            source: source.to_string(),
            confidence,
        };

        CorrelatedOutput {
            packet,
            flow: flow_record,
            dns_event,
            tls_session,
            http_request,
            l2_discovery,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_attribution(
        &self,
        protocol: &str,
        direction: Direction,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        timestamp_ns: i64,
    ) -> Option<AttributionMatch> {
        let proto = protocol.trim().to_ascii_uppercase();

        // 1. Exact 5-tuple lookup in IP Helper socket snapshot
        let fwd_key = SocketFiveTupleKey {
            protocol: proto.clone(),
            local_ip: src_ip.to_string(),
            local_port: src_port,
            remote_ip: dst_ip.to_string(),
            remote_port: dst_port,
        };
        let rev_key = SocketFiveTupleKey {
            protocol: proto.clone(),
            local_ip: dst_ip.to_string(),
            local_port: dst_port,
            remote_ip: src_ip.to_string(),
            remote_port: src_port,
        };
        if let Some(sock) = self
            .exact_sockets
            .get(&fwd_key)
            .or_else(|| self.exact_sockets.get(&rev_key))
        {
            return Some(AttributionMatch {
                pid: sock.pid,
                process_name: self.resolve_process_name(
                    sock.pid,
                    sock.process_name.as_deref(),
                    sock.exe_path.as_deref(),
                ),
                source: sock.source.clone(),
                confidence: Confidence::Exact,
            });
        }

        // 2. Exact 5-tuple lookup in Sysmon NetworkConnect observations
        let (ep_a, ep_b) = canonical_endpoints(
            Endpoint {
                ip: src_ip.to_string(),
                port: src_port,
            },
            Endpoint {
                ip: dst_ip.to_string(),
                port: dst_port,
            },
        );
        let sys_key = SysmonTupleKey {
            protocol: proto.clone(),
            ep_a,
            ep_b,
        };
        if let Some(entries) = self.sysmon_connects.get(&sys_key) {
            let best = entries
                .iter()
                .filter(|e| (timestamp_ns - e.timestamp_ns).abs() <= SYSMON_CACHE_TTL_NS)
                .min_by_key(|e| (timestamp_ns - e.timestamp_ns).abs());
            if let Some(ev) = best {
                return Some(AttributionMatch {
                    pid: ev.pid,
                    process_name: self.resolve_process_name(ev.pid, None, ev.image.as_deref()),
                    source: "sysmon".to_string(),
                    confidence: Confidence::Exact,
                });
            }
        }

        // 3. Listener / local-bound socket fallback (direction-gated)
        let mut listener_candidates: Vec<ListenerKey> = Vec::with_capacity(4);
        match direction {
            Direction::Egress => {
                listener_candidates.push(ListenerKey {
                    protocol: proto.clone(),
                    local_ip: src_ip.to_string(),
                    local_port: src_port,
                });
                listener_candidates.push(ListenerKey {
                    protocol: proto,
                    local_ip: wildcard_ip_for(src_ip).to_string(),
                    local_port: src_port,
                });
            }
            Direction::Ingress => {
                listener_candidates.push(ListenerKey {
                    protocol: proto.clone(),
                    local_ip: dst_ip.to_string(),
                    local_port: dst_port,
                });
                listener_candidates.push(ListenerKey {
                    protocol: proto,
                    local_ip: wildcard_ip_for(dst_ip).to_string(),
                    local_port: dst_port,
                });
            }
            Direction::Loopback => {
                listener_candidates.push(ListenerKey {
                    protocol: proto.clone(),
                    local_ip: src_ip.to_string(),
                    local_port: src_port,
                });
                listener_candidates.push(ListenerKey {
                    protocol: proto.clone(),
                    local_ip: dst_ip.to_string(),
                    local_port: dst_port,
                });
                listener_candidates.push(ListenerKey {
                    protocol: proto.clone(),
                    local_ip: wildcard_ip_for(src_ip).to_string(),
                    local_port: src_port,
                });
                listener_candidates.push(ListenerKey {
                    protocol: proto,
                    local_ip: wildcard_ip_for(dst_ip).to_string(),
                    local_port: dst_port,
                });
            }
            Direction::Unknown => {
                // Do not match wildcard (0.0.0.0 / ::) listeners when packet direction is unknown.
                if !is_unspecified_ip(src_ip) {
                    listener_candidates.push(ListenerKey {
                        protocol: proto.clone(),
                        local_ip: src_ip.to_string(),
                        local_port: src_port,
                    });
                }
                if !is_unspecified_ip(dst_ip) {
                    listener_candidates.push(ListenerKey {
                        protocol: proto,
                        local_ip: dst_ip.to_string(),
                        local_port: dst_port,
                    });
                }
            }
        }

        for lkey in &listener_candidates {
            if let Some(sock) = self.listener_sockets.get(lkey) {
                return Some(AttributionMatch {
                    pid: sock.pid,
                    process_name: self.resolve_process_name(
                        sock.pid,
                        sock.process_name.as_deref(),
                        sock.exe_path.as_deref(),
                    ),
                    source: sock.source.clone(),
                    confidence: Confidence::Verified,
                });
            }
        }

        None
    }

    fn resolve_process_name(
        &self,
        pid: u32,
        preferred_name: Option<&str>,
        preferred_exe: Option<&str>,
    ) -> Option<String> {
        if let Some(name) = preferred_name {
            if !name.trim().is_empty() {
                return Some(name.to_string());
            }
        }
        if let Some(proc_rec) = self.processes_by_pid.get(&pid) {
            if let Some(name) = &proc_rec.name {
                if !name.trim().is_empty() {
                    return Some(name.clone());
                }
            }
            if let Some(exe) = &proc_rec.exe_path {
                if let Some(base) = exe_basename(exe) {
                    return Some(base);
                }
            }
        }
        preferred_exe.and_then(exe_basename)
    }

    fn correlate_dns(
        &mut self,
        interface_name: &str,
        timestamp_ns: i64,
        frame: &DissectedFrame,
        flow: Option<&FlowRecord>,
        source: &str,
    ) -> Option<DnsEvent> {
        let dns = frame.dns.as_ref()?;
        let flow_pid = flow.and_then(|f| f.process_id);
        let flow_id = flow.map(|f| f.flow_id.clone());

        let pending_key = match (&frame.src_ip, &frame.dst_ip) {
            (Some(sip), Some(dip)) => {
                let (ep_a, ep_b) = canonical_endpoints(
                    Endpoint {
                        ip: normalize_ip(sip),
                        port: frame.src_port.unwrap_or(0),
                    },
                    Endpoint {
                        ip: normalize_ip(dip),
                        port: frame.dst_port.unwrap_or(0),
                    },
                );
                Some(PendingDnsKey {
                    interface_name: interface_name.to_string(),
                    ep_a,
                    ep_b,
                    tx_id: dns.transaction_id,
                })
            }
            _ => None,
        };

        if !dns.is_response {
            if let Some(key) = pending_key {
                self.insert_pending_dns_query(key, timestamp_ns, flow_pid);
            }
            return Some(DnsEvent {
                dns_id: Uuid::new_v4().to_string(),
                session_id: self.session_id.clone(),
                flow_id,
                timestamp_ns,
                query_name: dns.query_name.clone(),
                query_type: dns.query_type.clone(),
                rcode: None,
                answers: Vec::new(),
                latency_ms: None,
                process_id: flow_pid,
                source: source.to_string(),
                confidence: Confidence::Exact,
            });
        }

        let mut latency_ms = None;
        let mut query_pid = None;
        if let Some(key) = &pending_key {
            if let Some(pending) = self.pending_dns_queries.remove(key) {
                query_pid = pending.process_id;
                if timestamp_ns >= pending.timestamp_ns {
                    latency_ms = Some((timestamp_ns - pending.timestamp_ns) as f64 / 1_000_000.0);
                }
            }
        }

        let effective_pid = flow_pid.or(query_pid);
        let dns_id = Uuid::new_v4().to_string();

        for ans in &dns.answers {
            if let Ok(ip) = ans.trim().parse::<IpAddr>() {
                self.insert_dns_answer(
                    ip.to_string(),
                    DnsAnswerEntry {
                        dns_id: dns_id.clone(),
                        timestamp_ns,
                        process_id: effective_pid,
                    },
                );
            }
        }

        Some(DnsEvent {
            dns_id,
            session_id: self.session_id.clone(),
            flow_id,
            timestamp_ns,
            query_name: dns.query_name.clone(),
            query_type: dns.query_type.clone(),
            rcode: dns.rcode,
            answers: dns.answers.clone(),
            latency_ms,
            process_id: effective_pid,
            source: source.to_string(),
            confidence: Confidence::Exact,
        })
    }

    fn alloc_cache_seq(&mut self) -> u64 {
        self.next_cache_seq += 1;
        self.next_cache_seq
    }

    fn evict_flows_if_needed(&mut self, now_ns: i64) {
        if self.flows.len() >= (FLOW_CACHE_MAX_ENTRIES * 3) / 4 {
            while let Some((front_key, front_seq)) = self.flow_order.front() {
                let is_tombstone = self
                    .flows
                    .get(front_key)
                    .is_none_or(|s| s.last_activity_seq != *front_seq);
                if is_tombstone {
                    self.flow_order.pop_front();
                    continue;
                }
                let should_evict_idle_or_closed = self.flows.get(front_key).is_some_and(|s| {
                    s.is_terminal
                        || (now_ns >= s.record.end_ns
                            && now_ns.saturating_sub(s.record.end_ns) > FLOW_IDLE_TTL_NS)
                });
                if !should_evict_idle_or_closed {
                    break;
                }
                let fk = front_key.clone();
                self.flow_order.pop_front();
                if let Some(removed) = self.flows.remove(&fk) {
                    if removed.is_terminal {
                        self.closed_flow_count = self.closed_flow_count.saturating_sub(1);
                    }
                }
            }
        }

        if self.flows.len() < FLOW_CACHE_MAX_ENTRIES {
            return;
        }

        if self.closed_flow_count > 0 {
            self.flows.retain(|_, state| {
                let idle_expired = now_ns >= state.record.end_ns
                    && now_ns.saturating_sub(state.record.end_ns) > FLOW_IDLE_TTL_NS;
                !state.is_terminal && !idle_expired
            });
            self.closed_flow_count = 0;
            self.compact_flow_order();
        }

        while self.flows.len() >= FLOW_CACHE_MAX_ENTRIES {
            let Some((front_key, front_seq)) = self.flow_order.pop_front() else {
                break;
            };
            if self
                .flows
                .get(&front_key)
                .is_some_and(|s| s.last_activity_seq == front_seq)
            {
                if let Some(removed) = self.flows.remove(&front_key) {
                    if removed.is_terminal {
                        self.closed_flow_count = self.closed_flow_count.saturating_sub(1);
                    }
                }
            }
        }
    }

    fn compact_flow_order(&mut self) {
        let flows = &self.flows;
        self.flow_order
            .retain(|(k, seq)| flows.get(k).is_some_and(|s| s.last_activity_seq == *seq));
    }

    fn insert_pending_dns_query(
        &mut self,
        key: PendingDnsKey,
        timestamp_ns: i64,
        process_id: Option<u32>,
    ) {
        if self.pending_dns_order.len() >= PENDING_DNS_MAX_ENTRIES * 2 {
            let queries = &self.pending_dns_queries;
            self.pending_dns_order.retain(|(k, ts, seq)| {
                queries.get(k).is_some_and(|e| e.seq_id == *seq)
                    && !(timestamp_ns >= *ts && timestamp_ns.saturating_sub(*ts) > DNS_CACHE_TTL_NS)
            });
        }

        while let Some((front_key, front_ts, front_seq)) = self.pending_dns_order.front() {
            let is_tombstone = self
                .pending_dns_queries
                .get(front_key)
                .is_none_or(|e| e.seq_id != *front_seq);
            let expired = timestamp_ns >= *front_ts
                && timestamp_ns.saturating_sub(*front_ts) > DNS_CACHE_TTL_NS;
            let map_overflow = self.pending_dns_queries.len() >= PENDING_DNS_MAX_ENTRIES;
            let queue_overflow = self.pending_dns_order.len() >= PENDING_DNS_MAX_ENTRIES * 2;
            if !is_tombstone && !expired && !map_overflow && !queue_overflow {
                break;
            }
            let fk = front_key.clone();
            let fseq = *front_seq;
            self.pending_dns_order.pop_front();
            if let Some(existing) = self.pending_dns_queries.get(&fk) {
                if existing.seq_id == fseq {
                    self.pending_dns_queries.remove(&fk);
                }
            }
        }

        let seq_id = self.alloc_cache_seq();
        self.pending_dns_queries.insert(
            key.clone(),
            PendingDnsEntry {
                seq_id,
                timestamp_ns,
                process_id,
            },
        );
        self.pending_dns_order
            .push_back((key, timestamp_ns, seq_id));
    }

    fn insert_dns_answer(&mut self, ip: String, entry: DnsAnswerEntry) {
        let now_ns = entry.timestamp_ns;
        self.prune_dns_answer_cache(now_ns, DNS_CACHE_MAX_ENTRIES.saturating_sub(1));

        self.dns_answer_cache
            .entry(ip.clone())
            .or_default()
            .push_back(entry.clone());
        self.dns_answer_order.push_back((ip, now_ns, entry.dns_id));
        self.dns_answer_count += 1;
    }

    fn lookup_dns_answer(
        &mut self,
        ip: &str,
        flow_pid: Option<u32>,
        now_ns: i64,
    ) -> Option<(String, Confidence)> {
        self.prune_dns_answer_cache(now_ns, DNS_CACHE_MAX_ENTRIES);

        let entries = self.dns_answer_cache.get(ip)?;
        if let Some(pid) = flow_pid {
            if let Some(exact) = entries.iter().rev().find(|e| {
                e.timestamp_ns <= now_ns
                    && now_ns.saturating_sub(e.timestamp_ns) <= DNS_CACHE_TTL_NS
                    && e.process_id == Some(pid)
            }) {
                return Some((exact.dns_id.clone(), Confidence::Verified));
            }
        }

        let fallback = entries.iter().rev().find(|e| {
            e.timestamp_ns <= now_ns && now_ns.saturating_sub(e.timestamp_ns) <= DNS_CACHE_TTL_NS
        })?;
        Some((fallback.dns_id.clone(), Confidence::Estimated))
    }

    fn prune_dns_answer_cache(&mut self, now_ns: i64, max_keep: usize) {
        while let Some((front_ip, front_ts, front_id)) = self.dns_answer_order.front() {
            let expired =
                now_ns >= *front_ts && now_ns.saturating_sub(*front_ts) > DNS_CACHE_TTL_NS;
            let overflow = self.dns_answer_count > max_keep;
            if !expired && !overflow {
                break;
            }
            let ip = front_ip.clone();
            let ts = *front_ts;
            let id = front_id.clone();
            self.dns_answer_order.pop_front();
            if let Some(queue) = self.dns_answer_cache.get_mut(&ip) {
                if let Some(pos) = queue
                    .iter()
                    .position(|e| e.dns_id == id && e.timestamp_ns == ts)
                {
                    queue.remove(pos);
                    self.dns_answer_count = self.dns_answer_count.saturating_sub(1);
                }
                if queue.is_empty() {
                    self.dns_answer_cache.remove(&ip);
                }
            }
        }
    }

    fn prune_sysmon_cache(&mut self, now_ns: i64) {
        while let Some((front_key, front_ts, front_seq)) = self.sysmon_order.front() {
            let expired =
                now_ns >= *front_ts && now_ns.saturating_sub(*front_ts) > SYSMON_CACHE_TTL_NS;
            let overflow = self.sysmon_count >= SYSMON_CACHE_MAX_ENTRIES;
            if !expired && !overflow {
                break;
            }
            let key = front_key.clone();
            let fseq = *front_seq;
            self.sysmon_order.pop_front();
            if let Some(queue) = self.sysmon_connects.get_mut(&key) {
                if let Some(pos) = queue.iter().position(|e| e.seq_id == fseq) {
                    queue.remove(pos);
                    self.sysmon_count = self.sysmon_count.saturating_sub(1);
                }
                if queue.is_empty() {
                    self.sysmon_connects.remove(&key);
                }
            }
        }
    }
}

fn update_tcp_state_and_metrics(
    state: &mut FlowState,
    frame: &DissectedFrame,
    orig_len: u32,
    timestamp_ns: i64,
    is_from_init: bool,
) -> bool {
    let Some(flags) = frame.tcp_flags else {
        return false;
    };

    let is_syn = (flags & TCP_SYN) != 0;
    let is_ack = (flags & TCP_ACK) != 0;
    let is_fin = (flags & TCP_FIN) != 0;
    let is_rst = (flags & TCP_RST) != 0;
    let mut is_retransmit = false;

    // 1. Handshake RTT: first SYN -> first opposite-direction SYN-ACK
    if is_syn && !is_ack {
        if state.syn_ts_ns.is_none() {
            state.syn_ts_ns = Some(timestamp_ns);
            state.syn_from_init = Some(is_from_init);
        }
    } else if is_syn && is_ack && state.record.handshake_rtt_ms.is_none() {
        if let (Some(syn_ts), Some(syn_from_init)) = (state.syn_ts_ns, state.syn_from_init) {
            if is_from_init != syn_from_init && timestamp_ns >= syn_ts {
                state.record.handshake_rtt_ms = Some((timestamp_ns - syn_ts) as f64 / 1_000_000.0);
            }
        }
    }

    // 2. Per-direction TCP sequence retransmit detection (excluding RST and 0-seq-len pure ACKs)
    if !is_rst {
        if let Some(seq) = frame.seq_num {
            let payload_len = estimate_tcp_payload_len(frame, orig_len) as u32;
            let seq_len = payload_len
                .saturating_add(u32::from(is_syn))
                .saturating_add(u32::from(is_fin));

            if seq_len > 0 {
                let end_seq = seq.wrapping_add(seq_len);
                let highest_slot = if is_from_init {
                    &mut state.init_highest_next_seq
                } else {
                    &mut state.resp_highest_next_seq
                };

                match *highest_slot {
                    None => *highest_slot = Some(end_seq),
                    Some(highest_next) => {
                        if seq_lt(seq, highest_next) {
                            state.record.retransmits += 1;
                            is_retransmit = true;
                        }
                        if seq_lt(highest_next, end_seq) {
                            *highest_slot = Some(end_seq);
                        }
                    }
                }
            }
        }
    }

    // 3. TCP state transitions
    if is_rst {
        state.record.tcp_state = Some("RESET".to_string());
        return is_retransmit;
    }

    if is_syn && !is_ack {
        if matches!(
            state.record.tcp_state.as_deref(),
            None | Some("SYN_SENT" | "CLOSED" | "RESET")
        ) {
            state.record.tcp_state = Some("SYN_SENT".to_string());
        }
        return is_retransmit;
    }

    if is_syn && is_ack {
        if matches!(
            state.record.tcp_state.as_deref(),
            None | Some("SYN_SENT" | "SYN_RECEIVED")
        ) {
            state.record.tcp_state = Some("SYN_RECEIVED".to_string());
        }
        return is_retransmit;
    }

    if is_fin {
        if is_from_init {
            state.fin_from_init = true;
        } else {
            state.fin_from_resp = true;
        }
        if !matches!(state.record.tcp_state.as_deref(), Some("RESET" | "CLOSED")) {
            state.record.tcp_state = Some("FIN_WAIT".to_string());
        }
        return is_retransmit;
    }

    if is_ack {
        if state.fin_from_init && state.fin_from_resp {
            state.record.tcp_state = Some("CLOSED".to_string());
        } else if matches!(
            state.record.tcp_state.as_deref(),
            None | Some("SYN_SENT" | "SYN_RECEIVED")
        ) {
            state.record.tcp_state = Some("ESTABLISHED".to_string());
        }
    }

    is_retransmit
}

fn build_tls_session(
    state: &mut FlowState,
    frame: &DissectedFrame,
    timestamp_ns: i64,
    source: &str,
) -> Option<TlsSession> {
    let tls = frame.tls.as_ref()?;
    let handshake_ms = match tls.handshake_type.as_str() {
        "ClientHello" => {
            if state.tls_client_hello_ts_ns.is_none() {
                state.tls_client_hello_ts_ns = Some(timestamp_ns);
            }
            None
        }
        "ServerHello" => state
            .tls_client_hello_ts_ns
            .filter(|&ch_ts| timestamp_ns >= ch_ts)
            .map(|ch_ts| (timestamp_ns - ch_ts) as f64 / 1_000_000.0),
        _ => None,
    };

    Some(TlsSession {
        tls_id: Uuid::new_v4().to_string(),
        flow_id: state.record.flow_id.clone(),
        timestamp_ns,
        sni: tls.sni.clone().or_else(|| state.record.tls_sni.clone()),
        tls_version: tls.tls_version.clone(),
        cipher_suite: tls.cipher_suite.clone(),
        alpn: tls.alpn.clone(),
        handshake_ms,
        source: source.to_string(),
        confidence: Confidence::Exact,
    })
}

fn build_http_request(
    state: &mut FlowState,
    frame: &DissectedFrame,
    timestamp_ns: i64,
    source: &str,
    privacy_mode: PrivacyMode,
) -> Option<HttpRequest> {
    let http = frame.http.as_ref()?;
    if !http.is_response {
        let http_id = Uuid::new_v4().to_string();
        let method = http.method.clone().unwrap_or_else(|| "UNKNOWN".to_string());
        let path = sanitize_http_path(http.path.clone(), privacy_mode);

        if state.pending_http.len() >= MAX_PENDING_HTTP_PER_FLOW {
            state.pending_http.pop_front();
        }
        state.pending_http.push_back(PendingHttpReq {
            http_id: http_id.clone(),
            method: method.clone(),
            host: http.host.clone(),
            path: path.clone(),
        });

        Some(HttpRequest {
            http_id,
            flow_id: state.record.flow_id.clone(),
            timestamp_ns,
            method,
            host: http.host.clone(),
            path,
            status_code: None,
            source: source.to_string(),
            confidence: Confidence::Exact,
        })
    } else {
        if http
            .status_code
            .is_some_and(|code| (100..200).contains(&code))
        {
            return None;
        }
        let req = state.pending_http.pop_front()?;
        Some(HttpRequest {
            http_id: req.http_id,
            flow_id: state.record.flow_id.clone(),
            timestamp_ns,
            method: req.method,
            host: req.host,
            path: req.path,
            status_code: http.status_code,
            source: source.to_string(),
            confidence: Confidence::Exact,
        })
    }
}

fn estimate_tcp_payload_len(frame: &DissectedFrame, orig_len: u32) -> usize {
    if let Some(len) = frame.wire_payload_len {
        return len;
    }

    if frame.payload_sha256.is_some() || (orig_len as usize) > frame.l4_end_offset {
        (orig_len as usize).saturating_sub(frame.l4_end_offset)
    } else {
        0
    }
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn canonical_endpoints(a: Endpoint, b: Endpoint) -> (Endpoint, Endpoint) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

fn normalize_ip(ip: &str) -> String {
    let trimmed = ip.trim();
    let without_zone = trimmed.split('%').next().unwrap_or(trimmed);
    without_zone
        .parse::<IpAddr>()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| trimmed.to_ascii_lowercase())
}

fn is_unspecified_ip(ip: &str) -> bool {
    ip.trim()
        .parse::<IpAddr>()
        .is_ok_and(|addr| addr.is_unspecified())
}

fn wildcard_ip_for(ip: &str) -> &'static str {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => "::",
        _ => "0.0.0.0",
    }
}

fn exe_basename(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    if base.is_empty() {
        None
    } else {
        Some(base.to_string())
    }
}

fn apply_attribution(flow: &mut FlowRecord, m: &AttributionMatch) {
    flow.process_id = Some(m.pid);
    flow.process_name = m.process_name.clone();
    flow.attribution_source = Some(m.source.clone());
    flow.attribution_confidence = m.confidence;
}

fn should_upgrade_attribution(current: Confidence, next: Confidence) -> bool {
    confidence_rank(next) > confidence_rank(current)
}

fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Unknown => 0,
        Confidence::Estimated => 1,
        Confidence::Verified => 2,
        Confidence::Exact => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::dissect_frame;
    use crate::model::{Confidence, LinkType, PrivacyMode, ProcessRecord, SocketSnapshot};
    use etherparse::PacketBuilder;

    #[allow(clippy::too_many_arguments)]
    fn build_tcp_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: Option<u32>,
        syn: bool,
        fin: bool,
        rst: bool,
        psh: bool,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut step = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4(src_ip, dst_ip, 64)
        .tcp(src_port, dst_port, seq, 65535);
        if syn {
            step = step.syn();
        }
        if fin {
            step = step.fin();
        }
        if rst {
            step = step.rst();
        }
        if psh {
            step = step.psh();
        }
        if let Some(ack_num) = ack {
            step = step.ack(ack_num);
        }
        let mut buf = Vec::with_capacity(step.size(payload.len()));
        step.write(&mut buf, payload).unwrap();
        buf
    }

    fn build_udp_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let step = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4(src_ip, dst_ip, 64)
        .udp(src_port, dst_port);
        let mut buf = Vec::with_capacity(step.size(payload.len()));
        step.write(&mut buf, payload).unwrap();
        buf
    }

    fn encode_dns_labels(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn build_dns_query_bytes(tx_id: u16, qname: &str) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&tx_id.to_be_bytes());
        msg.extend_from_slice(&0x0100u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&encode_dns_labels(qname));
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg
    }

    fn build_dns_response_a_bytes(tx_id: u16, qname: &str, answer_ip: [u8; 4]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&tx_id.to_be_bytes());
        msg.extend_from_slice(&0x8180u16.to_be_bytes()); // response, NOERROR
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&encode_dns_labels(qname));
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&[0xc0, 0x0c]); // pointer to qname
        msg.extend_from_slice(&1u16.to_be_bytes()); // A
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg.extend_from_slice(&60u32.to_be_bytes()); // TTL
        msg.extend_from_slice(&4u16.to_be_bytes()); // rdlen
        msg.extend_from_slice(&answer_ip);
        msg
    }

    #[test]
    fn same_five_tuple_on_two_interfaces_produces_distinct_flows() {
        let mut correlator = FlowCorrelator::new("sess-1".to_string(), PrivacyMode::MetadataFirst);

        let syn_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [198, 51, 100, 1],
            50000,
            443,
            1000,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_frame = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);

        let out_wifi = correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            syn_raw.len() as u32,
            syn_raw.len() as u32,
            &syn_frame,
            "seg_0001.pcapng",
            1,
            syn_frame.l4_end_offset as u32,
            "npcap",
        );
        let out_tailscale = correlator.ingest_packet(
            "Tailscale",
            1_001_000,
            syn_raw.len() as u32,
            syn_raw.len() as u32,
            &syn_frame,
            "seg_0001.pcapng",
            2,
            syn_frame.l4_end_offset as u32,
            "npcap",
        );

        assert!(!out_wifi.packet.raw_evicted);
        assert_eq!(out_wifi.packet.captured_in_ram_len, syn_raw.len() as u32);
        assert_eq!(
            out_tailscale.packet.captured_in_ram_len,
            syn_raw.len() as u32
        );

        let flow_wifi = out_wifi.flow.expect("expected Wi-Fi flow");
        let flow_tailscale = out_tailscale.flow.expect("expected Tailscale flow");

        assert_ne!(flow_wifi.flow_id, flow_tailscale.flow_id);
        assert_eq!(flow_wifi.interface_name, "Wi-Fi");
        assert_eq!(flow_tailscale.interface_name, "Tailscale");
        assert_eq!(flow_wifi.packet_count, 1);
        assert_eq!(flow_tailscale.packet_count, 1);

        // Reverse packet on Wi-Fi merges only with Wi-Fi flow
        let syn_ack_raw = build_tcp_frame(
            [198, 51, 100, 1],
            [10, 0, 0, 2],
            443,
            50000,
            2000,
            Some(1001),
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_ack_frame = dissect_frame(LinkType::Ethernet, &syn_ack_raw, &[], &[]);
        let out_wifi_reply = correlator.ingest_packet(
            "Wi-Fi",
            2_000_000,
            syn_ack_raw.len() as u32,
            syn_ack_raw.len() as u32,
            &syn_ack_frame,
            "seg_0001.pcapng",
            3,
            syn_ack_frame.l4_end_offset as u32,
            "npcap",
        );
        let updated_wifi = out_wifi_reply.flow.expect("expected updated Wi-Fi flow");
        assert_eq!(updated_wifi.flow_id, flow_wifi.flow_id);
        assert_eq!(updated_wifi.packet_count, 2);
        assert_eq!(updated_wifi.bytes_tx, syn_raw.len() as u64);
        assert_eq!(updated_wifi.bytes_rx, syn_ack_raw.len() as u64);
        assert_eq!(updated_wifi.src_ip, "10.0.0.2");
        assert_eq!(updated_wifi.dst_ip, "198.51.100.1");
    }

    #[test]
    fn syn_and_syn_ack_compute_handshake_rtt_and_retransmits() {
        let mut correlator = FlowCorrelator::new("sess-2".to_string(), PrivacyMode::MetadataFirst);

        // 1. Padded 60-byte SYN at t = 10_000_000 ns
        let mut syn_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            1000,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        syn_raw.resize(60, 0x00);
        let syn_frame = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);
        let out1 = correlator.ingest_packet(
            "Wi-Fi",
            10_000_000,
            60,
            60,
            &syn_frame,
            "seg.pcapng",
            1,
            54,
            "npcap",
        );
        let f1 = out1.flow.unwrap();
        assert_eq!(f1.tcp_state.as_deref(), Some("SYN_SENT"));
        assert_eq!(f1.handshake_rtt_ms, None);
        assert_eq!(f1.retransmits, 0);

        // 2. SYN-ACK at t = 35_000_000 ns (delta = 25.0 ms)
        let syn_ack_raw = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            9000,
            Some(1001),
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_ack_frame = dissect_frame(LinkType::Ethernet, &syn_ack_raw, &[], &[]);
        let out2 = correlator.ingest_packet(
            "Wi-Fi",
            35_000_000,
            syn_ack_raw.len() as u32,
            syn_ack_raw.len() as u32,
            &syn_ack_frame,
            "seg.pcapng",
            2,
            54,
            "npcap",
        );
        let f2 = out2.flow.unwrap();
        assert_eq!(f2.tcp_state.as_deref(), Some("SYN_RECEIVED"));
        assert_eq!(f2.handshake_rtt_ms, Some(25.0));
        assert_eq!(f2.retransmits, 0);

        // 3. Pure 0-payload ACK (seq = 1001) -> ESTABLISHED, NOT a retransmit
        let ack_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            1001,
            Some(9001),
            false,
            false,
            false,
            false,
            &[],
        );
        let ack_frame = dissect_frame(LinkType::Ethernet, &ack_raw, &[], &[]);
        let out3 = correlator.ingest_packet(
            "Wi-Fi",
            36_000_000,
            ack_raw.len() as u32,
            ack_raw.len() as u32,
            &ack_frame,
            "seg.pcapng",
            3,
            54,
            "npcap",
        );
        let f3 = out3.flow.unwrap();
        assert_eq!(f3.tcp_state.as_deref(), Some("ESTABLISHED"));
        assert_eq!(f3.retransmits, 0);

        // 4. First data packet (seq = 1001, payload = 12 bytes) -> NOT a retransmit
        let data_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            1001,
            Some(9001),
            false,
            false,
            false,
            true,
            b"hello-world!",
        );
        let data_frame = dissect_frame(LinkType::Ethernet, &data_raw, &[], &[]);
        let out4 = correlator.ingest_packet(
            "Wi-Fi",
            37_000_000,
            data_raw.len() as u32,
            data_raw.len() as u32,
            &data_frame,
            "seg.pcapng",
            4,
            54,
            "npcap",
        );
        let f4 = out4.flow.unwrap();
        assert_eq!(f4.retransmits, 0);

        // 5. Retransmitted data packet (duplicate seq = 1001) -> retransmits == 1
        let out5 = correlator.ingest_packet(
            "Wi-Fi",
            40_000_000,
            data_raw.len() as u32,
            data_raw.len() as u32,
            &data_frame,
            "seg.pcapng",
            5,
            54,
            "npcap",
        );
        let f5 = out5.flow.unwrap();
        assert_eq!(f5.retransmits, 1);
        assert_eq!(f5.handshake_rtt_ms, Some(25.0));

        // 6. FIN teardown -> FIN_WAIT -> CLOSED
        let fin1_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            1013,
            Some(9001),
            false,
            true,
            false,
            false,
            &[],
        );
        let fin1_frame = dissect_frame(LinkType::Ethernet, &fin1_raw, &[], &[]);
        let f6 = correlator
            .ingest_packet(
                "Wi-Fi",
                41_000_000,
                54,
                54,
                &fin1_frame,
                "seg.pcapng",
                6,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f6.tcp_state.as_deref(), Some("FIN_WAIT"));

        let fin2_raw = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            9001,
            Some(1014),
            false,
            true,
            false,
            false,
            &[],
        );
        let fin2_frame = dissect_frame(LinkType::Ethernet, &fin2_raw, &[], &[]);
        let f7 = correlator
            .ingest_packet(
                "Wi-Fi",
                42_000_000,
                54,
                54,
                &fin2_frame,
                "seg.pcapng",
                7,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f7.tcp_state.as_deref(), Some("FIN_WAIT"));

        let final_ack_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            1014,
            Some(9002),
            false,
            false,
            false,
            false,
            &[],
        );
        let final_ack_frame = dissect_frame(LinkType::Ethernet, &final_ack_raw, &[], &[]);
        let f8 = correlator
            .ingest_packet(
                "Wi-Fi",
                43_000_000,
                54,
                54,
                &final_ack_frame,
                "seg.pcapng",
                8,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f8.tcp_state.as_deref(), Some("CLOSED"));

        // 7. RST sets state to RESET
        let rst_raw = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51001,
            1,
            Some(1),
            false,
            false,
            true,
            false,
            &[],
        );
        let rst_frame = dissect_frame(LinkType::Ethernet, &rst_raw, &[], &[]);
        let f_rst = correlator
            .ingest_packet(
                "Wi-Fi",
                44_000_000,
                54,
                54,
                &rst_frame,
                "seg.pcapng",
                9,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f_rst.tcp_state.as_deref(), Some("RESET"));
    }

    #[test]
    fn dns_answer_links_to_subsequent_flow_with_verified_or_estimated_confidence() {
        let mut correlator = FlowCorrelator::new("sess-3".to_string(), PrivacyMode::MetadataFirst);

        correlator.update_sockets(
            &[
                SocketSnapshot {
                    protocol: "UDP".to_string(),
                    local_ip: "10.0.0.2".to_string(),
                    local_port: 54000,
                    remote_ip: Some("8.8.8.8".to_string()),
                    remote_port: Some(53),
                    state: None,
                    pid: Some(1111),
                    process_name: Some("app.exe".to_string()),
                    exe_path: None,
                    observed_at_ns: 1_000_000_000,
                    source: "iphelper".to_string(),
                    confidence: Confidence::Exact,
                },
                SocketSnapshot {
                    protocol: "TCP".to_string(),
                    local_ip: "10.0.0.2".to_string(),
                    local_port: 50000,
                    remote_ip: Some("93.184.216.34".to_string()),
                    remote_port: Some(443),
                    state: Some("SYN_SENT".to_string()),
                    pid: Some(1111),
                    process_name: Some("app.exe".to_string()),
                    exe_path: None,
                    observed_at_ns: 1_000_000_000,
                    source: "iphelper".to_string(),
                    confidence: Confidence::Exact,
                },
            ],
            &[],
        );

        let q_dns = build_dns_query_bytes(0x1234, "api.example.com");
        let q_raw = build_udp_frame([10, 0, 0, 2], [8, 8, 8, 8], 54000, 53, &q_dns);
        let q_frame = dissect_frame(LinkType::Ethernet, &q_raw, &[], &[]);
        let q_out = correlator.ingest_packet(
            "Wi-Fi",
            1_000_000_000,
            q_raw.len() as u32,
            q_raw.len() as u32,
            &q_frame,
            "seg.pcapng",
            1,
            42,
            "npcap",
        );
        let q_ev = q_out.dns_event.expect("expected DNS query event");
        assert_eq!(q_ev.latency_ms, None);
        assert_eq!(q_ev.process_id, Some(1111));

        let r_dns = build_dns_response_a_bytes(0x1234, "api.example.com", [93, 184, 216, 34]);
        let r_raw = build_udp_frame([8, 8, 8, 8], [10, 0, 0, 2], 53, 54000, &r_dns);
        let r_frame = dissect_frame(LinkType::Ethernet, &r_raw, &[], &[]);
        let r_out = correlator.ingest_packet(
            "Wi-Fi",
            1_015_000_000,
            r_raw.len() as u32,
            r_raw.len() as u32,
            &r_frame,
            "seg.pcapng",
            2,
            42,
            "npcap",
        );
        let r_ev = r_out.dns_event.expect("expected DNS response event");
        assert_eq!(r_ev.latency_ms, Some(15.0));
        assert_eq!(r_ev.answers, vec!["93.184.216.34".to_string()]);
        assert_eq!(r_ev.process_id, Some(1111));

        // 1. Subsequent TCP flow with matching PID 1111 -> Verified
        let syn_matched = build_tcp_frame(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            50000,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_matched_frame = dissect_frame(LinkType::Ethernet, &syn_matched, &[], &[]);
        let f_verified = correlator
            .ingest_packet(
                "Wi-Fi",
                2_000_000_000,
                54,
                54,
                &syn_matched_frame,
                "seg.pcapng",
                3,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(
            f_verified.dns_event_id.as_deref(),
            Some(r_ev.dns_id.as_str())
        );
        assert_eq!(f_verified.dns_confidence, Some(Confidence::Verified));

        // 2. Subsequent TCP flow with unknown PID -> Estimated
        let syn_unmatched = build_tcp_frame(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            50001,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_unmatched_frame = dissect_frame(LinkType::Ethernet, &syn_unmatched, &[], &[]);
        let f_estimated = correlator
            .ingest_packet(
                "Wi-Fi",
                3_000_000_000,
                54,
                54,
                &syn_unmatched_frame,
                "seg.pcapng",
                4,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(
            f_estimated.dns_event_id.as_deref(),
            Some(r_ev.dns_id.as_str())
        );
        assert_eq!(f_estimated.dns_confidence, Some(Confidence::Estimated));

        // 3. Flow > 5 minutes after DNS response -> expired, no DNS link
        let syn_expired = build_tcp_frame(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            50002,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_expired_frame = dissect_frame(LinkType::Ethernet, &syn_expired, &[], &[]);
        let f_expired = correlator
            .ingest_packet(
                "Wi-Fi",
                1_015_000_000 + 300_000_000_001,
                54,
                54,
                &syn_expired_frame,
                "seg.pcapng",
                5,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f_expired.dns_event_id, None);
        assert_eq!(f_expired.dns_confidence, None);
    }

    #[test]
    fn missing_socket_leaves_pid_none_and_confidence_unknown() {
        let mut correlator = FlowCorrelator::new("sess-4".to_string(), PrivacyMode::MetadataFirst);

        let syn_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            55000,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_frame = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);
        let out = correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            54,
            54,
            &syn_frame,
            "seg.pcapng",
            1,
            54,
            "npcap",
        );

        let flow = out.flow.expect("expected flow");
        assert_eq!(flow.process_id, None);
        assert_eq!(flow.process_name, None);
        assert_eq!(flow.attribution_source, None);
        assert_eq!(flow.attribution_confidence, Confidence::Unknown);
        assert_eq!(out.packet.confidence, Confidence::Unknown);
    }

    #[test]
    fn metadata_first_vs_full_payload_http_redaction_and_sysmon_and_listener_attribution() {
        let http_payload = b"GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let http_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            50123,
            80,
            1000,
            Some(2000),
            false,
            false,
            false,
            true,
            http_payload,
        );
        let http_frame = dissect_frame(LinkType::Ethernet, &http_raw, &[], &[]);

        // 1. MetadataFirst redacts path + attributes via ProcessRecord + SysmonConnectInfo
        let mut meta_correlator =
            FlowCorrelator::new("sess-meta".to_string(), PrivacyMode::MetadataFirst);
        meta_correlator.update_sockets(
            &[],
            &[ProcessRecord {
                record_id: "proc-1".to_string(),
                session_id: "sess-meta".to_string(),
                pid: 4242,
                parent_pid: Some(1000),
                exe_path: Some(r"C:\Tools\curl.exe".to_string()),
                name: Some("curl.exe".to_string()),
                username: None,
                first_seen_ns: 1_000_000,
                last_seen_ns: 1_000_000,
                source: "sysmon".to_string(),
                confidence: Confidence::Exact,
            }],
        );
        meta_correlator.ingest_sysmon_connect(SysmonConnectInfo {
            pid: 4242,
            image: Some(r"C:\Tools\curl.exe".to_string()),
            timestamp_ns: 950_000,
            protocol: "TCP".to_string(),
            src_ip: "10.0.0.2".to_string(),
            src_port: 50123,
            dst_ip: "93.184.216.34".to_string(),
            dst_port: 80,
        });

        let meta_out = meta_correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            http_raw.len() as u32,
            http_raw.len() as u32,
            &http_frame,
            "seg.pcapng",
            1,
            54,
            "npcap",
        );
        let meta_flow = meta_out.flow.expect("expected flow");
        assert_eq!(meta_flow.process_id, Some(4242));
        assert_eq!(meta_flow.process_name.as_deref(), Some("curl.exe"));
        assert_eq!(meta_flow.attribution_source.as_deref(), Some("sysmon"));
        assert_eq!(meta_flow.attribution_confidence, Confidence::Exact);

        let meta_http = meta_out.http_request.expect("expected http request");
        assert_eq!(meta_http.method, "GET");
        assert_eq!(meta_http.host.as_deref(), Some("example.com"));
        assert_eq!(meta_http.path, None);

        // 2. FullPayload preserves path
        let mut full_correlator =
            FlowCorrelator::new("sess-full".to_string(), PrivacyMode::FullPayload);
        let full_out = full_correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            http_raw.len() as u32,
            http_raw.len() as u32,
            &http_frame,
            "seg.pcapng",
            1,
            http_raw.len() as u32,
            "npcap",
        );
        let full_http = full_out.http_request.expect("expected http request");
        assert_eq!(full_http.path.as_deref(), Some("/secret?token=abc"));
        assert_eq!(full_http.status_code, None);

        // HTTP response attaches status_code to the correlated request
        let resp_payload = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let resp_raw = build_tcp_frame(
            [93, 184, 216, 34],
            [10, 0, 0, 2],
            80,
            50123,
            2000,
            Some(1000 + http_payload.len() as u32),
            false,
            false,
            false,
            true,
            resp_payload,
        );
        let resp_frame = dissect_frame(LinkType::Ethernet, &resp_raw, &[], &[]);
        let resp_out = full_correlator.ingest_packet(
            "Wi-Fi",
            1_500_000,
            resp_raw.len() as u32,
            resp_raw.len() as u32,
            &resp_frame,
            "seg.pcapng",
            2,
            resp_raw.len() as u32,
            "npcap",
        );
        let resp_http = resp_out
            .http_request
            .expect("expected correlated HTTP response");
        assert_eq!(resp_http.http_id, full_http.http_id);
        assert_eq!(resp_http.method, "GET");
        assert_eq!(resp_http.path.as_deref(), Some("/secret?token=abc"));
        assert_eq!(resp_http.status_code, Some(200));

        // 3. Listener socket (0.0.0.0:8443) attributes incoming connection with Verified confidence
        full_correlator.update_sockets(
            &[SocketSnapshot {
                protocol: "TCP".to_string(),
                local_ip: "0.0.0.0".to_string(),
                local_port: 8443,
                remote_ip: None,
                remote_port: None,
                state: Some("LISTEN".to_string()),
                pid: Some(7777),
                process_name: Some("httpd.exe".to_string()),
                exe_path: None,
                observed_at_ns: 2_000_000,
                source: "iphelper".to_string(),
                confidence: Confidence::Verified,
            }],
            &[],
        );
        let inbound_raw = build_tcp_frame(
            [192, 168, 1, 50],
            [10, 0, 0, 2],
            60000,
            8443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let inbound_frame = dissect_frame(
            LinkType::Ethernet,
            &inbound_raw,
            &[std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))],
            &[],
        );
        let inbound_out = full_correlator.ingest_packet(
            "Wi-Fi",
            2_100_000,
            54,
            54,
            &inbound_frame,
            "seg.pcapng",
            2,
            54,
            "npcap",
        );
        let inbound_flow = inbound_out.flow.expect("expected inbound flow");
        assert_eq!(inbound_flow.process_id, Some(7777));
        assert_eq!(inbound_flow.process_name.as_deref(), Some("httpd.exe"));
        assert_eq!(inbound_flow.attribution_confidence, Confidence::Verified);
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut ext_bytes = Vec::new();
        ext_bytes.extend_from_slice(&0x0000u16.to_be_bytes());
        ext_bytes.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(&sni_ext);
        // supported_versions: TLS 1.3
        ext_bytes.extend_from_slice(&0x002bu16.to_be_bytes());
        ext_bytes.extend_from_slice(&3u16.to_be_bytes());
        ext_bytes.extend_from_slice(&[2, 0x03, 0x04]);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]);
        ch.extend_from_slice(&[0x42; 32]);
        ch.push(0);
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1);
        ch.push(0);
        ch.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        ch.extend_from_slice(&ext_bytes);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(ch.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&ch);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_tls_server_hello() -> Vec<u8> {
        let mut sh_exts = Vec::new();
        sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
        sh_exts.extend_from_slice(&2u16.to_be_bytes());
        sh_exts.extend_from_slice(&[0x03, 0x04]);

        let mut sh = Vec::new();
        sh.extend_from_slice(&[0x03, 0x03]);
        sh.extend_from_slice(&[0x55; 32]);
        sh.push(0);
        sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh.push(0);
        sh.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&sh_exts);

        let mut hs = vec![0x02];
        hs.extend_from_slice(&(sh.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&sh);

        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn dns_cache_overflow_eviction_and_tls_handshake_and_arp_handling() {
        let mut correlator = FlowCorrelator::new("sess-edge".to_string(), PrivacyMode::FullPayload);

        // 1. Overflow DNS cache past DNS_CACHE_MAX_ENTRIES (4096)
        for idx in 0..(DNS_CACHE_MAX_ENTRIES + 10) {
            let a = ((idx >> 8) & 0xff) as u8;
            let b = (idx & 0xff) as u8;
            let ip = [203u8, 0, a, b];
            let r_dns = build_dns_response_a_bytes(idx as u16, "bulk.example.com", ip);
            let r_raw = build_udp_frame([8, 8, 8, 8], [10, 0, 0, 2], 53, 54000, &r_dns);
            let r_frame = dissect_frame(LinkType::Ethernet, &r_raw, &[], &[]);
            correlator.ingest_packet(
                "Wi-Fi",
                1_000_000 + idx as i64,
                r_raw.len() as u32,
                r_raw.len() as u32,
                &r_frame,
                "seg.pcapng",
                (idx + 1) as u32,
                42,
                "npcap",
            );
        }
        assert!(correlator.dns_answer_count <= DNS_CACHE_MAX_ENTRIES);

        let evicted_syn = build_tcp_frame(
            [10, 0, 0, 2],
            [203, 0, 0, 1],
            50000,
            443,
            1,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let evicted_frame = dissect_frame(LinkType::Ethernet, &evicted_syn, &[], &[]);
        let evicted_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_000_000,
                54,
                54,
                &evicted_frame,
                "seg.pcapng",
                5000,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(evicted_flow.dns_event_id, None);

        let kept_idx = DNS_CACHE_MAX_ENTRIES + 9;
        let kept_ip = [
            203u8,
            0,
            ((kept_idx >> 8) & 0xff) as u8,
            (kept_idx & 0xff) as u8,
        ];
        let kept_syn = build_tcp_frame(
            [10, 0, 0, 2],
            kept_ip,
            50001,
            443,
            1,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let kept_frame = dissect_frame(LinkType::Ethernet, &kept_syn, &[], &[]);
        let kept_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_000_000,
                54,
                54,
                &kept_frame,
                "seg.pcapng",
                5001,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert!(kept_flow.dns_event_id.is_some());
        assert_eq!(kept_flow.dns_confidence, Some(Confidence::Estimated));

        // 2. TLS ClientHello + ServerHello handshake timing and SNI propagation
        let ch_bytes = build_tls_client_hello("pq.example.org");
        let ch_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            52000,
            443,
            100,
            Some(200),
            false,
            false,
            false,
            true,
            &ch_bytes,
        );
        let ch_frame = dissect_frame(LinkType::Ethernet, &ch_raw, &[], &[]);
        let ch_out = correlator.ingest_packet(
            "Wi-Fi",
            10_000_000,
            ch_raw.len() as u32,
            ch_raw.len() as u32,
            &ch_frame,
            "seg.pcapng",
            5002,
            54,
            "npcap",
        );
        assert_eq!(
            ch_out.flow.as_ref().and_then(|f| f.tls_sni.as_deref()),
            Some("pq.example.org")
        );
        let ch_tls = ch_out.tls_session.expect("expected ClientHello TlsSession");
        assert_eq!(ch_tls.sni.as_deref(), Some("pq.example.org"));
        assert_eq!(ch_tls.tls_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(ch_tls.handshake_ms, None);

        let sh_bytes = build_tls_server_hello();
        let sh_raw = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            52000,
            200,
            Some(100 + ch_bytes.len() as u32),
            false,
            false,
            false,
            true,
            &sh_bytes,
        );
        let sh_frame = dissect_frame(LinkType::Ethernet, &sh_raw, &[], &[]);
        let sh_out = correlator.ingest_packet(
            "Wi-Fi",
            22_500_000,
            sh_raw.len() as u32,
            sh_raw.len() as u32,
            &sh_frame,
            "seg.pcapng",
            5003,
            54,
            "npcap",
        );
        let sh_tls = sh_out.tls_session.expect("expected ServerHello TlsSession");
        assert_eq!(sh_tls.sni.as_deref(), Some("pq.example.org"));
        assert_eq!(
            sh_tls.cipher_suite.as_deref(),
            Some("TLS_AES_128_GCM_SHA256")
        );
        assert_eq!(sh_tls.handshake_ms, Some(12.5));

        // 3. ARP packet yields no FlowRecord
        let arp_builder = PacketBuilder::ethernet2([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01], [0xff; 6])
            .arp(
                etherparse::ArpPacket::new(
                    etherparse::ArpHardwareId::ETHERNET,
                    etherparse::EtherType::IPV4,
                    etherparse::ArpOperation::REQUEST,
                    &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
                    &[10, 0, 0, 2],
                    &[0; 6],
                    &[10, 0, 0, 1],
                )
                .unwrap(),
            );
        let mut arp_raw = Vec::with_capacity(arp_builder.size());
        arp_builder.write(&mut arp_raw).unwrap();
        let arp_frame = dissect_frame(LinkType::Ethernet, &arp_raw, &[], &[]);
        let arp_out = correlator.ingest_packet(
            "Wi-Fi",
            30_000_000,
            arp_raw.len() as u32,
            arp_raw.len() as u32,
            &arp_frame,
            "seg.pcapng",
            5004,
            arp_raw.len() as u32,
            "npcap",
        );
        assert!(arp_out.flow.is_none());
        assert_eq!(arp_out.packet.flow_id, None);
        assert_eq!(arp_out.packet.l4_protocol, "ARP");
        assert_eq!(arp_out.packet.confidence, Confidence::Unknown);
    }

    #[test]
    fn egress_flow_to_remote_443_does_not_match_local_wildcard_443_listener_and_unknown_direction_skips_wildcard(
    ) {
        let mut correlator =
            FlowCorrelator::new("sess-dir".to_string(), PrivacyMode::MetadataFirst);
        correlator.update_sockets(
            &[
                SocketSnapshot {
                    protocol: "TCP".to_string(),
                    local_ip: "0.0.0.0".to_string(),
                    local_port: 443,
                    remote_ip: None,
                    remote_port: None,
                    state: Some("LISTEN".to_string()),
                    pid: Some(7777),
                    process_name: Some("local-https.exe".to_string()),
                    exe_path: None,
                    observed_at_ns: 1_000_000,
                    source: "iphelper".to_string(),
                    confidence: Confidence::Verified,
                },
                SocketSnapshot {
                    protocol: "TCP".to_string(),
                    local_ip: "::".to_string(),
                    local_port: 443,
                    remote_ip: None,
                    remote_port: None,
                    state: Some("LISTEN".to_string()),
                    pid: Some(7779),
                    process_name: Some("local-v6.exe".to_string()),
                    exe_path: None,
                    observed_at_ns: 1_000_000,
                    source: "iphelper".to_string(),
                    confidence: Confidence::Verified,
                },
                SocketSnapshot {
                    protocol: "UDP".to_string(),
                    local_ip: "0.0.0.0".to_string(),
                    local_port: 5353,
                    remote_ip: None,
                    remote_port: None,
                    state: None,
                    pid: Some(8888),
                    process_name: Some("mdns.exe".to_string()),
                    exe_path: None,
                    observed_at_ns: 1_000_000,
                    source: "iphelper".to_string(),
                    confidence: Confidence::Verified,
                },
            ],
            &[],
        );

        let local_ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))];

        // 1. Outbound Egress TCP SYN to remote :443 MUST NOT attribute to local 0.0.0.0:443 listener
        let egress_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            55555,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let egress_frame = dissect_frame(LinkType::Ethernet, &egress_raw, &local_ips, &[]);
        assert_eq!(egress_frame.direction, crate::model::Direction::Egress);
        let egress_out = correlator.ingest_packet(
            "Wi-Fi",
            2_000_000,
            54,
            54,
            &egress_frame,
            "seg.pcapng",
            1,
            54,
            "npcap",
        );
        let egress_flow = egress_out.flow.unwrap();
        assert_eq!(egress_flow.process_id, None);
        assert_eq!(egress_flow.attribution_confidence, Confidence::Unknown);

        // 2. Direction::Unknown MUST NOT match wildcard 0.0.0.0:443 listener
        let unknown_raw = build_tcp_frame(
            [192, 168, 1, 50],
            [198, 51, 100, 10],
            55556,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let unknown_frame = dissect_frame(LinkType::Ethernet, &unknown_raw, &local_ips, &[]);
        assert_eq!(unknown_frame.direction, crate::model::Direction::Unknown);
        let unknown_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_100_000,
                54,
                54,
                &unknown_frame,
                "seg.pcapng",
                2,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(unknown_flow.process_id, None);
        assert_eq!(unknown_flow.attribution_confidence, Confidence::Unknown);

        // 3. Egress from local bound UDP socket (src_port == 5353) matches 0.0.0.0:5353
        let mdns_raw = build_udp_frame([10, 0, 0, 2], [224, 0, 0, 251], 5353, 5353, b"mdns");
        let mdns_frame = dissect_frame(LinkType::Ethernet, &mdns_raw, &local_ips, &[]);
        assert_eq!(mdns_frame.direction, crate::model::Direction::Egress);
        let mdns_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_200_000,
                mdns_raw.len() as u32,
                mdns_raw.len() as u32,
                &mdns_frame,
                "seg.pcapng",
                3,
                42,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(mdns_flow.process_id, Some(8888));
        assert_eq!(mdns_flow.attribution_confidence, Confidence::Verified);

        // 4. IPv6 Egress to :443 does NOT match :::443 listener; IPv6 Ingress to :443 DOES match :::443
        let v6_local = [std::net::IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0x0db8, 0, 0, 0, 0, 0, 1,
        ))];
        let v6_egress_b = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            64,
        )
        .tcp(55557, 443, 1, 65535)
        .syn();
        let mut v6_egress_raw = Vec::with_capacity(v6_egress_b.size(0));
        v6_egress_b.write(&mut v6_egress_raw, &[]).unwrap();
        let v6_egress_f = dissect_frame(LinkType::Ethernet, &v6_egress_raw, &v6_local, &[]);
        assert_eq!(v6_egress_f.direction, Direction::Egress);
        let v6_egress_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_300_000,
                74,
                74,
                &v6_egress_f,
                "seg.pcapng",
                4,
                74,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(v6_egress_flow.process_id, None);
        assert_eq!(v6_egress_flow.attribution_confidence, Confidence::Unknown);

        let v6_ingress_b = PacketBuilder::ethernet2(
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        )
        .ipv6(
            [
                0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
            ],
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )
        .tcp(55558, 443, 1, 65535)
        .syn();
        let mut v6_ingress_raw = Vec::with_capacity(v6_ingress_b.size(0));
        v6_ingress_b.write(&mut v6_ingress_raw, &[]).unwrap();
        let v6_ingress_f = dissect_frame(LinkType::Ethernet, &v6_ingress_raw, &v6_local, &[]);
        assert_eq!(v6_ingress_f.direction, Direction::Ingress);
        let v6_ingress_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                2_400_000,
                74,
                74,
                &v6_ingress_f,
                "seg.pcapng",
                5,
                74,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(v6_ingress_flow.process_id, Some(7779));
        assert_eq!(v6_ingress_flow.attribution_confidence, Confidence::Verified);
    }

    #[test]
    fn tcp_five_tuple_reuse_after_closed_and_reset_starts_fresh_flow() {
        let mut correlator =
            FlowCorrelator::new("sess-reuse".to_string(), PrivacyMode::MetadataFirst);

        // Connection 1 on 10.0.0.2:51000 -> 1.1.1.1:443
        let syn1 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            5000,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn1_f = dissect_frame(LinkType::Ethernet, &syn1, &[], &[]);
        let f1 = correlator
            .ingest_packet(
                "Wi-Fi", 10_000_000, 54, 54, &syn1_f, "s.pcapng", 1, 54, "npcap",
            )
            .flow
            .unwrap();

        let synack1 = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            9000,
            Some(5001),
            true,
            false,
            false,
            false,
            &[],
        );
        let synack1_f = dissect_frame(LinkType::Ethernet, &synack1, &[], &[]);
        let f1_sa = correlator
            .ingest_packet(
                "Wi-Fi", 30_000_000, 54, 54, &synack1_f, "s.pcapng", 2, 54, "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f1_sa.handshake_rtt_ms, Some(20.0));

        let data1 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            5001,
            Some(9001),
            false,
            false,
            false,
            true,
            b"payload-01",
        );
        let data1_f = dissect_frame(LinkType::Ethernet, &data1, &[], &[]);
        correlator.ingest_packet(
            "Wi-Fi",
            31_000_000,
            data1.len() as u32,
            data1.len() as u32,
            &data1_f,
            "s.pcapng",
            3,
            54,
            "npcap",
        );

        let fin1 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            5011,
            Some(9001),
            false,
            true,
            false,
            false,
            &[],
        );
        let fin1_f = dissect_frame(LinkType::Ethernet, &fin1, &[], &[]);
        correlator.ingest_packet(
            "Wi-Fi", 32_000_000, 54, 54, &fin1_f, "s.pcapng", 4, 54, "npcap",
        );

        let fin2 = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            9001,
            Some(5012),
            false,
            true,
            false,
            false,
            &[],
        );
        let fin2_f = dissect_frame(LinkType::Ethernet, &fin2, &[], &[]);
        correlator.ingest_packet(
            "Wi-Fi", 33_000_000, 54, 54, &fin2_f, "s.pcapng", 5, 54, "npcap",
        );

        let ack_close = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            5012,
            Some(9002),
            false,
            false,
            false,
            false,
            &[],
        );
        let ack_close_f = dissect_frame(LinkType::Ethernet, &ack_close, &[], &[]);
        let closed_flow = correlator
            .ingest_packet(
                "Wi-Fi",
                34_000_000,
                54,
                54,
                &ack_close_f,
                "s.pcapng",
                6,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(closed_flow.tcp_state.as_deref(), Some("CLOSED"));

        // Connection 2 reuses the exact same 5-tuple with a smaller ISN (seq = 100 < 5012)
        let syn2 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            100,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn2_f = dissect_frame(LinkType::Ethernet, &syn2, &[], &[]);
        let f2 = correlator
            .ingest_packet(
                "Wi-Fi",
                100_000_000,
                54,
                54,
                &syn2_f,
                "s.pcapng",
                7,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_ne!(f2.flow_id, f1.flow_id);
        assert_eq!(f2.packet_count, 1);
        assert_eq!(f2.retransmits, 0);
        assert_eq!(f2.handshake_rtt_ms, None);
        assert_eq!(f2.tcp_state.as_deref(), Some("SYN_SENT"));

        let synack2 = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            300,
            Some(101),
            true,
            false,
            false,
            false,
            &[],
        );
        let synack2_f = dissect_frame(LinkType::Ethernet, &synack2, &[], &[]);
        let f2_sa = correlator
            .ingest_packet(
                "Wi-Fi",
                112_000_000,
                54,
                54,
                &synack2_f,
                "s.pcapng",
                8,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f2_sa.handshake_rtt_ms, Some(12.0));

        let ack2 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            101,
            Some(301),
            false,
            false,
            false,
            false,
            &[],
        );
        let ack2_f = dissect_frame(LinkType::Ethernet, &ack2, &[], &[]);
        let f2_est = correlator
            .ingest_packet(
                "Wi-Fi",
                113_000_000,
                54,
                54,
                &ack2_f,
                "s.pcapng",
                9,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f2_est.tcp_state.as_deref(), Some("ESTABLISHED"));
        assert_eq!(f2_est.retransmits, 0);

        let data2 = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            51000,
            443,
            101,
            Some(301),
            false,
            false,
            false,
            true,
            b"fresh-data",
        );
        let data2_f = dissect_frame(LinkType::Ethernet, &data2, &[], &[]);
        let f2_data = correlator
            .ingest_packet(
                "Wi-Fi",
                114_000_000,
                data2.len() as u32,
                data2.len() as u32,
                &data2_f,
                "s.pcapng",
                10,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f2_data.flow_id, f2.flow_id);
        assert_eq!(f2_data.retransmits, 0);
        assert_eq!(f2_data.tcp_state.as_deref(), Some("ESTABLISHED"));

        // Reuse after RESET also creates a fresh flow
        let rst2 = build_tcp_frame(
            [1, 1, 1, 1],
            [10, 0, 0, 2],
            443,
            51000,
            301,
            Some(111),
            false,
            false,
            true,
            false,
            &[],
        );
        let rst2_f = dissect_frame(LinkType::Ethernet, &rst2, &[], &[]);
        let f2_rst = correlator
            .ingest_packet(
                "Wi-Fi",
                115_000_000,
                54,
                54,
                &rst2_f,
                "s.pcapng",
                11,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_eq!(f2_rst.tcp_state.as_deref(), Some("RESET"));

        let syn3_f = dissect_frame(LinkType::Ethernet, &syn2, &[], &[]);
        let f3 = correlator
            .ingest_packet(
                "Wi-Fi",
                120_000_000,
                54,
                54,
                &syn3_f,
                "s.pcapng",
                12,
                54,
                "npcap",
            )
            .flow
            .unwrap();
        assert_ne!(f3.flow_id, f2.flow_id);
        assert_eq!(f3.tcp_state.as_deref(), Some("SYN_SENT"));
        assert_eq!(f3.packet_count, 1);
    }

    #[test]
    fn flow_map_and_pending_dns_order_remain_strictly_bounded() {
        let mut correlator =
            FlowCorrelator::new("sess-bound".to_string(), PrivacyMode::MetadataFirst);

        // 1. Overflow flows past FLOW_CACHE_MAX_ENTRIES (16_384)
        let base_syn = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            1000,
            443,
            1,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let mut template_frame = dissect_frame(LinkType::Ethernet, &base_syn, &[], &[]);
        for idx in 0..(FLOW_CACHE_MAX_ENTRIES + 50) {
            template_frame.src_port = Some((idx & 0xffff) as u16);
            template_frame.dst_port = Some(443 + ((idx >> 16) as u16));
            correlator.ingest_packet(
                "Wi-Fi",
                1_000_000 + idx as i64,
                54,
                54,
                &template_frame,
                "seg.pcapng",
                (idx + 1) as u32,
                54,
                "npcap",
            );
        }
        assert!(correlator.flows.len() <= FLOW_CACHE_MAX_ENTRIES);
        assert!(correlator.flow_order.len() <= FLOW_CACHE_MAX_ENTRIES * 2);

        // 2. Closed/RESET flows are evicted preferentially over active flows at capacity
        let mut prio_correlator =
            FlowCorrelator::new("sess-prio".to_string(), PrivacyMode::MetadataFirst);
        let mut active_frame = dissect_frame(LinkType::Ethernet, &base_syn, &[], &[]);
        active_frame.src_port = Some(1);
        active_frame.dst_port = Some(9999);
        let active_key = FlowKey {
            interface_name: "Wi-Fi".to_string(),
            protocol: "TCP".to_string(),
            ep_a: Endpoint {
                ip: "1.1.1.1".to_string(),
                port: 9999,
            },
            ep_b: Endpoint {
                ip: "10.0.0.2".to_string(),
                port: 1,
            },
        };
        prio_correlator.ingest_packet(
            "Wi-Fi",
            1_000,
            54,
            54,
            &active_frame,
            "s.pcapng",
            1,
            54,
            "npcap",
        );

        let mut rst_frame = dissect_frame(LinkType::Ethernet, &base_syn, &[], &[]);
        rst_frame.tcp_flags = Some(TCP_RST);
        for idx in 1..FLOW_CACHE_MAX_ENTRIES {
            rst_frame.src_port = Some((idx & 0xffff) as u16);
            rst_frame.dst_port = Some(443 + ((idx >> 16) as u16));
            prio_correlator.ingest_packet(
                "Wi-Fi",
                2_000 + idx as i64,
                54,
                54,
                &rst_frame,
                "s.pcapng",
                (idx + 1) as u32,
                54,
                "npcap",
            );
        }
        assert_eq!(prio_correlator.flows.len(), FLOW_CACHE_MAX_ENTRIES);
        // Inserting one more active flow triggers terminal eviction while preserving the open active flow
        let mut extra_frame = active_frame.clone();
        extra_frame.src_port = Some(65000);
        extra_frame.dst_port = Some(9998);
        prio_correlator.ingest_packet(
            "Wi-Fi",
            50_000,
            54,
            54,
            &extra_frame,
            "s.pcapng",
            1,
            54,
            "npcap",
        );
        assert!(prio_correlator.flows.contains_key(&active_key));
        assert!(prio_correlator.flows.len() <= FLOW_CACHE_MAX_ENTRIES);

        // 3. Elephant flow sending > FLOW_CACHE_MAX_ENTRIES * 3 packets does not bloat flow_order
        template_frame.src_port = Some(60000);
        template_frame.dst_port = Some(8443);
        template_frame.tcp_flags = Some(TCP_ACK);
        for i in 0..(FLOW_CACHE_MAX_ENTRIES * 2 + 100) {
            correlator.ingest_packet(
                "Wi-Fi",
                100_000_000 + i as i64,
                54,
                54,
                &template_frame,
                "seg.pcapng",
                1,
                54,
                "npcap",
            );
        }
        assert!(correlator.flows.len() <= FLOW_CACHE_MAX_ENTRIES);
        assert!(correlator.flow_order.len() <= FLOW_CACHE_MAX_ENTRIES * 2);

        // 3. Pending DNS tombstones: 1 unanswered query at front + PENDING_DNS_MAX_ENTRIES * 3 answered queries
        let q_keep = build_dns_query_bytes(0x0001, "keep.example.com");
        let q_keep_raw = build_udp_frame([10, 0, 0, 2], [8, 8, 8, 8], 40000, 53, &q_keep);
        let q_keep_frame = dissect_frame(LinkType::Ethernet, &q_keep_raw, &[], &[]);
        correlator.ingest_packet(
            "Wi-Fi",
            200_000_000,
            q_keep_raw.len() as u32,
            q_keep_raw.len() as u32,
            &q_keep_frame,
            "seg.pcapng",
            1,
            42,
            "npcap",
        );

        let mut q_frame = q_keep_frame.clone();
        let mut r_frame = dissect_frame(
            LinkType::Ethernet,
            &build_udp_frame(
                [8, 8, 8, 8],
                [10, 0, 0, 2],
                53,
                40001,
                &build_dns_response_a_bytes(1, "tmp.example.com", [1, 2, 3, 4]),
            ),
            &[],
            &[],
        );

        for idx in 0..(PENDING_DNS_MAX_ENTRIES * 3) {
            let tx = ((idx % 60_000) + 2) as u16;
            let sport = (40001 + (idx % 20_000)) as u16;
            let ts = 200_000_000 + (idx as i64) * 10;

            q_frame.src_port = Some(sport);
            if let Some(d) = q_frame.dns.as_mut() {
                d.transaction_id = tx;
            }
            correlator.ingest_packet("Wi-Fi", ts, 60, 60, &q_frame, "seg.pcapng", 2, 42, "npcap");

            r_frame.dst_port = Some(sport);
            if let Some(d) = r_frame.dns.as_mut() {
                d.transaction_id = tx;
            }
            correlator.ingest_packet(
                "Wi-Fi",
                ts + 5,
                80,
                80,
                &r_frame,
                "seg.pcapng",
                3,
                42,
                "npcap",
            );
        }

        assert!(correlator.pending_dns_queries.len() <= PENDING_DNS_MAX_ENTRIES);
        assert!(correlator.pending_dns_order.len() <= PENDING_DNS_MAX_ENTRIES * 2);

        // Confirm the front unanswered query remained alive and resolves cleanly
        let r_keep = build_dns_response_a_bytes(0x0001, "keep.example.com", [9, 9, 9, 9]);
        let r_keep_raw = build_udp_frame([8, 8, 8, 8], [10, 0, 0, 2], 53, 40000, &r_keep);
        let r_keep_frame = dissect_frame(LinkType::Ethernet, &r_keep_raw, &[], &[]);
        let r_keep_out = correlator.ingest_packet(
            "Wi-Fi",
            250_000_000,
            r_keep_raw.len() as u32,
            r_keep_raw.len() as u32,
            &r_keep_frame,
            "seg.pcapng",
            4,
            42,
            "npcap",
        );
        assert_eq!(r_keep_out.dns_event.and_then(|d| d.latency_ms), Some(50.0));
    }

    #[test]
    fn http_retransmit_and_100_continue_interim_response_handling() {
        let mut correlator = FlowCorrelator::new("sess-http".to_string(), PrivacyMode::FullPayload);

        let post_payload =
            b"POST /upload HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n\r\n";
        let post_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            50200,
            80,
            1000,
            Some(2000),
            false,
            false,
            false,
            true,
            post_payload,
        );
        let post_frame = dissect_frame(LinkType::Ethernet, &post_raw, &[], &[]);

        // 1. Initial POST request emits HttpRequest
        let out1 = correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            post_raw.len() as u32,
            post_raw.len() as u32,
            &post_frame,
            "seg.pcapng",
            1,
            54,
            "npcap",
        );
        let req1 = out1.http_request.expect("expected POST HttpRequest");
        assert_eq!(req1.method, "POST");
        assert_eq!(req1.path.as_deref(), Some("/upload"));

        // 2. Retransmitted POST (same seq) increments retransmits and skips duplicate HttpRequest
        let out_retx = correlator.ingest_packet(
            "Wi-Fi",
            2_000_000,
            post_raw.len() as u32,
            post_raw.len() as u32,
            &post_frame,
            "seg.pcapng",
            2,
            54,
            "npcap",
        );
        assert_eq!(out_retx.flow.as_ref().map(|f| f.retransmits), Some(1));
        assert_eq!(out_retx.http_request, None);

        // 3. Interim 100 Continue response does NOT pop pending_http
        let resp_100_raw = build_tcp_frame(
            [93, 184, 216, 34],
            [10, 0, 0, 2],
            80,
            50200,
            2000,
            Some(1000 + post_payload.len() as u32),
            false,
            false,
            false,
            true,
            b"HTTP/1.1 100 Continue\r\n\r\n",
        );
        let resp_100_frame = dissect_frame(LinkType::Ethernet, &resp_100_raw, &[], &[]);
        let out_100 = correlator.ingest_packet(
            "Wi-Fi",
            3_000_000,
            resp_100_raw.len() as u32,
            resp_100_raw.len() as u32,
            &resp_100_frame,
            "seg.pcapng",
            3,
            54,
            "npcap",
        );
        assert_eq!(out_100.http_request, None);

        // 4. Final 200 OK response matches original POST request
        let resp_200_raw = build_tcp_frame(
            [93, 184, 216, 34],
            [10, 0, 0, 2],
            80,
            50200,
            2000 + 25,
            Some(1000 + post_payload.len() as u32),
            false,
            false,
            false,
            true,
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        );
        let resp_200_frame = dissect_frame(LinkType::Ethernet, &resp_200_raw, &[], &[]);
        let out_200 = correlator.ingest_packet(
            "Wi-Fi",
            4_000_000,
            resp_200_raw.len() as u32,
            resp_200_raw.len() as u32,
            &resp_200_frame,
            "seg.pcapng",
            4,
            54,
            "npcap",
        );
        let req_done = out_200.http_request.expect("expected 200 OK correlation");
        assert_eq!(req_done.http_id, req1.http_id);
        assert_eq!(req_done.method, "POST");
        assert_eq!(req_done.status_code, Some(200));
    }

    #[test]
    fn tcp_sequence_wraparound_across_u32_max_no_false_retransmit() {
        let mut correlator =
            FlowCorrelator::new("sess-wrap".to_string(), PrivacyMode::MetadataFirst);

        // SYN at u32::MAX - 5 -> next_seq = u32::MAX - 4
        let syn_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            443,
            u32::MAX - 5,
            None,
            true,
            false,
            false,
            false,
            &[],
        );
        let syn_f = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);
        correlator.ingest_packet("Wi-Fi", 1_000, 54, 54, &syn_f, "s.pcapng", 1, 54, "npcap");

        // Data 1 at u32::MAX - 4, len 10 -> wraps across u32::MAX to 5 (next_seq = 5)
        let d1_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            443,
            u32::MAX - 4,
            Some(100),
            false,
            false,
            false,
            true,
            b"0123456789",
        );
        let d1_f = dissect_frame(LinkType::Ethernet, &d1_raw, &[], &[]);
        let out1 = correlator.ingest_packet(
            "Wi-Fi",
            2_000,
            d1_raw.len() as u32,
            d1_raw.len() as u32,
            &d1_f,
            "s.pcapng",
            2,
            54,
            "npcap",
        );
        assert_eq!(out1.flow.unwrap().retransmits, 0);

        // Data 2 at wrapped seq = 5 -> NOT a retransmit!
        let d2_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            53000,
            443,
            5,
            Some(100),
            false,
            false,
            false,
            true,
            b"abcdefghij",
        );
        let d2_f = dissect_frame(LinkType::Ethernet, &d2_raw, &[], &[]);
        let out2 = correlator.ingest_packet(
            "Wi-Fi",
            3_000,
            d2_raw.len() as u32,
            d2_raw.len() as u32,
            &d2_f,
            "s.pcapng",
            3,
            54,
            "npcap",
        );
        assert_eq!(out2.flow.unwrap().retransmits, 0);

        // Retransmission of Data 1 at u32::MAX - 4 -> detected as 1 retransmit!
        let out3 = correlator.ingest_packet(
            "Wi-Fi",
            4_000,
            d1_raw.len() as u32,
            d1_raw.len() as u32,
            &d1_f,
            "s.pcapng",
            4,
            54,
            "npcap",
        );
        assert_eq!(out3.flow.unwrap().retransmits, 1);
    }

    #[test]
    fn non_port_icmp_flow_correlates_on_interface_and_tso_zero_len_works() {
        let mut correlator =
            FlowCorrelator::new("sess-icmp".to_string(), PrivacyMode::MetadataFirst);

        // 1. ICMPv4 Echo Request + Echo Reply
        let req_b = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4([10, 0, 0, 2], [8, 8, 8, 8], 64)
        .icmpv4_echo_request(1, 1);
        let mut req_raw = Vec::with_capacity(req_b.size(4));
        req_b.write(&mut req_raw, b"ping").unwrap();
        let req_f = dissect_frame(LinkType::Ethernet, &req_raw, &[], &[]);
        let req_out = correlator.ingest_packet(
            "Wi-Fi",
            1_000,
            req_raw.len() as u32,
            req_raw.len() as u32,
            &req_f,
            "s.pcapng",
            1,
            req_f.l4_end_offset as u32,
            "npcap",
        );
        let f_icmp = req_out.flow.unwrap();
        assert_eq!(f_icmp.protocol, "ICMP");
        assert_eq!(f_icmp.src_port, 0);
        assert_eq!(f_icmp.dst_port, 0);
        assert_eq!(f_icmp.process_id, None);
        assert_eq!(f_icmp.attribution_confidence, Confidence::Unknown);

        let rep_b = PacketBuilder::ethernet2(
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        )
        .ipv4([8, 8, 8, 8], [10, 0, 0, 2], 64)
        .icmpv4_echo_reply(1, 1);
        let mut rep_raw = Vec::with_capacity(rep_b.size(4));
        rep_b.write(&mut rep_raw, b"ping").unwrap();
        let rep_f = dissect_frame(LinkType::Ethernet, &rep_raw, &[], &[]);
        let rep_out = correlator.ingest_packet(
            "Wi-Fi",
            2_000,
            rep_raw.len() as u32,
            rep_raw.len() as u32,
            &rep_f,
            "s.pcapng",
            2,
            rep_f.l4_end_offset as u32,
            "npcap",
        );
        let f_icmp2 = rep_out.flow.unwrap();
        assert_eq!(f_icmp2.flow_id, f_icmp.flow_id);
        assert_eq!(f_icmp2.packet_count, 2);
        assert_eq!(f_icmp2.bytes_tx, req_raw.len() as u64);
        assert_eq!(f_icmp2.bytes_rx, rep_raw.len() as u64);

        // 2. Windows TSO IPv4 Total Length == 0 packet falls back to orig_len - l4_end_offset
        let mut tso_raw = build_tcp_frame(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            54000,
            443,
            1000,
            Some(2000),
            false,
            false,
            false,
            true,
            b"tso-segment-bytes",
        );
        tso_raw[16] = 0;
        tso_raw[17] = 0;
        let tso_f = dissect_frame(LinkType::Ethernet, &tso_raw, &[], &[]);
        assert_eq!(tso_f.wire_payload_len, None);
        let out_tso1 = correlator.ingest_packet(
            "Wi-Fi",
            3_000,
            tso_raw.len() as u32,
            tso_raw.len() as u32,
            &tso_f,
            "s.pcapng",
            3,
            54,
            "npcap",
        );
        assert_eq!(out_tso1.flow.unwrap().retransmits, 0);
        let out_tso2 = correlator.ingest_packet(
            "Wi-Fi",
            4_000,
            tso_raw.len() as u32,
            tso_raw.len() as u32,
            &tso_f,
            "s.pcapng",
            4,
            54,
            "npcap",
        );
        assert_eq!(out_tso2.flow.unwrap().retransmits, 1);
    }

    #[test]
    fn correlator_emits_l2_discovery_event_for_lldp_packet() {
        let mut correlator = FlowCorrelator::new("sess-l2".to_string(), PrivacyMode::MetadataFirst);
        let lldp_frame = DissectedFrame {
            l4_end_offset: 14,
            direction: Direction::Ingress,
            src_mac: Some("00:11:22:33:44:55".to_string()),
            dst_mac: Some("01:80:c2:00:00:0e".to_string()),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            l4_protocol: "LLDP".to_string(),
            app_protocol: Some("LLDP".to_string()),
            tcp_flags: None,
            seq_num: None,
            ack_num: None,
            payload_offset: 14,
            wire_payload_len: None,
            payload_sha256: None,
            summary: "LLDP switch-1 (Gi1/0/1)".to_string(),
            layers: Default::default(),
            dns: None,
            tls: None,
            http: None,
            l2_discovery: Some(crate::model::ParsedL2Discovery {
                protocol: crate::model::L2DiscoveryProtocol::Lldp,
                chassis_id: Some("00:11:22:33:44:55".to_string()),
                system_name: Some("switch-1".to_string()),
                system_description: None,
                port_id: Some("Gi1/0/1".to_string()),
                port_description: None,
                management_ip: Some("10.0.0.2".to_string()),
                native_vlan: Some(10),
                capabilities: vec!["Bridge".to_string()],
            }),
        };

        let out = correlator.ingest_packet(
            "Ethernet",
            1_000,
            60,
            60,
            &lldp_frame,
            "cap.pcapng",
            1,
            60,
            "npcap",
        );
        assert!(out.flow.is_none());
        let l2 = out.l2_discovery.expect("expected L2DiscoveryEvent");
        assert_eq!(l2.system_name.as_deref(), Some("switch-1"));
        assert_eq!(l2.port_id.as_deref(), Some("Gi1/0/1"));
        assert_eq!(l2.native_vlan, Some(10));
        assert_eq!(l2.session_id, "sess-l2");
    }
}
