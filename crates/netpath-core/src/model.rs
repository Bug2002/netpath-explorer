//! Unified Stage 1 evidence models, configuration types, and core error definitions.
//!
//! Every observed network entity records its `source`, timestamp in nanoseconds,
//! and `confidence` level, while unobserved fields remain `None` rather than
//! fabricated defaults.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Unified error type returned by `netpath-core` subsystems.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Underlying filesystem or pipe I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON encoding or decoding failure.
    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    /// SQLite database or persistence failure.
    #[error("Database error: {0}")]
    Database(String),

    /// Packet, PCAP/PCAPNG, or event parsing failure.
    #[error("Parse error: {0}")]
    Parse(String),

    /// Invalid user configuration, retention limit, or BPF expression.
    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    /// Imported PCAP/PCAPNG source file is missing, unreadable, or modified on disk.
    #[error("Source PCAP missing or modified: {0}")]
    SourceMissingOrModified(String),

    /// Packet bytes were evicted by PCAPNG ring-buffer retention.
    #[error("Raw bytes evicted by ring buffer retention: {0}")]
    RawBytesEvicted(String),

    /// External CLI tool (such as TShark) or optional telemetry source is unavailable.
    #[error("External tool unavailable: {0}")]
    ExternalToolUnavailable(String),

    /// External CLI tool exceeded its execution timeout.
    #[error("External tool timed out: {0}")]
    ExternalToolTimeout(String),

    /// Npcap or capture worker runtime error.
    #[error("Capture error: {0}")]
    Capture(String),

    /// Named pipe authentication or handshake verification failure.
    #[error("IPC authentication failed: {0}")]
    AuthFailed(String),

    /// Windows platform API failure.
    #[error("Platform API error: {0}")]
    Platform(String),
}

/// Confidence level assigned to an observed record or correlation link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Directly observed from authoritative OS or packet evidence (e.g., exact 5-tuple + PID).
    Exact,
    /// Cross-verified across multiple sensors or tight temporal/process correlation.
    Verified,
    /// Heuristically linked without definitive process-level binding.
    Estimated,
    /// Evidence was unavailable or inconclusive; never fabricated.
    #[default]
    Unknown,
}

/// Packet traversal direction relative to the monitored host interfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Packet arriving on a local adapter.
    Ingress,
    /// Packet departing from a local adapter.
    Egress,
    /// Packet observed on loopback or between local host endpoints.
    Loopback,
    /// Direction could not be determined from available interface addresses.
    #[default]
    Unknown,
}

/// Privacy enforcement mode controlling on-disk packet truncation and URL redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Dissect full frames in RAM while truncating PCAPNG writes at L4 header end and redacting HTTP paths.
    #[default]
    MetadataFirst,
    /// Retain full captured frame bytes in PCAPNG and persist HTTP request paths in SQLite.
    FullPayload,
}

/// Active operating mode for a capture or inspection session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    /// Privileged multi-adapter Npcap packet capture (optionally paired with Sysmon).
    LiveNpcap,
    /// Offline batch import of an existing `.pcap` or `.pcapng` capture file.
    PcapImport,
    /// Unprivileged live socket/process/interface telemetry via Windows IP Helper APIs.
    #[default]
    SocketOnly,
}

/// Supported link-layer encapsulation types for packet dissection and PCAPNG writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LinkType {
    /// IEEE 802.3 Ethernet (`DLT_EN10MB` = 1).
    Ethernet,
    /// BSD/Npcap Null loopback (`DLT_NULL` = 0, host-endian 4-byte AF header).
    Null,
    /// OpenBSD Loopback (`DLT_LOOP` = 108, network-endian 4-byte AF header).
    Loop,
    /// Raw IPv4/IPv6 without an L2 header (`DLT_RAW` = 12 / `LINKTYPE_RAW` = 101).
    RawIp,
    /// Any data-link type outside Stage 1's supported decoders.
    #[default]
    Unsupported,
}

impl LinkType {
    /// Maps a libpcap/Npcap `DLT_*` or PCAPNG `LINKTYPE_*` integer code to [`LinkType`].
    pub fn from_dlt(dlt: i32) -> Self {
        match dlt {
            0 => Self::Null,
            1 => Self::Ethernet,
            12 | 101 => Self::RawIp,
            108 => Self::Loop,
            _ => Self::Unsupported,
        }
    }

    /// Returns `true` if Stage 1 can dissect frames using this link type.
    pub fn is_supported(self) -> bool {
        !matches!(self, Self::Unsupported)
    }

    /// Returns the canonical PCAPNG Interface Description Block link-type code, if supported.
    pub fn to_pcapng_linktype(self) -> Option<u16> {
        match self {
            Self::Null => Some(0),
            Self::Ethernet => Some(1),
            Self::RawIp => Some(101),
            Self::Loop => Some(108),
            Self::Unsupported => None,
        }
    }
}

/// Metadata describing a discoverable Npcap capture interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    /// System device identifier (e.g., `\Device\NPF_{...}` or `\Device\NPF_Loopback`).
    pub id: String,
    /// Human-friendly adapter name when available.
    pub name: String,
    /// Npcap device description string, if distinct from `name`.
    pub description: Option<String>,
    /// Mapped link-layer encapsulation type.
    pub link_type: LinkType,
    /// Raw DLT numeric code reported by libpcap/Npcap.
    pub raw_link_type: i32,
    /// Whether Stage 1 supports dissecting frames from this link type.
    pub supported: bool,
    /// Whether the interface is a loopback adapter.
    pub is_loopback: bool,
    /// Whether the adapter is reported as operationally up.
    pub is_up: bool,
    /// Adapter MAC address formatted as colon-separated hex, if known.
    pub mac_address: Option<String>,
    /// Configured IPv4/IPv6 addresses bound to this adapter.
    pub ip_addresses: Vec<String>,
}

/// Per-adapter capture settings submitted when starting live capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCaptureConfig {
    /// Npcap device identifier (e.g., `\Device\NPF_{...}`).
    pub id: String,
    /// Human-friendly interface label preserved on flows and packets.
    pub name: String,
    /// Expected link-layer encapsulation type.
    pub link_type: LinkType,
    /// Optional per-adapter BPF filter expression.
    pub bpf_filter: Option<String>,
    /// Whether to open the adapter in promiscuous mode.
    pub promiscuous: bool,
}

/// Live or final packet capture counters for a single adapter within a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterCaptureStats {
    /// Npcap device identifier.
    pub adapter_id: String,
    /// Human-friendly adapter label.
    pub adapter_name: String,
    /// Link-layer encapsulation type used on this adapter.
    pub link_type: LinkType,
    /// Active BPF filter for this adapter, if any.
    pub bpf_filter: Option<String>,
    /// Frames received by Npcap (`ps_recv`).
    pub packets_received: u64,
    /// Frames dropped by the Npcap kernel buffer (`ps_drop`).
    pub packets_dropped: u64,
    /// Frames dropped by the network interface or driver (`ps_ifdrop`).
    pub if_dropped: u64,
    /// Frames dropped by bounded internal IPC queues due to backpressure.
    #[serde(default)]
    pub channel_dropped: u64,
    /// Total captured frame bytes observed from this adapter.
    pub bytes_received: u64,
    /// Last non-fatal capture or BPF error message for this adapter, if any.
    pub last_error: Option<String>,
}

/// Top-level record representing a live, socket-only, or imported PCAP capture session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSession {
    /// Unique session identifier (UUID).
    pub session_id: String,
    /// Operating mode for this session.
    pub mode: CaptureMode,
    /// Per-adapter configurations and capture/drop statistics.
    pub adapters: Vec<AdapterCaptureStats>,
    /// Privacy mode active for this session.
    pub privacy_mode: PrivacyMode,
    /// Original file path for `CaptureMode::PcapImport` sessions.
    pub source_file_path: Option<String>,
    /// SHA-256 hex digest of the imported PCAP/PCAPNG file for tamper detection.
    pub source_file_sha256: Option<String>,
    /// Original byte length of the imported PCAP/PCAPNG file.
    pub source_file_len: Option<u64>,
    /// Session start timestamp in nanoseconds since Unix epoch.
    pub started_at_ns: i64,
    /// Session end timestamp in nanoseconds since Unix epoch, or `None` while active.
    pub ended_at_ns: Option<i64>,
}

/// Single key-value attribute inside a decoded protocol layer node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerField {
    /// Field name (e.g., `"Source IP"`, `"SNI"`, `"Flags"`).
    pub name: String,
    /// Human-readable formatted field value.
    pub value: String,
}

/// Single protocol layer entry in a dissected packet's inspection tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolLayer {
    /// Protocol layer name (e.g., `"Ethernet II"`, `"IPv4"`, `"TCP"`, `"TLS ClientHello"`).
    pub layer_name: String,
    /// One-line summary of the layer.
    pub summary: String,
    /// Inclusive-start, exclusive-end byte range `[start, end)` within the frame, if applicable.
    pub byte_range: Option<(usize, usize)>,
    /// Detailed decoded fields for this layer.
    pub fields: Vec<LayerField>,
}

/// Structured L2–L7 dissection metadata produced for Packet Inspector rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DecodedLayers {
    /// Decoded data-link layer protocol name, if present.
    pub l2_protocol: Option<String>,
    /// Decoded network layer protocol name, if present.
    pub l3_protocol: Option<String>,
    /// Decoded transport/control layer protocol name, if present.
    pub l4_protocol: Option<String>,
    /// Decoded application layer protocol name, if identified.
    pub app_protocol: Option<String>,
    /// Byte offset immediately following the L2 header.
    pub l2_end_offset: usize,
    /// Byte offset immediately following the L3 header.
    pub l3_end_offset: usize,
    /// Byte offset immediately following the L4 header (privacy disk truncation boundary).
    pub l4_end_offset: usize,
    /// Ordered protocol tree layers from L2 through L7.
    pub layers: Vec<ProtocolLayer>,
}

/// Persisted metadata and lineage for a single captured or imported packet frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketRecord {
    /// Unique packet identifier (UUID).
    pub packet_id: String,
    /// Owning capture session ID.
    pub session_id: String,
    /// Correlated flow ID, if packet belongs to an IP/transport flow.
    pub flow_id: Option<String>,
    /// Path to the PCAPNG ring-buffer segment or imported capture file containing this packet.
    pub pcap_file: String,
    /// 1-based packet index within `pcap_file` (aligned with TShark `frame.number`).
    pub pcap_packet_index: u32,
    /// `true` once the backing PCAPNG segment has been evicted by ring-buffer retention.
    pub raw_evicted: bool,
    /// Packet capture timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Interface label on which the frame was observed.
    pub interface_name: String,
    /// Determined packet direction relative to local adapters.
    pub direction: Direction,
    /// Source MAC address, if L2 Ethernet.
    pub src_mac: Option<String>,
    /// Destination MAC address, if L2 Ethernet.
    pub dst_mac: Option<String>,
    /// Source IP address, if L3 IPv4/IPv6.
    pub src_ip: Option<String>,
    /// Destination IP address, if L3 IPv4/IPv6.
    pub dst_ip: Option<String>,
    /// Source TCP/UDP port, if L4 TCP/UDP.
    pub src_port: Option<u16>,
    /// Destination TCP/UDP port, if L4 TCP/UDP.
    pub dst_port: Option<u16>,
    /// Transport/link protocol label (e.g., `"TCP"`, `"UDP"`, `"ICMP"`, `"ARP"`).
    pub l4_protocol: String,
    /// Identified application protocol (e.g., `"DNS"`, `"TLS"`, `"HTTP"`), if known.
    pub app_protocol: Option<String>,
    /// Original on-wire frame length in bytes.
    pub orig_len: u32,
    /// Frame length captured into RAM before disk privacy truncation.
    pub captured_in_ram_len: u32,
    /// Frame length persisted on disk (clamped to `l4_end_offset` in `MetadataFirst` mode).
    pub stored_len: u32,
    /// Raw TCP header flags bitmask, if TCP.
    pub tcp_flags: Option<u16>,
    /// TCP sequence number, if TCP.
    pub seq_num: Option<u32>,
    /// TCP acknowledgment number, if TCP.
    pub ack_num: Option<u32>,
    /// SHA-256 hex digest of the L7 payload observed in RAM, if non-empty.
    pub payload_sha256: Option<String>,
    /// Concise human-readable frame summary.
    pub summary: String,
    /// Evidence source identifier (e.g., `"npcap"`, `"pcap_import"`).
    pub source: String,
    /// Confidence in the packet metadata and attribution.
    pub confidence: Confidence,
}

/// Interface-scoped bidirectional 5-tuple network flow record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowRecord {
    /// Unique flow identifier (UUID).
    pub flow_id: String,
    /// Owning capture session ID.
    pub session_id: String,
    /// Interface label keeping inner virtual VPN/loopback flows distinct from outer physical flows.
    pub interface_name: String,
    /// Protocol name (`"TCP"`, `"UDP"`, `"ICMP"`, etc.).
    pub protocol: String,
    /// Initiator or canonical first endpoint IP address.
    pub src_ip: String,
    /// Responder or canonical second endpoint IP address.
    pub dst_ip: String,
    /// Initiator/first endpoint port (0 for portless protocols).
    pub src_port: u16,
    /// Responder/second endpoint port (0 for portless protocols).
    pub dst_port: u16,
    /// First packet timestamp in nanoseconds since Unix epoch.
    pub start_ns: i64,
    /// Most recent packet timestamp in nanoseconds since Unix epoch.
    pub end_ns: i64,
    /// Transmitted bytes from initiator (`src -> dst`) perspective.
    pub bytes_tx: u64,
    /// Received bytes from responder (`dst -> src`) perspective.
    pub bytes_rx: u64,
    /// Total packets observed in this flow.
    pub packet_count: u64,
    /// Detected TCP retransmission count.
    pub retransmits: u64,
    /// Measured TCP SYN to SYN-ACK handshake latency in milliseconds, if observed.
    pub handshake_rtt_ms: Option<f64>,
    /// Tracked TCP connection state (e.g., `"SYN_SENT"`, `"ESTABLISHED"`), or `None` when inapplicable/unknown.
    pub tcp_state: Option<String>,
    /// Owning Windows process ID, or `None` when attribution is unavailable.
    pub process_id: Option<u32>,
    /// Owning process executable name, or `None` when attribution is unavailable.
    pub process_name: Option<String>,
    /// Source used for process attribution (e.g., `"iphelper"`, `"sysmon"`), or `None` when unattributed.
    pub attribution_source: Option<String>,
    /// Confidence in process attribution (`Confidence::Unknown` when unattributed).
    pub attribution_confidence: Confidence,
    /// Linked DNS query/response event ID that resolved `dst_ip`, if matched.
    pub dns_event_id: Option<String>,
    /// Confidence of the DNS-to-flow correlation link, if linked.
    pub dns_confidence: Option<Confidence>,
    /// Extracted TLS SNI hostname observed on this flow, if any.
    pub tls_sni: Option<String>,
}

impl FlowRecord {
    /// Creates a new flow record with explicitly unattributed process metadata (`None` and `Confidence::Unknown`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_unattributed(
        session_id: impl Into<String>,
        interface_name: impl Into<String>,
        protocol: impl Into<String>,
        src_ip: impl Into<String>,
        dst_ip: impl Into<String>,
        src_port: u16,
        dst_port: u16,
        start_ns: i64,
    ) -> Self {
        Self {
            flow_id: Uuid::new_v4().to_string(),
            session_id: session_id.into(),
            interface_name: interface_name.into(),
            protocol: protocol.into(),
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            src_port,
            dst_port,
            start_ns,
            end_ns: start_ns,
            bytes_tx: 0,
            bytes_rx: 0,
            packet_count: 0,
            retransmits: 0,
            handshake_rtt_ms: None,
            tcp_state: None,
            process_id: None,
            process_name: None,
            attribution_source: None,
            attribution_confidence: Confidence::Unknown,
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: None,
        }
    }
}

/// Observed DNS query or response event with resolved answers and optional process link.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsEvent {
    /// Unique DNS event identifier (UUID).
    pub dns_id: String,
    /// Owning capture session ID.
    pub session_id: String,
    /// Linked UDP/TCP DNS flow ID, if observed on the wire.
    pub flow_id: Option<String>,
    /// Event timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Queried DNS domain name.
    pub query_name: String,
    /// DNS record type (e.g., `"A"`, `"AAAA"`, `"CNAME"`, `"HTTPS"`).
    pub query_type: String,
    /// DNS response code (`0` = NOERROR, `3` = NXDOMAIN), if this event includes a response.
    pub rcode: Option<u16>,
    /// Resolved IP addresses or target strings returned in answer records.
    pub answers: Vec<String>,
    /// Query-to-response latency in milliseconds, if both query and response were seen.
    pub latency_ms: Option<f64>,
    /// Originating Windows PID if correlated via socket table or Sysmon Event 22.
    pub process_id: Option<u32>,
    /// Evidence source identifier (`"npcap"`, `"sysmon"`, `"pcap_import"`).
    pub source: String,
    /// Confidence in the parsed DNS metadata.
    pub confidence: Confidence,
}

/// Extracted TLS handshake metadata associated with a flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TlsSession {
    /// Unique TLS session identifier (UUID).
    pub tls_id: String,
    /// Parent flow ID.
    pub flow_id: String,
    /// Handshake packet timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Server Name Indication hostname from ClientHello, if present.
    pub sni: Option<String>,
    /// Negotiated or advertised TLS version (e.g., `"TLS 1.3"`, `"TLS 1.2"`).
    pub tls_version: Option<String>,
    /// Negotiated cipher suite identifier or name from ServerHello, if observed.
    pub cipher_suite: Option<String>,
    /// Application-Layer Protocol Negotiation token (e.g., `"h2"`, `"http/1.1"`).
    pub alpn: Option<String>,
    /// Measured ClientHello-to-ServerHello delta in milliseconds, if both observed.
    pub handshake_ms: Option<f64>,
    /// Evidence source identifier (`"npcap"`, `"pcap_import"`).
    pub source: String,
    /// Confidence in the extracted TLS handshake details.
    pub confidence: Confidence,
}

/// Cleartext HTTP/1.x request/response metadata record with privacy-aware `path` handling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// Unique HTTP request identifier (UUID).
    pub http_id: String,
    /// Parent flow ID.
    pub flow_id: String,
    /// Packet timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// HTTP verb (e.g., `"GET"`, `"POST"`).
    pub method: String,
    /// Extracted `Host` header value, if present.
    pub host: Option<String>,
    /// Request target path/query; strictly `None` (`null`) in `PrivacyMode::MetadataFirst`.
    pub path: Option<String>,
    /// Observed HTTP response status code, if matched.
    pub status_code: Option<u16>,
    /// Evidence source identifier (`"npcap"`, `"pcap_import"`).
    pub source: String,
    /// Confidence in the extracted HTTP metadata.
    pub confidence: Confidence,
}

/// Operating-system process metadata observed via Win32 APIs or Sysmon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    /// Unique process record identifier (UUID).
    pub record_id: String,
    /// Owning capture session ID.
    pub session_id: String,
    /// Windows process ID.
    pub pid: u32,
    /// Parent process ID, if observable.
    pub parent_pid: Option<u32>,
    /// Full executable image path, or `None` when protected/access-denied.
    pub exe_path: Option<String>,
    /// Process image basename, if known.
    pub name: Option<String>,
    /// Owning Windows account name, if known.
    pub username: Option<String>,
    /// Timestamp when this process was first observed in the session (ns).
    pub first_seen_ns: i64,
    /// Timestamp when this process was last observed in the session (ns).
    pub last_seen_ns: i64,
    /// Evidence source identifier (`"iphelper"`, `"sysmon"`).
    pub source: String,
    /// Confidence in the process metadata.
    pub confidence: Confidence,
}

/// Point-in-time OS socket entry returned by Windows IP Helper APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketSnapshot {
    /// Transport protocol (`"TCP"` or `"UDP"`).
    pub protocol: String,
    /// Bound local IP address.
    pub local_ip: String,
    /// Bound local port.
    pub local_port: u16,
    /// Connected remote IP address, or `None` for listening/unbound sockets.
    pub remote_ip: Option<String>,
    /// Connected remote port, or `None` for listening/unbound sockets.
    pub remote_port: Option<u16>,
    /// TCP MIB state (e.g., `"ESTABLISHED"`, `"LISTEN"`), or `None` for UDP.
    pub state: Option<String>,
    /// Owning process ID, if reported by IP Helper.
    pub pid: Option<u32>,
    /// Owning process image name, if accessible.
    pub process_name: Option<String>,
    /// Owning process executable path, if accessible.
    pub exe_path: Option<String>,
    /// Snapshot timestamp in nanoseconds since Unix epoch.
    pub observed_at_ns: i64,
    /// Evidence source identifier (`"iphelper"`).
    pub source: String,
    /// Confidence in the socket-to-process mapping.
    pub confidence: Confidence,
}

/// Aggregate NIC counter sample collected via unprivileged `GetIfTable2`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InterfaceThroughput {
    /// Windows interface LUID.
    pub interface_luid: u64,
    /// Windows interface index (`IF_INDEX`).
    pub interface_index: u32,
    /// Friendly interface alias (e.g., `"Wi-Fi"`, `"Ethernet"`).
    pub alias: String,
    /// Interface adapter description, if reported.
    pub description: Option<String>,
    /// Operational status label (e.g., `"Up"`, `"Down"`).
    pub oper_status: String,
    /// Cumulative inbound octets (`InOctets`).
    pub rx_bytes_total: u64,
    /// Cumulative outbound octets (`OutOctets`).
    pub tx_bytes_total: u64,
    /// Computed inbound throughput in bytes/sec across consecutive polls, if available.
    pub rx_bytes_per_sec: Option<f64>,
    /// Computed outbound throughput in bytes/sec across consecutive polls, if available.
    pub tx_bytes_per_sec: Option<f64>,
    /// Sample timestamp in nanoseconds since Unix epoch.
    pub observed_at_ns: i64,
    /// Evidence source identifier (`"iphelper_if_table"`).
    pub source: String,
    /// Confidence in the interface counter reading.
    pub confidence: Confidence,
}

/// Append-only audit entry recording control, privacy, import, and retention actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Unique audit entry identifier (UUID).
    pub audit_id: String,
    /// Action timestamp in nanoseconds since Unix epoch.
    pub timestamp_ns: i64,
    /// Windows user account executing the action.
    pub os_user: String,
    /// Machine-readable action name (e.g., `"start_capture"`, `"toggle_privacy"`, `"evict_segment"`).
    pub action: String,
    /// Structured JSON metadata explaining parameters or affected records.
    pub details_json: serde_json::Value,
}

/// Aggregate sensor health, privilege status, and capture drop telemetry for the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorHealth {
    /// Current operating mode (`live_npcap`, `pcap_import`, or `socket_only`).
    pub capture_mode: CaptureMode,
    /// Whether the host process or active capture worker has Administrator privileges.
    pub is_elevated: bool,
    /// Human-readable Npcap capture status.
    pub npcap_status: String,
    /// Human-readable IP Helper poller status.
    pub ip_helper_status: String,
    /// Honest Sysmon access status (e.g., `"Active"` or `"Unavailable — requires Administrator"`).
    pub sysmon_status: String,
    /// Whether `tshark.exe` was located on the system.
    pub tshark_available: bool,
    /// Resolved path to `tshark.exe`, if available.
    pub tshark_path: Option<String>,
    /// Current bytes occupied by retained PCAPNG ring-buffer segments on disk.
    pub ring_buffer_bytes_used: u64,
    /// Configured maximum PCAPNG ring-buffer size in bytes.
    pub ring_buffer_bytes_cap: u64,
    /// Number of PCAPNG segments currently retained on disk.
    pub ring_buffer_segments: u32,
    /// Total packets received across active/recent Npcap adapters.
    pub packets_received_total: u64,
    /// Total packets dropped by Npcap kernel buffers (`ps_drop`).
    pub packets_dropped_total: u64,
    /// Total packets dropped by interface drivers (`ps_ifdrop`).
    pub if_dropped_total: u64,
    /// Total packets dropped by bounded internal IPC/processing queues.
    pub channel_dropped_total: u64,
    /// Per-adapter capture statistics.
    pub adapters: Vec<AdapterCaptureStats>,
}

/// User-configurable capture, privacy, and bounded retention settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    /// Privacy mode governing disk truncation and HTTP URL redaction.
    pub privacy_mode: PrivacyMode,
    /// Maximum byte size per PCAPNG ring-buffer segment before rotation.
    pub pcap_segment_max_bytes: u64,
    /// Maximum number of PCAPNG ring-buffer segments retained across sessions.
    pub pcap_max_segments: u32,
    /// Maximum packet metadata rows retained in SQLite before pruning oldest packets.
    pub max_packet_rows: u64,
    /// Snaplen used in RAM during live capture so full TLS 1.3 PQ ClientHellos are dissected.
    pub in_ram_snaplen: u32,
    /// Whether unprivileged `SocketOnly` mode persists periodic socket snapshots to SQLite.
    pub record_socket_history: bool,
    /// Optional global BPF filter applied when adapters omit a per-adapter filter.
    pub global_bpf_filter: Option<String>,
    /// Saved adapter selection and per-adapter BPF/promiscuous preferences.
    pub selected_adapters: Vec<AdapterCaptureConfig>,
    /// Optional user-specified path to `tshark.exe`.
    pub tshark_path_override: Option<String>,
    /// Optional directory containing MaxMind `GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb`.
    pub geoip_dir: Option<String>,
    /// Explicit user opt-in for external RDAP, RIPEstat, and RIPE Atlas lookups.
    pub online_enrichment_opt_in: bool,
    /// Optional RIPE Atlas API key for launching or querying private measurements.
    pub ripe_atlas_api_key: Option<String>,
    /// Maximum TTL hops for active ICMP traceroute probes.
    pub traceroute_max_hops: u8,
    /// Per-probe timeout in milliseconds for active traceroute probes.
    pub traceroute_timeout_ms: u32,
    /// Optional explicit path override for Suricata binary (`suricata.exe`).
    #[serde(default)]
    pub suricata_path_override: Option<String>,
    /// Optional explicit path override for Zeek binary (`zeek.exe`).
    #[serde(default)]
    pub zeek_path_override: Option<String>,
    /// Optional explicit path to a Suricata rules file or directory for CLI PCAP scans.
    #[serde(default)]
    pub suricata_rules_path: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            privacy_mode: PrivacyMode::MetadataFirst,
            pcap_segment_max_bytes: 50 * 1024 * 1024,
            pcap_max_segments: 10,
            max_packet_rows: 250_000,
            in_ram_snaplen: 16_384,
            record_socket_history: false,
            global_bpf_filter: None,
            selected_adapters: Vec::new(),
            tshark_path_override: None,
            geoip_dir: None,
            online_enrichment_opt_in: false,
            ripe_atlas_api_key: None,
            traceroute_max_hops: 30,
            traceroute_timeout_ms: 1500,
            suricata_path_override: None,
            zeek_path_override: None,
            suricata_rules_path: None,
        }
    }
}

/// Outcome of reading raw stored bytes for a packet from disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PacketReadResult {
    /// Frame bytes were read cleanly from the PCAPNG segment or verified imported capture.
    Available {
        /// Stored frame bytes (truncated to L4 header in `MetadataFirst` mode).
        bytes: Vec<u8>,
        /// Original wire frame length.
        orig_len: u32,
        /// Stored byte length on disk.
        stored_len: u32,
        /// `true` when packet bytes on disk were truncated at the L4 header boundary by `PrivacyMode::MetadataFirst`.
        truncated_by_privacy: bool,
    },
    /// Backing PCAPNG segment was evicted by ring-buffer retention.
    Evicted,
    /// Imported source file is missing or failed SHA-256 / byte-length verification.
    SourceMissingOrModified,
}

/// Submarine cable system metadata with approximate coordinates (strictly estimated context).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmarineCable {
    pub cable_id: String,
    pub name: String,
    pub region: String,
    pub landing_countries: Vec<String>,
    /// Coordinates as `[lon, lat]` pairs in GeoJSON order.
    pub coordinates: Vec<[f64; 2]>,
}

/// Discovered network or host component role in Stage 2 topologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeviceType {
    LocalHost,
    Adapter,
    Switch,
    AccessPoint,
    Firewall,
    Router,
    Gateway,
    LanNeighbor,
    TransitHop,
    InternetExchange,
    CdnEdge,
    CloudServer,
    #[default]
    Unknown,
}

/// Logical layer classification for Stage 2 topology links.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TopologyLayer {
    Physical,
    #[default]
    Network,
    Service,
}

/// Operational status of a topology link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LinkStatus {
    Up,
    Down,
    #[default]
    Unknown,
}

/// Active route probe mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProtocol {
    #[default]
    Icmp,
    RipeAtlas,
}

/// Discovered host, adapter, switch, AP, gateway, LAN neighbor, transit router, IXP, or destination node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Device {
    pub device_id: String,
    pub device_type: DeviceType,
    pub name: Option<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub mac_addresses: Vec<String>,
    pub ips: Vec<String>,
    pub rdns_hostname: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub country: Option<String>,
    pub serial_number: Option<String>,
    pub firmware: Option<String>,
    pub site: Option<String>,
    pub rack: Option<String>,
    pub uptime_seconds: Option<u64>,
    pub discovery_method: String,
    pub confidence: Confidence,
    pub first_seen_ns: i64,
    pub last_seen_ns: i64,
    pub missing_notes: Vec<String>,
}

/// Directed edge connecting two discovered devices in a topology layer.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkRecord {
    pub link_id: String,
    pub layer: TopologyLayer,
    pub src_device_id: String,
    pub dst_device_id: String,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    pub vlan_id: Option<u16>,
    pub speed_bps: Option<u64>,
    pub medium: Option<String>,
    pub status: LinkStatus,
    pub rtt_ms: Option<f64>,
    pub estimated: bool,
    pub cable_name: Option<String>,
    pub confidence: Confidence,
    pub source: String,
}

/// Link-layer discovery protocol variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum L2DiscoveryProtocol {
    Lldp,
    Cdp,
}

/// Intermediate dissected LLDP/CDP payload returned by the packet decoder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedL2Discovery {
    pub protocol: L2DiscoveryProtocol,
    pub chassis_id: Option<String>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
    pub port_id: Option<String>,
    pub port_description: Option<String>,
    pub management_ip: Option<String>,
    pub native_vlan: Option<u16>,
    pub capabilities: Vec<String>,
}

/// Persisted passive L2 discovery frame event observed on the wire or in an imported PCAP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct L2DiscoveryEvent {
    pub event_id: String,
    pub session_id: String,
    pub packet_id: String,
    pub interface_name: String,
    pub protocol: L2DiscoveryProtocol,
    pub src_mac: String,
    pub chassis_id: Option<String>,
    pub system_name: Option<String>,
    pub system_description: Option<String>,
    pub port_id: Option<String>,
    pub port_description: Option<String>,
    pub management_ip: Option<String>,
    pub native_vlan: Option<u16>,
    pub capabilities: Vec<String>,
    pub observed_at_ns: i64,
    pub confidence: Confidence,
}

/// Interface/port metadata and counters polled from SNMP `IF-MIB` / `ifXTable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInterface {
    pub interface_key: String,
    pub device_id: String,
    pub if_index: u32,
    pub name: String,
    pub description: Option<String>,
    pub mac_address: Option<String>,
    pub speed_bps: Option<u64>,
    pub admin_status: String,
    pub oper_status: String,
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub vlan_id: Option<u16>,
    pub duplex: Option<String>,
    pub source: String,
    pub confidence: Confidence,
    pub observed_at_ns: i64,
}

/// Operator-configured SNMPv2c device target for explicit opt-in polling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnmpTargetConfig {
    pub target_id: String,
    pub host: String,
    pub port: u16,
    pub community: String,
    pub label: Option<String>,
    pub enabled: bool,
    pub timeout_ms: u32,
    pub last_polled_ns: Option<i64>,
    pub last_status: Option<String>,
}

/// Result returned by a single SNMPv2c device poll cycle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnmpPollResult {
    pub target_id: String,
    pub device: Device,
    pub interfaces: Vec<DeviceInterface>,
    pub lldp_neighbors: Vec<L2DiscoveryEvent>,
    pub polled_at_ns: i64,
}

/// Imported CMDB / asset manifest record for physical infrastructure correlation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryAsset {
    pub asset_id: String,
    pub hostname: Option<String>,
    pub ip_address: Option<String>,
    pub mac_address: Option<String>,
    pub device_type: Option<DeviceType>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub serial_number: Option<String>,
    pub site: Option<String>,
    pub rack: Option<String>,
    pub owner: Option<String>,
    pub notes: Option<String>,
    pub imported_at_ns: i64,
}

/// Normalizes colon, dash, or Cisco dot-hex MAC strings into lowercase `"aa:bb:cc:dd:ee:ff"`.
pub fn normalize_mac_address(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let hex: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    let stripped_only_delims = trimmed
        .chars()
        .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '-' || c == '.');
    if !stripped_only_delims {
        return None;
    }
    Some(format!(
        "{}:{}:{}:{}:{}:{}",
        &hex[0..2],
        &hex[2..4],
        &hex[4..6],
        &hex[6..8],
        &hex[8..10],
        &hex[10..12]
    ))
}

/// Geographic, ASN, and CDN/IXP enrichment for an IP address (never fabricated when absent).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeoRecord {
    pub ip: String,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub accuracy_radius_km: Option<u32>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub cdn_provider: Option<String>,
    pub ixp_name: Option<String>,
    pub is_anycast_or_cdn: bool,
    pub is_private_or_reserved: bool,
    pub source: String,
    pub confidence: Confidence,
    pub observed_at_ns: i64,
}

/// Single TTL hop in a traced route (`hop_ip == None` when no router replied).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteHop {
    pub hop_id: String,
    pub trace_id: String,
    pub ttl: u8,
    pub hop_ip: Option<String>,
    pub rdns_hostname: Option<String>,
    pub rtt_min_ms: Option<f64>,
    pub rtt_avg_ms: Option<f64>,
    pub rtt_max_ms: Option<f64>,
    pub probes_sent: u8,
    pub probes_received: u8,
    pub is_unknown_hop: bool,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub geo: Option<GeoRecord>,
    pub estimated_cable: Option<String>,
    pub ixp_name: Option<String>,
    pub confidence: Confidence,
}

impl RouteHop {
    /// Constructs an honest placeholder for a TTL where no router replied.
    pub fn unknown_hop(trace_id: impl Into<String>, ttl: u8) -> Self {
        Self {
            hop_id: Uuid::new_v4().to_string(),
            trace_id: trace_id.into(),
            ttl,
            hop_ip: None,
            rdns_hostname: None,
            rtt_min_ms: None,
            rtt_avg_ms: None,
            rtt_max_ms: None,
            probes_sent: 0,
            probes_received: 0,
            is_unknown_hop: true,
            asn: None,
            as_org: None,
            geo: None,
            estimated_cable: None,
            ixp_name: None,
            confidence: Confidence::Unknown,
        }
    }
}

/// Complete hop-by-hop route trace toward a target endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteTrace {
    pub trace_id: String,
    pub session_id: Option<String>,
    pub flow_id: Option<String>,
    pub target_ip: String,
    pub target_host: Option<String>,
    pub probe_protocol: ProbeProtocol,
    pub tcp_reachable: Option<bool>,
    pub tcp_probe_port: Option<u16>,
    pub tcp_connect_ms: Option<f64>,
    pub max_hops: u8,
    pub reached_target: bool,
    pub asymmetric_divergence: bool,
    pub divergence_note: Option<String>,
    pub started_at_ns: i64,
    pub ended_at_ns: i64,
    pub source: String,
    pub hops: Vec<RouteHop>,
}

/// Local routing table gateway / subnet entry from Windows `GetIpForwardTable2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRoute {
    pub interface_luid: u64,
    pub interface_alias: String,
    pub destination_prefix: String,
    pub next_hop: Option<String>,
    pub metric: u32,
    pub is_default: bool,
    pub observed_at_ns: i64,
}

/// Local ARP/NDP neighbor entry from Windows `GetIpNetTable2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanNeighbor {
    pub interface_luid: u64,
    pub interface_alias: String,
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub vendor: Option<String>,
    pub state: String,
    pub is_router: bool,
    pub observed_at_ns: i64,
}

/// Observed IP-to-MAC change on the local LAN across discovery polls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpConflict {
    pub conflict_id: String,
    pub interface_luid: u64,
    pub interface_alias: String,
    pub ip_address: String,
    pub previous_mac: String,
    pub observed_mac: String,
    pub detected_at_ns: i64,
    pub source: String,
    pub confidence: Confidence,
}

/// Snapshot of local gateways, LAN ARP/NDP neighbors, and detected MAC conflicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanDiscoverySnapshot {
    pub observed_at_ns: i64,
    pub gateways: Vec<GatewayRoute>,
    pub neighbors: Vec<LanNeighbor>,
    pub arp_conflicts: Vec<ArpConflict>,
    pub source: String,
}

/// Layered physical, network, and service topology graph built from observed evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyGraph {
    pub generated_at_ns: i64,
    pub devices: Vec<Device>,
    pub links: Vec<LinkRecord>,
    pub arp_conflicts: Vec<ArpConflict>,
    pub active_traces: Vec<RouteTrace>,
}

/// Severity assigned to a security alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

/// Analyst triage lifecycle state for an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    #[default]
    Open,
    Confirmed,
    Benign,
    Resolved,
}

/// Sensor or engine that produced an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AlertSource {
    #[default]
    NativeRule,
    Behavioral,
    Sysmon,
    Suricata,
    Zeek,
}

/// MITRE ATT&CK tactic/technique context attached to a rule or alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreMapping {
    pub tactic: String,
    pub technique_id: String,
    pub technique_name: String,
}

/// Configurable built-in detection rule entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRule {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub severity: AlertSeverity,
    pub enabled: bool,
    pub mitre: Option<MitreMapping>,
    pub source: AlertSource,
}

/// Evidence-backed security alert generated by native rules, Sysmon, Suricata, or Zeek.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub alert_id: String,
    pub session_id: Option<String>,
    pub fingerprint: String,
    pub title: String,
    pub description: String,
    pub severity: AlertSeverity,
    pub status: AlertStatus,
    pub source: AlertSource,
    pub rule_id: String,
    pub mitre: Option<MitreMapping>,
    pub confidence: Confidence,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub protocol: Option<String>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub flow_ids: Vec<String>,
    pub packet_ids: Vec<String>,
    pub dns_ids: Vec<String>,
    pub conflict_ids: Vec<String>,
    pub evidence_summary: String,
    pub analyst_note: Option<String>,
    pub observed_at_ns: i64,
    pub updated_at_ns: i64,
}

/// Query filter for listing alerts in the Alert Center UI.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertFilter {
    pub session_id: Option<String>,
    pub severity: Option<AlertSeverity>,
    pub status: Option<AlertStatus>,
    pub source: Option<AlertSource>,
    pub search: Option<String>,
    pub limit: Option<u32>,
}

/// Per-host rolling outbound traffic baseline used for anomaly detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostBaseline {
    pub baseline_key: String,
    pub host_ip: String,
    pub flow_count: u64,
    pub avg_bytes_tx: f64,
    pub max_bytes_tx: u64,
    pub known_dst_ips: Vec<String>,
    pub updated_at_ns: i64,
}

/// Runtime availability probe result for optional external Suricata and Zeek binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalIdsAvailability {
    pub suricata_available: bool,
    pub suricata_path: Option<String>,
    pub suricata_status: String,
    pub zeek_available: bool,
    pub zeek_path: Option<String>,
    pub zeek_status: String,
}

/// Summary of alerts imported from a Suricata EVE JSON or Zeek log file/run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsImportResult {
    pub source: AlertSource,
    pub alerts_imported: usize,
    pub skipped_lines: usize,
    pub alerts: Vec<AlertRecord>,
}

/// Classification of an anonymizer, relay, or cloud-storage destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnonymizerKind {
    #[default]
    None,
    Vpn,
    TorExit,
    Proxy,
    Datacenter,
    CloudStorage,
    Unknown,
}

/// Imported offline anonymizer / Tor exit / VPN IP or CIDR entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymizerEntry {
    pub entry_key: String,
    pub ip_or_cidr: String,
    pub kind: AnonymizerKind,
    pub label: Option<String>,
    pub source: String,
    pub imported_at_ns: i64,
}

/// Structural role of a hop inside an ANON TRACE chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnonHopRole {
    LocalEndpoint,
    VirtualTunnel,
    OuterRelay,
    InferredRelay,
    OpaqueBoundary,
    FinalDestination,
}

/// Single visible, inferred, or explicitly opaque hop in an ANON TRACE report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonTraceHop {
    pub role: AnonHopRole,
    pub label: String,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub provider: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub interface_name: Option<String>,
    pub confidence: Confidence,
    pub evidence_note: String,
    pub is_opaque: bool,
}

/// Process-scoped file-access metadata event (from operator-imported CSV/JSON or Sysmon Event 11 logs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAccessEvent {
    pub event_id: String,
    pub timestamp_ns: i64,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub file_path: String,
    pub action: String,
    pub size_bytes: Option<u64>,
    pub sha256: Option<String>,
    pub source: String,
}

/// Multi-hop ANON TRACE visibility report (never claims to deanonymize encrypted tunnels).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonTraceReport {
    pub flow_id: String,
    pub session_id: String,
    pub detected_kind: AnonymizerKind,
    pub tunnel_protocol: Option<String>,
    pub virtual_adapter: Option<String>,
    pub last_observed_host: String,
    pub inferred_relay: Option<String>,
    pub final_visible_destination: Option<String>,
    pub outer_flow_id: Option<String>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub file_events: Vec<FileAccessEvent>,
    pub unknowns: Vec<String>,
    pub confidence: Confidence,
    pub hops: Vec<AnonTraceHop>,
    pub observed_at_ns: i64,
}

/// Correlated outbound transfer / potential data-leak investigation record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataLeakIncident {
    pub incident_id: String,
    pub session_id: String,
    pub flow_id: String,
    pub title: String,
    pub risk_level: AlertSeverity,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub sni: Option<String>,
    pub provider: Option<String>,
    pub anonymizer_kind: AnonymizerKind,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub duration_ms: f64,
    pub baseline_ratio: Option<f64>,
    pub process_id: Option<u32>,
    pub process_name: Option<String>,
    pub parent_process_name: Option<String>,
    pub correlated_files: Vec<FileAccessEvent>,
    pub dns_query: Option<String>,
    pub unknowns: Vec<String>,
    pub confidence: Confidence,
    pub observed_at_ns: i64,
}

/// Filter criteria for querying correlated [`DataLeakIncident`] items.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakReportFilter {
    pub session_id: Option<String>,
    pub min_bytes_tx: Option<u64>,
    pub anonymizer_only: Option<bool>,
    pub search: Option<String>,
    pub limit: Option<u32>,
}

/// Lifecycle state for a tracked network/security incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    #[default]
    Open,
    Acknowledged,
    Investigating,
    Mitigated,
    Resolved,
}

/// Event category inside an incident's chronological replay timeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentEventKind {
    Detected,
    OutageCheck,
    Acknowledged,
    Note,
    CommitLink,
    IntegrationSync,
    StatusChange,
    Postmortem,
    AlertLinked,
    Recovered,
}

/// Single timestamped entry inside an [`IncidentRecord`]'s timeline replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentTimelineEvent {
    pub event_id: String,
    pub incident_id: String,
    pub timestamp_ns: i64,
    pub kind: IncidentEventKind,
    pub actor: String,
    pub message: String,
    pub reference_id: Option<String>,
}

/// Topology-derived blast radius computed strictly from observed graph links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlastRadiusSummary {
    pub root_device_id: String,
    pub root_label: String,
    pub impacted_device_ids: Vec<String>,
    pub impacted_device_names: Vec<String>,
    pub impacted_countries: Vec<String>,
    pub impacted_services: Vec<String>,
}

/// External commit reference linked to an incident timeline (read-only GitHub sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCommitRef {
    pub sha: String,
    pub message: String,
    pub author: String,
    pub url: Option<String>,
    pub timestamp: Option<String>,
}

/// Tracked incident record combining outages, linked alerts, blast radius, replay timeline, and postmortem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub incident_id: String,
    pub title: String,
    pub summary: String,
    pub severity: AlertSeverity,
    pub status: IncidentStatus,
    pub target_ip: Option<String>,
    pub affected_device_ids: Vec<String>,
    pub affected_flow_ids: Vec<String>,
    pub linked_alert_ids: Vec<String>,
    pub commit_refs: Vec<ExternalCommitRef>,
    pub external_refs: Vec<String>,
    pub postmortem_note: Option<String>,
    pub blast_radius: Option<BlastRadiusSummary>,
    pub created_at_ns: i64,
    pub updated_at_ns: i64,
    pub resolved_at_ns: Option<i64>,
    pub timeline: Vec<IncidentTimelineEvent>,
}

/// Outcome classification of a dual ICMP + TCP outage check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutageHealthStatus {
    Healthy,
    Degraded,
    IcmpFilteredTcpUp,
    Unreachable,
}

/// Dual-method outage confirmation result distinguishing ICMP filtering from real outages.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutageCheckResult {
    pub target_ip: String,
    pub tcp_port: Option<u16>,
    pub icmp_reachable: bool,
    pub icmp_rtt_ms: Option<f64>,
    pub tcp_reachable: Option<bool>,
    pub tcp_connect_ms: Option<f64>,
    pub status: OutageHealthStatus,
    pub diagnosis: String,
    pub checked_at_ns: i64,
}

/// Supported explicit opt-in external incident/ChatOps integration types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationKind {
    Github,
    Jira,
    Pagerduty,
    SlackWebhook,
    TeamsWebhook,
}

/// Operator-configured opt-in integration record (tokens/webhooks are masked in audits & UI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationConfig {
    pub integration_id: String,
    pub kind: IntegrationKind,
    pub name: String,
    pub base_url: Option<String>,
    pub project_or_repo: Option<String>,
    pub token_or_webhook: String,
    pub enabled: bool,
    pub read_only: bool,
    pub last_sync_ns: Option<i64>,
    pub last_status: Option<String>,
}

/// Result returned from a read-only external integration sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrationSyncResult {
    pub integration_id: String,
    pub kind: IntegrationKind,
    pub items_fetched: usize,
    pub summary: String,
    pub commits: Vec<ExternalCommitRef>,
    pub external_refs: Vec<String>,
    pub synced_at_ns: i64,
}

/// Complete forensic drill-down payload returned for the Evidence Microscope drawer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowEvidence {
    /// Target bidirectional flow summary.
    pub flow: FlowRecord,
    /// Linked owning process record, if observed.
    pub process: Option<ProcessRecord>,
    /// Linked parent process record, if observable.
    pub parent_process: Option<ProcessRecord>,
    /// Linked DNS queries/responses correlated with this flow.
    pub dns_events: Vec<DnsEvent>,
    /// Extracted TLS handshake sessions observed on this flow.
    pub tls_sessions: Vec<TlsSession>,
    /// Extracted HTTP requests observed on this flow (`path` redacted in `MetadataFirst`).
    pub http_requests: Vec<HttpRequest>,
    /// Number of packet records currently stored in SQLite for this flow.
    pub packet_count_stored: u64,
    /// Explicit explanations for any unobserved or missing evidence fields.
    pub missing_evidence_notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_enforce_metadata_first_privacy() {
        let s = AppSettings::default();
        assert_eq!(s.privacy_mode, PrivacyMode::MetadataFirst);
        assert_eq!(s.pcap_segment_max_bytes, 50 * 1024 * 1024);
        assert_eq!(s.pcap_max_segments, 10);
        assert_eq!(s.max_packet_rows, 250_000);
        assert!(s.in_ram_snaplen >= 16_384);
        assert!(!s.record_socket_history);
    }

    #[test]
    fn flow_unknown_attribution_defaults_to_none_and_unknown() {
        let f = FlowRecord::new_unattributed(
            "sess-1",
            "Wi-Fi",
            "TCP",
            "10.0.0.2",
            "1.1.1.1",
            50000,
            443,
            1_000,
        );
        assert!(!f.flow_id.is_empty());
        assert_eq!(f.session_id, "sess-1");
        assert_eq!(f.interface_name, "Wi-Fi");
        assert_eq!(f.protocol, "TCP");
        assert_eq!(f.src_ip, "10.0.0.2");
        assert_eq!(f.dst_ip, "1.1.1.1");
        assert_eq!(f.src_port, 50000);
        assert_eq!(f.dst_port, 443);
        assert_eq!(f.start_ns, 1_000);
        assert_eq!(f.end_ns, 1_000);
        assert_eq!(f.bytes_tx, 0);
        assert_eq!(f.bytes_rx, 0);
        assert_eq!(f.packet_count, 0);
        assert_eq!(f.retransmits, 0);
        assert_eq!(f.process_id, None);
        assert_eq!(f.process_name, None);
        assert_eq!(f.attribution_source, None);
        assert_eq!(f.attribution_confidence, Confidence::Unknown);
        assert_eq!(f.handshake_rtt_ms, None);
        assert_eq!(f.tcp_state, None);
        assert_eq!(f.dns_event_id, None);
        assert_eq!(f.dns_confidence, None);
        assert_eq!(f.tls_sni, None);
    }

    #[test]
    fn app_settings_json_round_trip_and_serde_defaults() {
        let defaults = AppSettings::default();
        let json = serde_json::to_string(&defaults).unwrap();
        let round_trip: AppSettings = serde_json::from_str(&json).unwrap();
        assert_eq!(round_trip, defaults);

        let partial: AppSettings = serde_json::from_str(r#"{"max_packet_rows": 12345}"#).unwrap();
        assert_eq!(partial.max_packet_rows, 12345);
        assert_eq!(partial.privacy_mode, PrivacyMode::MetadataFirst);
        assert_eq!(partial.pcap_segment_max_bytes, 50 * 1024 * 1024);
        assert_eq!(partial.pcap_max_segments, 10);
        assert_eq!(partial.in_ram_snaplen, 16_384);
        assert!(!partial.record_socket_history);
    }

    #[test]
    fn round_trip_json_preserves_unknown_confidence_and_nullable_fields() {
        assert_eq!(
            serde_json::to_string(&Confidence::Unknown).unwrap(),
            "\"unknown\""
        );
        assert_eq!(
            serde_json::to_string(&Direction::Unknown).unwrap(),
            "\"unknown\""
        );
        assert_eq!(
            serde_json::to_string(&PrivacyMode::MetadataFirst).unwrap(),
            "\"metadata_first\""
        );
        assert_eq!(
            serde_json::to_string(&CaptureMode::SocketOnly).unwrap(),
            "\"socket_only\""
        );
        assert_eq!(
            serde_json::to_string(&LinkType::RawIp).unwrap(),
            "\"raw_ip\""
        );

        let flow = FlowRecord::new_unattributed(
            "sess-rt",
            "Tailscale",
            "UDP",
            "100.64.0.1",
            "8.8.8.8",
            53124,
            53,
            42_000,
        );
        let flow_value = serde_json::to_value(&flow).unwrap();
        assert_eq!(flow_value["attribution_confidence"], "unknown");
        assert!(flow_value["process_id"].is_null());
        assert!(flow_value["process_name"].is_null());
        assert!(flow_value["attribution_source"].is_null());
        assert!(flow_value["handshake_rtt_ms"].is_null());
        assert!(flow_value["dns_event_id"].is_null());
        assert!(flow_value["tls_sni"].is_null());

        let flow_round_trip: FlowRecord = serde_json::from_value(flow_value).unwrap();
        assert_eq!(flow_round_trip, flow);

        let evidence = FlowEvidence {
            flow: flow.clone(),
            process: None,
            parent_process: None,
            dns_events: vec![DnsEvent {
                dns_id: "dns-1".to_string(),
                session_id: "sess-rt".to_string(),
                flow_id: Some(flow.flow_id.clone()),
                timestamp_ns: 42_000,
                query_name: "dns.google".to_string(),
                query_type: "A".to_string(),
                rcode: Some(0),
                answers: vec!["8.8.8.8".to_string()],
                latency_ms: None,
                process_id: None,
                source: "npcap".to_string(),
                confidence: Confidence::Estimated,
            }],
            tls_sessions: vec![],
            http_requests: vec![HttpRequest {
                http_id: "http-1".to_string(),
                flow_id: flow.flow_id.clone(),
                timestamp_ns: 43_000,
                method: "GET".to_string(),
                host: Some("example.com".to_string()),
                path: None,
                status_code: None,
                source: "npcap".to_string(),
                confidence: Confidence::Exact,
            }],
            packet_count_stored: 1,
            missing_evidence_notes: vec!["PID unknown".to_string()],
        };
        let ev_json = serde_json::to_string(&evidence).unwrap();
        let ev_back: FlowEvidence = serde_json::from_str(&ev_json).unwrap();
        assert_eq!(ev_back, evidence);

        let read_evicted = PacketReadResult::Evicted;
        let read_evicted_json = serde_json::to_string(&read_evicted).unwrap();
        assert_eq!(read_evicted_json, "{\"status\":\"evicted\"}");
        let read_evicted_back: PacketReadResult =
            serde_json::from_str(&read_evicted_json).unwrap();
        assert_eq!(read_evicted_back, PacketReadResult::Evicted);

        let read_avail = PacketReadResult::Available {
            bytes: vec![0x45, 0x00],
            orig_len: 128,
            stored_len: 54,
            truncated_by_privacy: true,
        };
        let read_avail_back: PacketReadResult =
            serde_json::from_str(&serde_json::to_string(&read_avail).unwrap()).unwrap();
        assert_eq!(read_avail_back, read_avail);
    }

    #[test]
    fn link_type_dlt_mapping_distinguishes_supported_and_unsupported_dlts() {
        assert_eq!(LinkType::from_dlt(1), LinkType::Ethernet);
        assert_eq!(LinkType::from_dlt(0), LinkType::Null);
        assert_eq!(LinkType::from_dlt(108), LinkType::Loop);
        assert_eq!(LinkType::from_dlt(101), LinkType::RawIp);
        assert_eq!(LinkType::from_dlt(12), LinkType::RawIp);
        assert_eq!(LinkType::from_dlt(105), LinkType::Unsupported);

        assert!(LinkType::Ethernet.is_supported());
        assert!(LinkType::Null.is_supported());
        assert!(LinkType::Loop.is_supported());
        assert!(LinkType::RawIp.is_supported());
        assert!(!LinkType::Unsupported.is_supported());

        assert_eq!(LinkType::Ethernet.to_pcapng_linktype(), Some(1));
        assert_eq!(LinkType::Null.to_pcapng_linktype(), Some(0));
        assert_eq!(LinkType::Loop.to_pcapng_linktype(), Some(108));
        assert_eq!(LinkType::RawIp.to_pcapng_linktype(), Some(101));
        assert_eq!(LinkType::Unsupported.to_pcapng_linktype(), None);
    }

    #[test]
    fn remaining_stage1_entities_round_trip_json_and_error_display() {
        let adapter_info = AdapterInfo {
            id: r"\Device\NPF_{1234}".to_string(),
            name: "Wi-Fi".to_string(),
            description: Some("Intel Wi-Fi 6".to_string()),
            link_type: LinkType::Ethernet,
            raw_link_type: 1,
            supported: true,
            is_loopback: false,
            is_up: true,
            mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
            ip_addresses: vec!["192.168.1.10".to_string()],
        };
        let adapter_info_back: AdapterInfo =
            serde_json::from_str(&serde_json::to_string(&adapter_info).unwrap()).unwrap();
        assert_eq!(adapter_info_back, adapter_info);

        let adapter_cfg = AdapterCaptureConfig {
            id: adapter_info.id.clone(),
            name: adapter_info.name.clone(),
            link_type: LinkType::Ethernet,
            bpf_filter: Some("tcp port 443".to_string()),
            promiscuous: true,
        };
        let adapter_cfg_back: AdapterCaptureConfig =
            serde_json::from_str(&serde_json::to_string(&adapter_cfg).unwrap()).unwrap();
        assert_eq!(adapter_cfg_back, adapter_cfg);

        let stats = AdapterCaptureStats {
            adapter_id: adapter_cfg.id.clone(),
            adapter_name: adapter_cfg.name.clone(),
            link_type: LinkType::Ethernet,
            bpf_filter: adapter_cfg.bpf_filter.clone(),
            packets_received: 100,
            packets_dropped: 2,
            if_dropped: 0,
            channel_dropped: 3,
            bytes_received: 65_536,
            last_error: None,
        };
        assert_eq!(stats.channel_dropped, 3);
        let legacy_stats: AdapterCaptureStats = serde_json::from_str(
            r#"{"adapter_id":"id","adapter_name":"Wi-Fi","link_type":"ethernet","bpf_filter":null,"packets_received":1,"packets_dropped":0,"if_dropped":0,"bytes_received":64,"last_error":null}"#,
        )
        .expect("legacy AdapterCaptureStats JSON without channel_dropped must deserialize with 0");
        assert_eq!(legacy_stats.channel_dropped, 0);

        let session = CaptureSession {
            session_id: "sess-1".to_string(),
            mode: CaptureMode::LiveNpcap,
            adapters: vec![stats.clone()],
            privacy_mode: PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000_000,
            ended_at_ns: None,
        };
        let session_back: CaptureSession =
            serde_json::from_str(&serde_json::to_string(&session).unwrap()).unwrap();
        assert_eq!(session_back, session);

        let layers = DecodedLayers {
            l2_protocol: Some("Ethernet II".to_string()),
            l3_protocol: Some("IPv4".to_string()),
            l4_protocol: Some("TCP".to_string()),
            app_protocol: Some("TLS".to_string()),
            l2_end_offset: 14,
            l3_end_offset: 34,
            l4_end_offset: 54,
            layers: vec![ProtocolLayer {
                layer_name: "Ethernet II".to_string(),
                summary: "Src aa:bb -> Dst 11:22".to_string(),
                byte_range: Some((0, 14)),
                fields: vec![LayerField {
                    name: "EtherType".to_string(),
                    value: "0x0800".to_string(),
                }],
            }],
        };
        let layers_back: DecodedLayers =
            serde_json::from_str(&serde_json::to_string(&layers).unwrap()).unwrap();
        assert_eq!(layers_back, layers);

        let packet = PacketRecord {
            packet_id: "pkt-1".to_string(),
            session_id: "sess-1".to_string(),
            flow_id: Some("flow-1".to_string()),
            pcap_file: "seg_0001.pcapng".to_string(),
            pcap_packet_index: 1,
            raw_evicted: false,
            timestamp_ns: 1_000_100,
            interface_name: "Wi-Fi".to_string(),
            direction: Direction::Egress,
            src_mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            dst_mac: Some("11:22:33:44:55:66".to_string()),
            src_ip: Some("192.168.1.10".to_string()),
            dst_ip: Some("1.1.1.1".to_string()),
            src_port: Some(50000),
            dst_port: Some(443),
            l4_protocol: "TCP".to_string(),
            app_protocol: Some("TLS".to_string()),
            orig_len: 512,
            captured_in_ram_len: 512,
            stored_len: 54,
            tcp_flags: Some(0x02),
            seq_num: Some(100),
            ack_num: None,
            payload_sha256: Some("deadbeef".to_string()),
            summary: "TCP 50000 -> 443 [SYN]".to_string(),
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        };
        let packet_back: PacketRecord =
            serde_json::from_str(&serde_json::to_string(&packet).unwrap()).unwrap();
        assert_eq!(packet_back, packet);

        let tls = TlsSession {
            tls_id: "tls-1".to_string(),
            flow_id: "flow-1".to_string(),
            timestamp_ns: 1_000_200,
            sni: Some("example.org".to_string()),
            tls_version: Some("TLS 1.3".to_string()),
            cipher_suite: Some("TLS_AES_128_GCM_SHA256".to_string()),
            alpn: Some("h2".to_string()),
            handshake_ms: Some(12.5),
            source: "npcap".to_string(),
            confidence: Confidence::Exact,
        };
        let tls_back: TlsSession =
            serde_json::from_str(&serde_json::to_string(&tls).unwrap()).unwrap();
        assert_eq!(tls_back, tls);

        let proc_rec = ProcessRecord {
            record_id: "proc-1".to_string(),
            session_id: "sess-1".to_string(),
            pid: 4242,
            parent_pid: Some(1000),
            exe_path: None,
            name: Some("curl.exe".to_string()),
            username: None,
            first_seen_ns: 1_000_000,
            last_seen_ns: 1_000_500,
            source: "iphelper".to_string(),
            confidence: Confidence::Verified,
        };
        let proc_back: ProcessRecord =
            serde_json::from_str(&serde_json::to_string(&proc_rec).unwrap()).unwrap();
        assert_eq!(proc_back, proc_rec);

        let socket = SocketSnapshot {
            protocol: "TCP".to_string(),
            local_ip: "192.168.1.10".to_string(),
            local_port: 50000,
            remote_ip: Some("1.1.1.1".to_string()),
            remote_port: Some(443),
            state: Some("ESTABLISHED".to_string()),
            pid: Some(4242),
            process_name: Some("curl.exe".to_string()),
            exe_path: None,
            observed_at_ns: 1_000_300,
            source: "iphelper".to_string(),
            confidence: Confidence::Exact,
        };
        let socket_back: SocketSnapshot =
            serde_json::from_str(&serde_json::to_string(&socket).unwrap()).unwrap();
        assert_eq!(socket_back, socket);

        let if_tp = InterfaceThroughput {
            interface_luid: 123456,
            interface_index: 7,
            alias: "Wi-Fi".to_string(),
            description: Some("Intel Wi-Fi 6".to_string()),
            oper_status: "Up".to_string(),
            rx_bytes_total: 10_000,
            tx_bytes_total: 5_000,
            rx_bytes_per_sec: Some(1024.0),
            tx_bytes_per_sec: Some(512.0),
            observed_at_ns: 1_000_400,
            source: "iphelper_if_table".to_string(),
            confidence: Confidence::Exact,
        };
        let if_tp_back: InterfaceThroughput =
            serde_json::from_str(&serde_json::to_string(&if_tp).unwrap()).unwrap();
        assert_eq!(if_tp_back, if_tp);

        let audit = AuditLogEntry {
            audit_id: "aud-1".to_string(),
            timestamp_ns: 1_000_500,
            os_user: "Lab".to_string(),
            action: "start_capture".to_string(),
            details_json: serde_json::json!({ "adapters": ["Wi-Fi"] }),
        };
        let audit_back: AuditLogEntry =
            serde_json::from_str(&serde_json::to_string(&audit).unwrap()).unwrap();
        assert_eq!(audit_back, audit);

        let health = SensorHealth {
            capture_mode: CaptureMode::SocketOnly,
            is_elevated: false,
            npcap_status: "Idle".to_string(),
            ip_helper_status: "Active".to_string(),
            sysmon_status: "Unavailable — requires Administrator".to_string(),
            tshark_available: true,
            tshark_path: Some(r"C:\Program Files\Wireshark\tshark.exe".to_string()),
            ring_buffer_bytes_used: 0,
            ring_buffer_bytes_cap: 500 * 1024 * 1024,
            ring_buffer_segments: 0,
            packets_received_total: 100,
            packets_dropped_total: 2,
            if_dropped_total: 0,
            channel_dropped_total: 0,
            adapters: vec![stats],
        };
        let health_back: SensorHealth =
            serde_json::from_str(&serde_json::to_string(&health).unwrap()).unwrap();
        assert_eq!(health_back, health);

        let missing_res = PacketReadResult::SourceMissingOrModified;
        assert_eq!(
            serde_json::to_string(&missing_res).unwrap(),
            "{\"status\":\"source_missing_or_modified\"}"
        );

        let err = CoreError::SourceMissingOrModified("sample.pcapng".to_string());
        assert_eq!(
            err.to_string(),
            "Source PCAP missing or modified: sample.pcapng"
        );
    }

    #[test]
    fn stage1_app_settings_json_without_stage2_fields_deserializes_with_safe_defaults() {
        let legacy: AppSettings = serde_json::from_str(r#"{"max_packet_rows": 50000}"#).unwrap();
        assert_eq!(legacy.max_packet_rows, 50_000);
        assert!(!legacy.online_enrichment_opt_in);
        assert_eq!(legacy.traceroute_max_hops, 30);
        assert_eq!(legacy.traceroute_timeout_ms, 1500);
        assert_eq!(legacy.geoip_dir, None);
        assert_eq!(legacy.ripe_atlas_api_key, None);
    }

    #[test]
    fn stage2_models_round_trip_and_unknown_hop_defaults() {
        let hop = RouteHop::unknown_hop("trace-1", 4);
        assert_eq!(hop.ttl, 4);
        assert!(hop.is_unknown_hop);
        assert_eq!(hop.hop_ip, None);
        assert_eq!(hop.confidence, Confidence::Unknown);

        let dev = Device {
            device_id: "dev-1".to_string(),
            device_type: DeviceType::Gateway,
            name: Some("Gateway 192.168.1.1".to_string()),
            vendor: Some("TP-Link".to_string()),
            model: None,
            mac_addresses: vec!["50:c7:bf:11:22:33".to_string()],
            ips: vec!["192.168.1.1".to_string()],
            rdns_hostname: None,
            asn: None,
            as_org: None,
            country: None,
            discovery_method: "iphelper_route".to_string(),
            confidence: Confidence::Verified,
            first_seen_ns: 100,
            last_seen_ns: 200,
            missing_notes: vec!["Hardware model unavailable".to_string()],
            ..Default::default()
        };
        let back: Device = serde_json::from_str(&serde_json::to_string(&dev).unwrap()).unwrap();
        assert_eq!(back, dev);
    }

    #[test]
    fn stage3_models_round_trip_backwards_compat_and_mac_normalization() {
        let old_dev_json = r#"{"device_id":"d1","device_type":"gateway","name":null,"vendor":null,"model":null,"mac_addresses":[],"ips":["192.168.1.1"],"rdns_hostname":null,"asn":null,"as_org":null,"country":null,"discovery_method":"iphelper","confidence":"verified","first_seen_ns":1,"last_seen_ns":2,"missing_notes":[]}"#;
        let dev: Device = serde_json::from_str(old_dev_json).unwrap();
        assert_eq!(dev.serial_number, None);
        assert_eq!(dev.firmware, None);
        assert_eq!(dev.site, None);
        assert_eq!(dev.rack, None);
        assert_eq!(dev.uptime_seconds, None);

        assert_eq!(
            normalize_mac_address("AABB.CCDD.EEFF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(
            normalize_mac_address("00-15-5D-01-02-03").as_deref(),
            Some("00:15:5d:01:02:03")
        );
        assert_eq!(normalize_mac_address("not-a-mac"), None);

        let l2 = L2DiscoveryEvent {
            event_id: "l2-1".to_string(),
            session_id: "sess-1".to_string(),
            packet_id: "pkt-1".to_string(),
            interface_name: "Ethernet".to_string(),
            protocol: L2DiscoveryProtocol::Lldp,
            src_mac: "00:11:22:33:44:55".to_string(),
            chassis_id: Some("00:11:22:33:44:00".to_string()),
            system_name: Some("core-sw-01".to_string()),
            system_description: Some("Switch OS".to_string()),
            port_id: Some("Gi1/0/24".to_string()),
            port_description: Some("Uplink".to_string()),
            management_ip: Some("10.0.0.2".to_string()),
            native_vlan: Some(10),
            capabilities: vec!["Bridge".to_string(), "Router".to_string()],
            observed_at_ns: 1000,
            confidence: Confidence::Verified,
        };
        let l2_back: L2DiscoveryEvent =
            serde_json::from_str(&serde_json::to_string(&l2).unwrap()).unwrap();
        assert_eq!(l2_back, l2);

        let iface = DeviceInterface {
            interface_key: "sw1:101".to_string(),
            device_id: "ip:10.0.0.2".to_string(),
            if_index: 101,
            name: "Gi1/0/1".to_string(),
            description: Some("Workstation Port".to_string()),
            mac_address: Some("00:11:22:33:44:55".to_string()),
            speed_bps: Some(1_000_000_000),
            admin_status: "up".to_string(),
            oper_status: "up".to_string(),
            in_octets: Some(1024),
            out_octets: Some(2048),
            in_errors: Some(0),
            out_errors: Some(0),
            vlan_id: Some(10),
            duplex: Some("full".to_string()),
            source: "snmpv2c".to_string(),
            confidence: Confidence::Verified,
            observed_at_ns: 2000,
        };
        let iface_back: DeviceInterface =
            serde_json::from_str(&serde_json::to_string(&iface).unwrap()).unwrap();
        assert_eq!(iface_back, iface);

        let asset = InventoryAsset {
            asset_id: "asset-1".to_string(),
            hostname: Some("core-sw-01".to_string()),
            ip_address: Some("10.0.0.2".to_string()),
            mac_address: Some("00:11:22:33:44:55".to_string()),
            device_type: Some(DeviceType::Switch),
            vendor: Some("Cisco".to_string()),
            model: Some("C9300".to_string()),
            serial_number: Some("SN12345".to_string()),
            site: Some("HQ".to_string()),
            rack: Some("R1".to_string()),
            owner: Some("NetOps".to_string()),
            notes: None,
            imported_at_ns: 3000,
        };
        let asset_back: InventoryAsset =
            serde_json::from_str(&serde_json::to_string(&asset).unwrap()).unwrap();
        assert_eq!(asset_back, asset);
    }

    #[test]
    fn stage4_models_round_trip_and_app_settings_backwards_compat() {
        let stage3_json = r#"{
            "privacy_mode": "metadata_first",
            "pcap_segment_max_bytes": 52428800,
            "pcap_max_segments": 10,
            "max_packet_rows": 250000,
            "in_ram_snaplen": 16384,
            "record_socket_history": false,
            "global_bpf_filter": null,
            "selected_adapters": [],
            "tshark_path_override": null,
            "geoip_dir": null,
            "online_enrichment_opt_in": false,
            "ripe_atlas_api_key": null,
            "traceroute_max_hops": 30,
            "traceroute_timeout_ms": 1500
        }"#;
        let settings: AppSettings = serde_json::from_str(stage3_json).unwrap();
        assert_eq!(settings.suricata_path_override, None);
        assert_eq!(settings.zeek_path_override, None);
        assert_eq!(settings.suricata_rules_path, None);

        let alert = AlertRecord {
            alert_id: "al-1".to_string(),
            session_id: Some("sess-1".to_string()),
            fingerprint: "fp-1".to_string(),
            title: "ARP MAC Flip".to_string(),
            description: "Gateway MAC changed unexpectedly.".to_string(),
            severity: AlertSeverity::High,
            status: AlertStatus::Open,
            source: AlertSource::NativeRule,
            rule_id: "nx-arp-mac-flip".to_string(),
            mitre: Some(MitreMapping {
                tactic: "Credential Access".to_string(),
                technique_id: "T1557.002".to_string(),
                technique_name: "ARP Cache Poisoning".to_string(),
            }),
            confidence: Confidence::Verified,
            src_ip: Some("192.168.1.1".to_string()),
            dst_ip: None,
            dst_port: None,
            protocol: Some("ARP".to_string()),
            process_id: None,
            process_name: None,
            flow_ids: vec![],
            packet_ids: vec![],
            dns_ids: vec![],
            conflict_ids: vec!["conf-1".to_string()],
            evidence_summary: "IP 192.168.1.1 moved from aa:bb:cc:dd:ee:01 to aa:bb:cc:dd:ee:02".to_string(),
            analyst_note: None,
            observed_at_ns: 1_000,
            updated_at_ns: 1_000,
        };
        let back: AlertRecord =
            serde_json::from_str(&serde_json::to_string(&alert).unwrap()).unwrap();
        assert_eq!(back, alert);

        let baseline = HostBaseline {
            baseline_key: "192.168.1.10".to_string(),
            host_ip: "192.168.1.10".to_string(),
            flow_count: 5,
            avg_bytes_tx: 4096.0,
            max_bytes_tx: 16384,
            known_dst_ips: vec!["1.1.1.1".to_string()],
            updated_at_ns: 2_000,
        };
        let baseline_back: HostBaseline =
            serde_json::from_str(&serde_json::to_string(&baseline).unwrap()).unwrap();
        assert_eq!(baseline_back, baseline);

        let avail = ExternalIdsAvailability {
            suricata_available: false,
            suricata_path: None,
            suricata_status: "Unavailable — not installed".to_string(),
            zeek_available: false,
            zeek_path: None,
            zeek_status: "Unavailable — not installed".to_string(),
        };
        let avail_back: ExternalIdsAvailability =
            serde_json::from_str(&serde_json::to_string(&avail).unwrap()).unwrap();
        assert_eq!(avail_back, avail);

        let import_res = IdsImportResult {
            source: AlertSource::Suricata,
            alerts_imported: 1,
            skipped_lines: 0,
            alerts: vec![alert],
        };
        let import_back: IdsImportResult =
            serde_json::from_str(&serde_json::to_string(&import_res).unwrap()).unwrap();
        assert_eq!(import_back, import_res);
    }

    #[test]
    fn stage5_models_round_trip_and_preserve_unknowns() {
        let entry = AnonymizerEntry {
            entry_key: "tor:198.51.100.42".to_string(),
            ip_or_cidr: "198.51.100.42".to_string(),
            kind: AnonymizerKind::TorExit,
            label: Some("Tor Exit".to_string()),
            source: "tor_exit_list".to_string(),
            imported_at_ns: 1_000,
        };
        let entry_back: AnonymizerEntry =
            serde_json::from_str(&serde_json::to_string(&entry).unwrap()).unwrap();
        assert_eq!(entry_back, entry);

        let file_ev = FileAccessEvent {
            event_id: "fe-1".to_string(),
            timestamp_ns: 2_000,
            pid: Some(4242),
            process_name: Some("curl.exe".to_string()),
            file_path: r"C:\Users\Alice\archive.zip".to_string(),
            action: "read".to_string(),
            size_bytes: Some(5_000_000),
            sha256: Some("abc123".to_string()),
            source: "csv_import".to_string(),
        };
        let fe_back: FileAccessEvent =
            serde_json::from_str(&serde_json::to_string(&file_ev).unwrap()).unwrap();
        assert_eq!(fe_back, file_ev);

        let report = AnonTraceReport {
            flow_id: "flow-1".to_string(),
            session_id: "sess-1".to_string(),
            detected_kind: AnonymizerKind::Vpn,
            tunnel_protocol: Some("WireGuard".to_string()),
            virtual_adapter: Some("wg0".to_string()),
            last_observed_host: "198.51.100.34".to_string(),
            inferred_relay: None,
            final_visible_destination: Some("203.0.113.200".to_string()),
            outer_flow_id: Some("flow-outer".to_string()),
            bytes_tx: 1024,
            bytes_rx: 512,
            process_id: Some(4242),
            process_name: Some("curl.exe".to_string()),
            file_events: vec![file_ev],
            unknowns: vec!["Encrypted tunnel payload is opaque".to_string()],
            confidence: Confidence::Verified,
            hops: vec![AnonTraceHop {
                role: AnonHopRole::OpaqueBoundary,
                label: "Opaque Encrypted Tunnel".to_string(),
                ip: None,
                port: None,
                protocol: Some("WireGuard".to_string()),
                provider: None,
                asn: None,
                as_org: None,
                interface_name: None,
                confidence: Confidence::Unknown,
                evidence_note: "No visibility past VPN endpoint".to_string(),
                is_opaque: true,
            }],
            observed_at_ns: 3_000,
        };
        let report_back: AnonTraceReport =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(report_back, report);
    }

    #[test]
    fn stage6_models_round_trip_cleanly() {
        let check = OutageCheckResult {
            target_ip: "198.51.100.1".to_string(),
            tcp_port: Some(443),
            icmp_reachable: false,
            icmp_rtt_ms: None,
            tcp_reachable: Some(true),
            tcp_connect_ms: Some(12.5),
            status: OutageHealthStatus::IcmpFilteredTcpUp,
            diagnosis: "ICMP filtered; TCP reachable".to_string(),
            checked_at_ns: 100,
        };
        let check_back: OutageCheckResult =
            serde_json::from_str(&serde_json::to_string(&check).unwrap()).unwrap();
        assert_eq!(check_back, check);

        let incident = IncidentRecord {
            incident_id: "inc-1".to_string(),
            title: "Gateway unreachable".to_string(),
            summary: "Dual check failed".to_string(),
            severity: AlertSeverity::Critical,
            status: IncidentStatus::Open,
            target_ip: Some("192.168.1.1".to_string()),
            affected_device_ids: vec!["ip:192.168.1.1".to_string()],
            affected_flow_ids: vec![],
            linked_alert_ids: vec![],
            commit_refs: vec![ExternalCommitRef {
                sha: "abc1234".to_string(),
                message: "Fix BGP prefix".to_string(),
                author: "ops".to_string(),
                url: None,
                timestamp: None,
            }],
            external_refs: vec!["PD-42".to_string()],
            postmortem_note: None,
            blast_radius: Some(BlastRadiusSummary {
                root_device_id: "ip:192.168.1.1".to_string(),
                root_label: "gw".to_string(),
                impacted_device_ids: vec!["ip:1.1.1.1".to_string()],
                impacted_device_names: vec!["cloudflare".to_string()],
                impacted_countries: vec!["US".to_string()],
                impacted_services: vec!["443/tcp".to_string()],
            }),
            created_at_ns: 10,
            updated_at_ns: 20,
            resolved_at_ns: None,
            timeline: vec![IncidentTimelineEvent {
                event_id: "ev-1".to_string(),
                incident_id: "inc-1".to_string(),
                timestamp_ns: 10,
                kind: IncidentEventKind::Detected,
                actor: "netpath".to_string(),
                message: "Detected".to_string(),
                reference_id: None,
            }],
        };
        let inc_back: IncidentRecord =
            serde_json::from_str(&serde_json::to_string(&incident).unwrap()).unwrap();
        assert_eq!(inc_back, incident);
    }
}
