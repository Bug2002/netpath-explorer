export type Confidence = "exact" | "verified" | "estimated" | "unknown";

export type Direction = "ingress" | "egress" | "loopback" | "unknown";

export type PrivacyMode = "metadata_first" | "full_payload";

export type CaptureMode = "live_npcap" | "pcap_import" | "socket_only";

export type LinkType = "ethernet" | "null" | "loop" | "raw_ip" | "unsupported";

export interface AdapterInfo {
  id: string;
  name: string;
  description: string | null;
  link_type: LinkType;
  raw_link_type: number;
  supported: boolean;
  is_loopback: boolean;
  is_up: boolean;
  mac_address: string | null;
  ip_addresses: string[];
}

export interface AdapterCaptureConfig {
  id: string;
  name: string;
  link_type: LinkType;
  bpf_filter: string | null;
  promiscuous: boolean;
}

export interface AdapterCaptureStats {
  adapter_id: string;
  adapter_name: string;
  link_type: LinkType;
  bpf_filter: string | null;
  packets_received: number;
  packets_dropped: number;
  if_dropped: number;
  channel_dropped: number;
  bytes_received: number;
  last_error: string | null;
}

export interface CaptureSession {
  session_id: string;
  mode: CaptureMode;
  adapters: AdapterCaptureStats[];
  privacy_mode: PrivacyMode;
  source_file_path: string | null;
  source_file_sha256: string | null;
  source_file_len: number | null;
  started_at_ns: number;
  ended_at_ns: number | null;
}

export interface LayerField {
  name: string;
  value: string;
}

export interface ProtocolLayer {
  layer_name: string;
  summary: string;
  byte_range: [number, number] | null;
  fields: LayerField[];
}

export interface DecodedLayers {
  l2_protocol: string | null;
  l3_protocol: string | null;
  l4_protocol: string | null;
  app_protocol: string | null;
  l2_end_offset: number;
  l3_end_offset: number;
  l4_end_offset: number;
  layers: ProtocolLayer[];
}

export interface PacketRecord {
  packet_id: string;
  session_id: string;
  flow_id: string | null;
  pcap_file: string;
  pcap_packet_index: number;
  raw_evicted: boolean;
  timestamp_ns: number;
  interface_name: string;
  direction: Direction;
  src_mac: string | null;
  dst_mac: string | null;
  src_ip: string | null;
  dst_ip: string | null;
  src_port: number | null;
  dst_port: number | null;
  l4_protocol: string;
  app_protocol: string | null;
  orig_len: number;
  captured_in_ram_len: number;
  stored_len: number;
  tcp_flags: number | null;
  seq_num: number | null;
  ack_num: number | null;
  payload_sha256: string | null;
  summary: string;
  source: string;
  confidence: Confidence;
}

export interface FlowRecord {
  flow_id: string;
  session_id: string;
  interface_name: string;
  protocol: string;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  start_ns: number;
  end_ns: number;
  bytes_tx: number;
  bytes_rx: number;
  packet_count: number;
  retransmits: number;
  handshake_rtt_ms: number | null;
  tcp_state: string | null;
  process_id: number | null;
  process_name: string | null;
  attribution_source: string | null;
  attribution_confidence: Confidence;
  dns_event_id: string | null;
  dns_confidence: Confidence | null;
  tls_sni: string | null;
}

export interface DnsEvent {
  dns_id: string;
  session_id: string;
  flow_id: string | null;
  timestamp_ns: number;
  query_name: string;
  query_type: string;
  rcode: number | null;
  answers: string[];
  latency_ms: number | null;
  process_id: number | null;
  source: string;
  confidence: Confidence;
}

export interface TlsSession {
  tls_id: string;
  flow_id: string;
  timestamp_ns: number;
  sni: string | null;
  tls_version: string | null;
  cipher_suite: string | null;
  alpn: string | null;
  handshake_ms: number | null;
  source: string;
  confidence: Confidence;
}

export interface HttpRequest {
  http_id: string;
  flow_id: string;
  timestamp_ns: number;
  method: string;
  host: string | null;
  path: string | null;
  status_code: number | null;
  source: string;
  confidence: Confidence;
}

export interface ProcessRecord {
  record_id: string;
  session_id: string;
  pid: number;
  parent_pid: number | null;
  exe_path: string | null;
  name: string | null;
  username: string | null;
  first_seen_ns: number;
  last_seen_ns: number;
  source: string;
  confidence: Confidence;
}

export interface SocketSnapshot {
  protocol: string;
  local_ip: string;
  local_port: number;
  remote_ip: string | null;
  remote_port: number | null;
  state: string | null;
  pid: number | null;
  process_name: string | null;
  exe_path: string | null;
  observed_at_ns: number;
  source: string;
  confidence: Confidence;
}

export interface InterfaceThroughput {
  interface_luid: number;
  interface_index: number;
  alias: string;
  description: string | null;
  oper_status: string;
  rx_bytes_total: number;
  tx_bytes_total: number;
  rx_bytes_per_sec: number | null;
  tx_bytes_per_sec: number | null;
  observed_at_ns: number;
  source: string;
  confidence: Confidence;
}

export interface AuditLogEntry {
  audit_id: string;
  timestamp_ns: number;
  os_user: string;
  action: string;
  details_json: unknown;
}

export interface SensorHealth {
  capture_mode: CaptureMode;
  is_elevated: boolean;
  npcap_status: string;
  ip_helper_status: string;
  sysmon_status: string;
  tshark_available: boolean;
  tshark_path: string | null;
  ring_buffer_bytes_used: number;
  ring_buffer_bytes_cap: number;
  ring_buffer_segments: number;
  packets_received_total: number;
  packets_dropped_total: number;
  if_dropped_total: number;
  channel_dropped_total: number;
  adapters: AdapterCaptureStats[];
}

export interface AppSettings {
  privacy_mode: PrivacyMode;
  pcap_segment_max_bytes: number;
  pcap_max_segments: number;
  max_packet_rows: number;
  in_ram_snaplen: number;
  record_socket_history: boolean;
  global_bpf_filter: string | null;
  selected_adapters: AdapterCaptureConfig[];
  tshark_path_override: string | null;
}

export type PacketReadResult =
  | {
      status: "available";
      bytes: number[];
      orig_len: number;
      stored_len: number;
      truncated_by_privacy: boolean;
    }
  | { status: "evicted" }
  | { status: "source_missing_or_modified" };

export interface FlowEvidence {
  flow: FlowRecord;
  process: ProcessRecord | null;
  parent_process: ProcessRecord | null;
  dns_events: DnsEvent[];
  tls_sessions: TlsSession[];
  http_requests: HttpRequest[];
  packet_count_stored: number;
  missing_evidence_notes: string[];
}

export interface ThroughputBucket {
  bucket_start_ns: number;
  bucket_end_ns: number;
  ingress_bytes: number;
  egress_bytes: number;
  other_bytes: number;
  packet_count: number;
}

export interface ProcessTalker {
  process_id: number | null;
  process_name: string | null;
  bytes_total: number;
  bytes_tx: number;
  bytes_rx: number;
  flow_count: number;
  confidence: Confidence;
}

export interface RemoteTalker {
  remote_ip: string;
  tls_sni: string | null;
  bytes_total: number;
  bytes_tx: number;
  bytes_rx: number;
  flow_count: number;
  packet_count: number;
}

export interface HostDashboardSnapshot {
  session: CaptureSession | null;
  total_flows: number;
  total_packets: number;
  evicted_packets: number;
  total_bytes: number;
  throughput_series: ThroughputBucket[];
  top_processes: ProcessTalker[];
  top_remotes: RemoteTalker[];
  sensor_stats: SensorHealth;
  interface_throughputs: InterfaceThroughput[];
  live_socket_count: number;
  live_process_count: number;
  packets_per_sec: number;
  mbps: number;
}

export interface CaptureStatsEvent {
  session_id: string | null;
  sensor_stats: SensorHealth;
  interface_throughputs: InterfaceThroughput[];
  throughput_series: ThroughputBucket[];
  total_flows: number;
  total_packets: number;
  evicted_packets: number;
  total_bytes: number;
  live_socket_count: number;
  live_process_count: number;
  packets_per_sec: number;
  mbps: number;
}

export interface CaptureErrorEvent {
  message: string;
  fatal: boolean;
}

export interface PacketDetail {
  packet: PacketRecord;
  layers: DecodedLayers;
  raw_bytes: PacketReadResult;
}

export interface FlowFilter {
  interface_name?: string | null;
  protocol?: string | null;
  ip?: string | null;
  port?: number | null;
  process_id?: number | null;
  search?: string | null;
  limit?: number | null;
  offset?: number | null;
}

export interface PacketFilter {
  flow_id?: string | null;
  interface_name?: string | null;
  ip?: string | null;
  port?: number | null;
  protocol?: string | null;
  search?: string | null;
  limit?: number | null;
  offset?: number | null;
}
