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
  geoip_dir: string | null;
  online_enrichment_opt_in: boolean;
  ripe_atlas_api_key: string | null;
  traceroute_max_hops: number;
  traceroute_timeout_ms: number;
  suricata_path_override?: string | null;
  zeek_path_override?: string | null;
  suricata_rules_path?: string | null;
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

export type DeviceType =
  | "local_host"
  | "adapter"
  | "switch"
  | "access_point"
  | "firewall"
  | "router"
  | "gateway"
  | "lan_neighbor"
  | "transit_hop"
  | "internet_exchange"
  | "cdn_edge"
  | "cloud_server"
  | "unknown";

export type TopologyLayer = "physical" | "network" | "service";

export type LinkStatus = "up" | "down" | "unknown";

export type ProbeProtocol = "icmp" | "ripe_atlas";

export interface SubmarineCable {
  cable_id: string;
  name: string;
  region: string;
  landing_countries: string[];
  coordinates: [number, number][];
}

export interface Device {
  device_id: string;
  device_type: DeviceType;
  name: string | null;
  vendor: string | null;
  model: string | null;
  mac_addresses: string[];
  ips: string[];
  rdns_hostname: string | null;
  asn: number | null;
  as_org: string | null;
  country: string | null;
  serial_number: string | null;
  firmware: string | null;
  site: string | null;
  rack: string | null;
  uptime_seconds: number | null;
  discovery_method: string;
  confidence: Confidence;
  first_seen_ns: number;
  last_seen_ns: number;
  missing_notes: string[];
}

export interface LinkRecord {
  link_id: string;
  layer: TopologyLayer;
  src_device_id: string;
  dst_device_id: string;
  src_port: string | null;
  dst_port: string | null;
  vlan_id: number | null;
  speed_bps: number | null;
  medium: string | null;
  status: LinkStatus;
  rtt_ms: number | null;
  estimated: boolean;
  cable_name: string | null;
  confidence: Confidence;
  source: string;
}

export type L2DiscoveryProtocol = "lldp" | "cdp";

export interface L2DiscoveryEvent {
  event_id: string;
  session_id: string;
  packet_id: string;
  interface_name: string;
  protocol: L2DiscoveryProtocol;
  src_mac: string;
  chassis_id: string | null;
  system_name: string | null;
  system_description: string | null;
  port_id: string | null;
  port_description: string | null;
  management_ip: string | null;
  native_vlan: number | null;
  capabilities: string[];
  observed_at_ns: number;
  confidence: Confidence;
}

export interface DeviceInterface {
  interface_key: string;
  device_id: string;
  if_index: number;
  name: string;
  description: string | null;
  mac_address: string | null;
  speed_bps: number | null;
  admin_status: string;
  oper_status: string;
  in_octets: number | null;
  out_octets: number | null;
  in_errors: number | null;
  out_errors: number | null;
  vlan_id: number | null;
  duplex: string | null;
  source: string;
  confidence: Confidence;
  observed_at_ns: number;
}

export interface SnmpTargetConfig {
  target_id: string;
  host: string;
  port: number;
  community: string;
  label: string | null;
  enabled: boolean;
  timeout_ms: number;
  last_polled_ns: number | null;
  last_status: string | null;
}

export interface SnmpPollResult {
  target_id: string;
  device: Device;
  interfaces: DeviceInterface[];
  lldp_neighbors: L2DiscoveryEvent[];
  polled_at_ns: number;
}

export interface InventoryAsset {
  asset_id: string;
  hostname: string | null;
  ip_address: string | null;
  mac_address: string | null;
  device_type: DeviceType | null;
  vendor: string | null;
  model: string | null;
  serial_number: string | null;
  site: string | null;
  rack: string | null;
  owner: string | null;
  notes: string | null;
  imported_at_ns: number;
}

export type AlertSeverity = "info" | "low" | "medium" | "high" | "critical";

export type AlertStatus = "open" | "confirmed" | "benign" | "resolved";

export type AlertSource =
  | "native_rule"
  | "behavioral"
  | "sysmon"
  | "suricata"
  | "zeek";

export interface MitreMapping {
  tactic: string;
  technique_id: string;
  technique_name: string;
}

export interface DetectionRule {
  rule_id: string;
  name: string;
  category: string;
  description: string;
  severity: AlertSeverity;
  enabled: boolean;
  mitre: MitreMapping | null;
  source: AlertSource;
}

export interface AlertRecord {
  alert_id: string;
  session_id: string | null;
  fingerprint: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  status: AlertStatus;
  source: AlertSource;
  rule_id: string;
  mitre: MitreMapping | null;
  confidence: Confidence;
  src_ip: string | null;
  dst_ip: string | null;
  dst_port: number | null;
  protocol: string | null;
  process_id: number | null;
  process_name: string | null;
  flow_ids: string[];
  packet_ids: string[];
  dns_ids: string[];
  conflict_ids: string[];
  evidence_summary: string;
  analyst_note: string | null;
  observed_at_ns: number;
  updated_at_ns: number;
}

export interface AlertFilter {
  session_id?: string | null;
  severity?: AlertSeverity | null;
  status?: AlertStatus | null;
  source?: AlertSource | null;
  search?: string | null;
  limit?: number | null;
}

export interface HostBaseline {
  baseline_key: string;
  host_ip: string;
  flow_count: number;
  avg_bytes_tx: number;
  max_bytes_tx: number;
  known_dst_ips: string[];
  updated_at_ns: number;
}

export interface ExternalIdsAvailability {
  suricata_available: boolean;
  suricata_path: string | null;
  suricata_status: string;
  zeek_available: boolean;
  zeek_path: string | null;
  zeek_status: string;
}

export interface IdsImportResult {
  source: AlertSource;
  alerts_imported: number;
  skipped_lines: number;
  alerts: AlertRecord[];
}

export type AnonymizerKind =
  | "none"
  | "vpn"
  | "tor_exit"
  | "proxy"
  | "datacenter"
  | "cloud_storage"
  | "unknown";

export interface AnonymizerEntry {
  entry_key: string;
  ip_or_cidr: string;
  kind: AnonymizerKind;
  label: string | null;
  source: string;
  imported_at_ns: number;
}

export type AnonHopRole =
  | "local_endpoint"
  | "virtual_tunnel"
  | "outer_relay"
  | "inferred_relay"
  | "opaque_boundary"
  | "final_destination";

export interface AnonTraceHop {
  role: AnonHopRole;
  label: string;
  ip: string | null;
  port: number | null;
  protocol: string | null;
  provider: string | null;
  asn: number | null;
  as_org: string | null;
  interface_name: string | null;
  confidence: Confidence;
  evidence_note: string;
  is_opaque: boolean;
}

export interface FileAccessEvent {
  event_id: string;
  timestamp_ns: number;
  pid: number | null;
  process_name: string | null;
  file_path: string;
  action: string;
  size_bytes: number | null;
  sha256: string | null;
  source: string;
}

export interface AnonTraceReport {
  flow_id: string;
  session_id: string;
  detected_kind: AnonymizerKind;
  tunnel_protocol: string | null;
  virtual_adapter: string | null;
  last_observed_host: string;
  inferred_relay: string | null;
  final_visible_destination: string | null;
  outer_flow_id: string | null;
  bytes_tx: number;
  bytes_rx: number;
  process_id: number | null;
  process_name: string | null;
  file_events: FileAccessEvent[];
  unknowns: string[];
  confidence: Confidence;
  hops: AnonTraceHop[];
  observed_at_ns: number;
}

export interface DataLeakIncident {
  incident_id: string;
  session_id: string;
  flow_id: string;
  title: string;
  risk_level: AlertSeverity;
  src_ip: string;
  dst_ip: string;
  dst_port: number;
  protocol: string;
  sni: string | null;
  provider: string | null;
  anonymizer_kind: AnonymizerKind;
  bytes_tx: number;
  bytes_rx: number;
  duration_ms: number;
  baseline_ratio: number | null;
  process_id: number | null;
  process_name: string | null;
  parent_process_name: string | null;
  correlated_files: FileAccessEvent[];
  dns_query: string | null;
  unknowns: string[];
  confidence: Confidence;
  observed_at_ns: number;
}

export interface LeakReportFilter {
  session_id?: string | null;
  min_bytes_tx?: number | null;
  anonymizer_only?: boolean | null;
  search?: string | null;
  limit?: number | null;
}

export type IncidentStatus =
  | "open"
  | "acknowledged"
  | "investigating"
  | "mitigated"
  | "resolved";

export type IncidentEventKind =
  | "detected"
  | "outage_check"
  | "acknowledged"
  | "note"
  | "commit_link"
  | "integration_sync"
  | "status_change"
  | "postmortem"
  | "alert_linked"
  | "recovered";

export interface IncidentTimelineEvent {
  event_id: string;
  incident_id: string;
  timestamp_ns: number;
  kind: IncidentEventKind;
  actor: string;
  message: string;
  reference_id: string | null;
}

export interface BlastRadiusSummary {
  root_device_id: string;
  root_label: string;
  impacted_device_ids: string[];
  impacted_device_names: string[];
  impacted_countries: string[];
  impacted_services: string[];
}

export interface ExternalCommitRef {
  sha: string;
  message: string;
  author: string;
  url: string | null;
  timestamp: string | null;
}

export interface IncidentRecord {
  incident_id: string;
  title: string;
  summary: string;
  severity: AlertSeverity;
  status: IncidentStatus;
  target_ip: string | null;
  affected_device_ids: string[];
  affected_flow_ids: string[];
  linked_alert_ids: string[];
  commit_refs: ExternalCommitRef[];
  external_refs: string[];
  postmortem_note: string | null;
  blast_radius: BlastRadiusSummary | null;
  created_at_ns: number;
  updated_at_ns: number;
  resolved_at_ns: number | null;
  timeline: IncidentTimelineEvent[];
}

export type OutageHealthStatus =
  | "healthy"
  | "degraded"
  | "icmp_filtered_tcp_up"
  | "unreachable";

export interface OutageCheckResult {
  target_ip: string;
  tcp_port: number | null;
  icmp_reachable: boolean;
  icmp_rtt_ms: number | null;
  tcp_reachable: boolean | null;
  tcp_connect_ms: number | null;
  status: OutageHealthStatus;
  diagnosis: string;
  checked_at_ns: number;
}

export type IntegrationKind =
  | "github"
  | "jira"
  | "pagerduty"
  | "slack_webhook"
  | "teams_webhook";

export interface IntegrationConfig {
  integration_id: string;
  kind: IntegrationKind;
  name: string;
  base_url: string | null;
  project_or_repo: string | null;
  token_or_webhook: string;
  enabled: boolean;
  read_only: boolean;
  last_sync_ns: number | null;
  last_status: string | null;
}

export interface IntegrationSyncResult {
  integration_id: string;
  kind: IntegrationKind;
  items_fetched: number;
  summary: string;
  commits: ExternalCommitRef[];
  external_refs: string[];
  synced_at_ns: number;
}

export interface SimulationStep {
  step_number: number;
  title: string;
  layer: string;
  explanation: string;
  indicator: string;
}

export interface QuizQuestion {
  prompt: string;
  options: string[];
  correct_index: number;
  explanation: string;
}

export interface SimulationScenarioInfo {
  scenario_id: string;
  title: string;
  category: string;
  difficulty: string;
  mitre_id: string;
  summary: string;
}

export interface SimulationRunResult {
  scenario: SimulationScenarioInfo;
  sandbox_only: boolean;
  steps: SimulationStep[];
  alerts: AlertRecord[];
  anon_traces: AnonTraceReport[];
  leak_incidents: DataLeakIncident[];
  quiz: QuizQuestion;
}

export interface StorageHealthReport {
  schema_version: number;
  integrity_ok: boolean;
  integrity_message: string;
  db_size_bytes: number;
  wal_size_bytes: number;
  session_count: number;
  flow_count: number;
  packet_count: number;
  alert_count: number;
  incident_count: number;
  inventory_count: number;
}

export interface GeoRecord {
  ip: string;
  lat: number | null;
  lon: number | null;
  accuracy_radius_km: number | null;
  country: string | null;
  city: string | null;
  asn: number | null;
  as_org: string | null;
  cdn_provider: string | null;
  ixp_name: string | null;
  is_anycast_or_cdn: boolean;
  is_private_or_reserved: boolean;
  source: string;
  confidence: Confidence;
  observed_at_ns: number;
}

export interface RouteHop {
  hop_id: string;
  trace_id: string;
  ttl: number;
  hop_ip: string | null;
  rdns_hostname: string | null;
  rtt_min_ms: number | null;
  rtt_avg_ms: number | null;
  rtt_max_ms: number | null;
  probes_sent: number;
  probes_received: number;
  is_unknown_hop: boolean;
  asn: number | null;
  as_org: string | null;
  geo: GeoRecord | null;
  estimated_cable: string | null;
  ixp_name: string | null;
  confidence: Confidence;
}

export interface RouteTrace {
  trace_id: string;
  session_id: string | null;
  flow_id: string | null;
  target_ip: string;
  target_host: string | null;
  probe_protocol: ProbeProtocol;
  tcp_reachable: boolean | null;
  tcp_probe_port: number | null;
  tcp_connect_ms: number | null;
  max_hops: number;
  reached_target: boolean;
  asymmetric_divergence: boolean;
  divergence_note: string | null;
  started_at_ns: number;
  ended_at_ns: number;
  source: string;
  hops: RouteHop[];
}

export interface GatewayRoute {
  interface_luid: number;
  interface_alias: string;
  destination_prefix: string;
  next_hop: string | null;
  metric: number;
  is_default: boolean;
  observed_at_ns: number;
}

export interface LanNeighbor {
  interface_luid: number;
  interface_alias: string;
  ip_address: string;
  mac_address: string | null;
  vendor: string | null;
  state: string;
  is_router: boolean;
  observed_at_ns: number;
}

export interface ArpConflict {
  conflict_id: string;
  interface_luid: number;
  interface_alias: string;
  ip_address: string;
  previous_mac: string;
  observed_mac: string;
  detected_at_ns: number;
  source: string;
  confidence: Confidence;
}

export interface LanDiscoverySnapshot {
  observed_at_ns: number;
  gateways: GatewayRoute[];
  neighbors: LanNeighbor[];
  arp_conflicts: ArpConflict[];
  source: string;
}

export interface TopologyGraph {
  generated_at_ns: number;
  devices: Device[];
  links: LinkRecord[];
  arp_conflicts: ArpConflict[];
  active_traces: RouteTrace[];
}
