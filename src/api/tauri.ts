import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AdapterCaptureConfig,
  AdapterInfo,
  AppSettings,
  AuditLogEntry,
  CaptureErrorEvent,
  CaptureSession,
  CaptureStatsEvent,
  DeviceInterface,
  FlowEvidence,
  FlowFilter,
  FlowRecord,
  GeoRecord,
  HostDashboardSnapshot,
  InventoryAsset,
  L2DiscoveryEvent,
  LanDiscoverySnapshot,
  PacketDetail,
  PacketFilter,
  PacketRecord,
  RouteTrace,
  SnmpPollResult,
  SnmpTargetConfig,
  SocketSnapshot,
  SubmarineCable,
  TopologyGraph,
} from "../types/netpath";

export const netpathApi = {
  getDashboardSnapshot(sessionId: string | null = null): Promise<HostDashboardSnapshot> {
    return invoke<HostDashboardSnapshot>("get_dashboard_snapshot", { sessionId });
  },

  listSessions(): Promise<CaptureSession[]> {
    return invoke<CaptureSession[]>("list_sessions");
  },

  listLiveSockets(): Promise<SocketSnapshot[]> {
    return invoke<SocketSnapshot[]>("list_live_sockets");
  },

  listFlows(sessionId: string | null, filter: FlowFilter = {}): Promise<FlowRecord[]> {
    return invoke<FlowRecord[]>("list_flows", { sessionId, filter });
  },

  getFlowEvidence(flowId: string): Promise<FlowEvidence> {
    return invoke<FlowEvidence>("get_flow_evidence", { flowId });
  },

  listPackets(sessionId: string | null, filter: PacketFilter = {}): Promise<PacketRecord[]> {
    return invoke<PacketRecord[]>("list_packets", { sessionId, filter });
  },

  getPacketDetail(packetId: string): Promise<PacketDetail> {
    return invoke<PacketDetail>("get_packet_detail", { packetId });
  },

  deepDecodePacketTshark(packetId: string): Promise<unknown> {
    return invoke<unknown>("deep_decode_packet_tshark", { packetId });
  },

  importPcap(path: string): Promise<CaptureSession> {
    return invoke<CaptureSession>("import_pcap", { path });
  },

  listAdapters(): Promise<AdapterInfo[]> {
    return invoke<AdapterInfo[]>("list_adapters");
  },

  startCapture(adapters: AdapterCaptureConfig[]): Promise<CaptureSession> {
    return invoke<CaptureSession>("start_capture", { adapters });
  },

  stopCapture(): Promise<CaptureSession | null> {
    return invoke<CaptureSession | null>("stop_capture");
  },

  listAuditLogs(limit: number | null = 200): Promise<AuditLogEntry[]> {
    return invoke<AuditLogEntry[]>("list_audit_logs", { limit });
  },

  getSettings(): Promise<AppSettings> {
    return invoke<AppSettings>("get_settings");
  },

  updateSettings(settings: AppSettings): Promise<AppSettings> {
    return invoke<AppSettings>("update_settings", { settings });
  },

  resetSessionData(): Promise<void> {
    return invoke<void>("reset_session_data");
  },

  discoverLan(): Promise<LanDiscoverySnapshot> {
    return invoke<LanDiscoverySnapshot>("discover_lan");
  },

  traceRoute(
    target: string,
    tcpPort: number | null = null,
    sessionId: string | null = null,
    flowId: string | null = null,
  ): Promise<RouteTrace> {
    return invoke<RouteTrace>("trace_route", { target, tcpPort, sessionId, flowId });
  },

  listRouteTraces(limit: number | null = 50): Promise<RouteTrace[]> {
    return invoke<RouteTrace[]>("list_route_traces", { limit });
  },

  getRouteTrace(traceId: string): Promise<RouteTrace | null> {
    return invoke<RouteTrace | null>("get_route_trace", { traceId });
  },

  enrichIpOnline(ip: string): Promise<GeoRecord> {
    return invoke<GeoRecord>("enrich_ip_online", { ip });
  },

  queryRipeAtlas(targetIp: string, localTraceId: string | null = null): Promise<RouteTrace[]> {
    return invoke<RouteTrace[]>("query_ripe_atlas", { targetIp, localTraceId });
  },

  getTopology(sessionId: string | null = null): Promise<TopologyGraph> {
    return invoke<TopologyGraph>("get_topology", { sessionId });
  },

  getSubmarineCables(): Promise<SubmarineCable[]> {
    return invoke<SubmarineCable[]>("get_submarine_cables");
  },

  listL2Discoveries(sessionId: string | null = null): Promise<L2DiscoveryEvent[]> {
    return invoke<L2DiscoveryEvent[]>("list_l2_discoveries", { sessionId });
  },

  saveSnmpTarget(target: SnmpTargetConfig): Promise<SnmpTargetConfig> {
    return invoke<SnmpTargetConfig>("save_snmp_target", { target });
  },

  listSnmpTargets(): Promise<SnmpTargetConfig[]> {
    return invoke<SnmpTargetConfig[]>("list_snmp_targets");
  },

  deleteSnmpTarget(targetId: string): Promise<void> {
    return invoke<void>("delete_snmp_target", { targetId });
  },

  pollSnmpTarget(targetId: string): Promise<SnmpPollResult> {
    return invoke<SnmpPollResult>("poll_snmp_target", { targetId });
  },

  importInventoryFile(path: string): Promise<InventoryAsset[]> {
    return invoke<InventoryAsset[]>("import_inventory_file", { path });
  },

  listInventoryAssets(): Promise<InventoryAsset[]> {
    return invoke<InventoryAsset[]>("list_inventory_assets");
  },

  listDeviceInterfaces(deviceId: string): Promise<DeviceInterface[]> {
    return invoke<DeviceInterface[]>("list_device_interfaces", { deviceId });
  },

  onCaptureStats(handler: (ev: CaptureStatsEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureStatsEvent>("capture://stats", (event) => handler(event.payload));
  },

  onCaptureError(handler: (ev: CaptureErrorEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureErrorEvent>("capture://error", (event) => handler(event.payload));
  },
};
