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
  FlowEvidence,
  FlowFilter,
  FlowRecord,
  HostDashboardSnapshot,
  PacketDetail,
  PacketFilter,
  PacketRecord,
  SocketSnapshot,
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

  onCaptureStats(handler: (ev: CaptureStatsEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureStatsEvent>("capture://stats", (event) => handler(event.payload));
  },

  onCaptureError(handler: (ev: CaptureErrorEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureErrorEvent>("capture://error", (event) => handler(event.payload));
  },
};
