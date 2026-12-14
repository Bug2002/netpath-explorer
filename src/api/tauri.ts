import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AdapterCaptureConfig,
  AdapterInfo,
  AlertFilter,
  AlertRecord,
  AlertSeverity,
  AlertStatus,
  AnonTraceReport,
  AnonymizerEntry,
  AnonymizerKind,
  AppSettings,
  AuditLogEntry,
  BlastRadiusSummary,
  CaptureErrorEvent,
  CaptureSession,
  CaptureStatsEvent,
  DataLeakIncident,
  DetectionRule,
  DeviceInterface,
  ExternalIdsAvailability,
  FileAccessEvent,
  FlowEvidence,
  FlowFilter,
  FlowRecord,
  GeoRecord,
  HostBaseline,
  HostDashboardSnapshot,
  IdsImportResult,
  IncidentEventKind,
  IncidentRecord,
  IncidentStatus,
  IntegrationConfig,
  IntegrationSyncResult,
  InventoryAsset,
  L2DiscoveryEvent,
  LanDiscoverySnapshot,
  LeakReportFilter,
  OutageCheckResult,
  PacketDetail,
  PacketFilter,
  PacketRecord,
  RouteTrace,
  SimulationRunResult,
  SimulationScenarioInfo,
  SnmpPollResult,
  SnmpTargetConfig,
  SocketSnapshot,
  StorageHealthReport,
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

  listAlerts(filter: AlertFilter | null = null): Promise<AlertRecord[]> {
    return invoke<AlertRecord[]>("list_alerts", { filter });
  },

  updateAlertStatus(
    alertId: string,
    status: AlertStatus,
    analystNote: string | null = null,
  ): Promise<AlertRecord> {
    return invoke<AlertRecord>("update_alert_status", {
      alertId,
      status,
      analystNote,
    });
  },

  runDetectionScan(sessionId: string | null = null): Promise<AlertRecord[]> {
    return invoke<AlertRecord[]>("run_detection_scan", { sessionId });
  },

  listDetectionRules(): Promise<DetectionRule[]> {
    return invoke<DetectionRule[]>("list_detection_rules");
  },

  setDetectionRuleEnabled(ruleId: string, enabled: boolean): Promise<DetectionRule> {
    return invoke<DetectionRule>("set_detection_rule_enabled", { ruleId, enabled });
  },

  getIdsAvailability(): Promise<ExternalIdsAvailability> {
    return invoke<ExternalIdsAvailability>("get_ids_availability");
  },

  importIdsLogFile(
    path: string,
    engine: string | null = null,
    sessionId: string | null = null,
  ): Promise<IdsImportResult> {
    return invoke<IdsImportResult>("import_ids_log_file", { path, engine, sessionId });
  },

  runExternalIdsOnSession(engine: string, sessionId: string): Promise<IdsImportResult> {
    return invoke<IdsImportResult>("run_external_ids_on_session", { engine, sessionId });
  },

  listHostBaselines(): Promise<HostBaseline[]> {
    return invoke<HostBaseline[]>("list_host_baselines");
  },

  importAnonymizerList(
    path: string,
    defaultKind: AnonymizerKind | null = null,
  ): Promise<AnonymizerEntry[]> {
    return invoke<AnonymizerEntry[]>("import_anonymizer_list", { path, defaultKind });
  },

  listAnonymizerEntries(): Promise<AnonymizerEntry[]> {
    return invoke<AnonymizerEntry[]>("list_anonymizer_entries");
  },

  importFileAccessLog(path: string): Promise<FileAccessEvent[]> {
    return invoke<FileAccessEvent[]>("import_file_access_log", { path });
  },

  listFileAccessEvents(limit: number | null = 500): Promise<FileAccessEvent[]> {
    return invoke<FileAccessEvent[]>("list_file_access_events", { limit });
  },

  listAnonTraces(sessionId: string | null = null): Promise<AnonTraceReport[]> {
    return invoke<AnonTraceReport[]>("list_anon_traces", { sessionId });
  },

  listDataLeakIncidents(filter: LeakReportFilter | null = null): Promise<DataLeakIncident[]> {
    return invoke<DataLeakIncident[]>("list_data_leak_incidents", { filter });
  },

  listIncidents(): Promise<IncidentRecord[]> {
    return invoke<IncidentRecord[]>("list_incidents");
  },

  createIncident(
    title: string,
    summary: string,
    severity: AlertSeverity,
    targetIp: string | null = null,
    linkedAlertId: string | null = null,
  ): Promise<IncidentRecord> {
    return invoke<IncidentRecord>("create_incident", {
      title,
      summary,
      severity,
      targetIp,
      linkedAlertId,
    });
  },

  updateIncidentStatus(
    incidentId: string,
    status: IncidentStatus,
    note: string | null = null,
  ): Promise<IncidentRecord> {
    return invoke<IncidentRecord>("update_incident_status", {
      incidentId,
      status,
      note,
    });
  },

  addIncidentNote(
    incidentId: string,
    message: string,
    kind: IncidentEventKind | null = null,
    referenceId: string | null = null,
  ): Promise<IncidentRecord> {
    return invoke<IncidentRecord>("add_incident_note", {
      incidentId,
      message,
      kind,
      referenceId,
    });
  },

  saveIncidentPostmortem(
    incidentId: string,
    postmortemNote: string,
  ): Promise<IncidentRecord> {
    return invoke<IncidentRecord>("save_incident_postmortem", {
      incidentId,
      postmortemNote,
    });
  },

  checkTargetOutage(
    targetIp: string,
    tcpPort: number | null = null,
  ): Promise<OutageCheckResult> {
    return invoke<OutageCheckResult>("check_target_outage", { targetIp, tcpPort });
  },

  computeBlastRadius(deviceIdOrIp: string): Promise<BlastRadiusSummary | null> {
    return invoke<BlastRadiusSummary | null>("compute_blast_radius", { deviceIdOrIp });
  },

  saveIntegration(config: IntegrationConfig): Promise<IntegrationConfig> {
    return invoke<IntegrationConfig>("save_integration", { config });
  },

  listIntegrations(): Promise<IntegrationConfig[]> {
    return invoke<IntegrationConfig[]>("list_integrations");
  },

  deleteIntegration(integrationId: string): Promise<void> {
    return invoke<void>("delete_integration", { integrationId });
  },

  syncIntegration(
    integrationId: string,
    incidentId: string | null = null,
  ): Promise<IntegrationSyncResult> {
    return invoke<IntegrationSyncResult>("sync_integration", { integrationId, incidentId });
  },

  exportIncidentWebhook(
    integrationId: string,
    incidentId: string,
  ): Promise<string> {
    return invoke<string>("export_incident_webhook", { integrationId, incidentId });
  },

  listSimulationScenarios(): Promise<SimulationScenarioInfo[]> {
    return invoke<SimulationScenarioInfo[]>("list_simulation_scenarios");
  },

  runSimulationScenario(scenarioId: string): Promise<SimulationRunResult> {
    return invoke<SimulationRunResult>("run_simulation_scenario", { scenarioId });
  },

  checkStorageHealth(): Promise<StorageHealthReport> {
    return invoke<StorageHealthReport>("check_storage_health");
  },

  optimizeDatabase(): Promise<StorageHealthReport> {
    return invoke<StorageHealthReport>("optimize_database");
  },

  onCaptureStats(handler: (ev: CaptureStatsEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureStatsEvent>("capture://stats", (event) => handler(event.payload));
  },

  onCaptureError(handler: (ev: CaptureErrorEvent) => void): Promise<UnlistenFn> {
    return listen<CaptureErrorEvent>("capture://error", (event) => handler(event.payload));
  },
};
