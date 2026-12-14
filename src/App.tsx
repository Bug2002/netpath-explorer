import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Activity,
  AlertOctagon,
  Boxes,
  Clock,
  EyeOff,
  FileSearch,
  GitFork,
  Globe,
  GraduationCap,
  Network,
  Radar,
  Settings,
  ShieldAlert,
  Siren,
  X,
} from "lucide-react";
import { netpathApi } from "./api/tauri";
import { ConnectionsView } from "./components/ConnectionsView";
import { EvidenceMicroscopeDrawer } from "./components/EvidenceMicroscopeDrawer";
import { LiveMonitorView } from "./components/LiveMonitorView";
import { PacketInspectorView } from "./components/PacketInspectorView";
import { TopStatusRail } from "./components/TopStatusRail";

const AcademyView = lazy(() =>
  import("./components/AcademyView").then((m) => ({ default: m.AcademyView })),
);
const AlertCenterView = lazy(() =>
  import("./components/AlertCenterView").then((m) => ({ default: m.AlertCenterView })),
);
const DataLeakAnonView = lazy(() =>
  import("./components/DataLeakAnonView").then((m) => ({ default: m.DataLeakAnonView })),
);
const GlobalMapView = lazy(() =>
  import("./components/GlobalMapView").then((m) => ({ default: m.GlobalMapView })),
);
const IncidentCenterView = lazy(() =>
  import("./components/IncidentCenterView").then((m) => ({ default: m.IncidentCenterView })),
);
const InfrastructureExplorerView = lazy(() =>
  import("./components/InfrastructureExplorerView").then((m) => ({
    default: m.InfrastructureExplorerView,
  })),
);
const InventoryView = lazy(() =>
  import("./components/InventoryView").then((m) => ({ default: m.InventoryView })),
);
const PacketTimelineView = lazy(() =>
  import("./components/PacketTimelineView").then((m) => ({ default: m.PacketTimelineView })),
);
const SettingsAuditView = lazy(() =>
  import("./components/SettingsAuditView").then((m) => ({ default: m.SettingsAuditView })),
);
const TopologyDiagramView = lazy(() =>
  import("./components/TopologyDiagramView").then((m) => ({ default: m.TopologyDiagramView })),
);
import type {
  AdapterCaptureConfig,
  AdapterInfo,
  AlertRecord,
  AlertSeverity,
  AlertStatus,
  AnonTraceReport,
  AnonymizerEntry,
  AnonymizerKind,
  AppSettings,
  AuditLogEntry,
  CaptureSession,
  DataLeakIncident,
  DetectionRule,
  ExternalIdsAvailability,
  FileAccessEvent,
  FlowEvidence,
  FlowFilter,
  FlowRecord,
  HostBaseline,
  HostDashboardSnapshot,
  IncidentRecord,
  IncidentStatus,
  IntegrationConfig,
  InventoryAsset,
  L2DiscoveryEvent,
  LanDiscoverySnapshot,
  OutageCheckResult,
  PacketFilter,
  PacketRecord,
  RouteTrace,
  SnmpPollResult,
  SnmpTargetConfig,
  SocketSnapshot,
  SubmarineCable,
  TopologyGraph,
} from "./types/netpath";

type ScreenTab =
  | "monitor"
  | "connections"
  | "alerts"
  | "incidents"
  | "dataleak"
  | "infrastructure"
  | "inventory"
  | "topology"
  | "timeline"
  | "map"
  | "packets"
  | "academy"
  | "settings";

export function App() {
  const [activeTab, setActiveTab] = useState<ScreenTab>("monitor");
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<HostDashboardSnapshot | null>(null);
  const [sessions, setSessions] = useState<CaptureSession[]>([]);
  const [sockets, setSockets] = useState<SocketSnapshot[]>([]);
  const [flows, setFlows] = useState<FlowRecord[]>([]);
  const [packets, setPackets] = useState<PacketRecord[]>([]);
  const [adapters, setAdapters] = useState<AdapterInfo[]>([]);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const [flowFilter, setFlowFilter] = useState<FlowFilter>({ limit: 250 });
  const [packetFilter, setPacketFilter] = useState<PacketFilter>({ limit: 200, offset: 0 });

  const [selectedFlowId, setSelectedFlowId] = useState<string | null>(null);
  const [flowEvidence, setFlowEvidence] = useState<FlowEvidence | null>(null);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);

  const [bannerError, setBannerError] = useState<string | null>(null);
  const [isStarting, setIsStarting] = useState(false);
  const [isStopping, setIsStopping] = useState(false);
  const [isImporting, setIsImporting] = useState(false);

  const [lanSnapshot, setLanSnapshot] = useState<LanDiscoverySnapshot | null>(null);
  const [traces, setTraces] = useState<RouteTrace[]>([]);
  const [selectedTraceId, setSelectedTraceId] = useState<string | null>(null);
  const [topology, setTopology] = useState<TopologyGraph | null>(null);
  const [cables, setCables] = useState<SubmarineCable[]>([]);
  const [isTracing, setIsTracing] = useState(false);
  const [isRefreshingLan, setIsRefreshingLan] = useState(false);
  const [isComparingAtlas, setIsComparingAtlas] = useState(false);
  const [isRefreshingTopology, setIsRefreshingTopology] = useState(false);

  const [l2Discoveries, setL2Discoveries] = useState<L2DiscoveryEvent[]>([]);
  const [snmpTargets, setSnmpTargets] = useState<SnmpTargetConfig[]>([]);
  const [inventoryAssets, setInventoryAssets] = useState<InventoryAsset[]>([]);
  const [lastSnmpPoll, setLastSnmpPoll] = useState<SnmpPollResult | null>(null);
  const [pollingTargetId, setPollingTargetId] = useState<string | null>(null);
  const [importingInventory, setImportingInventory] = useState(false);
  const [savingSnmpTarget, setSavingSnmpTarget] = useState(false);

  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [detectionRules, setDetectionRules] = useState<DetectionRule[]>([]);
  const [hostBaselines, setHostBaselines] = useState<HostBaseline[]>([]);
  const [idsAvailability, setIdsAvailability] = useState<ExternalIdsAvailability | null>(null);
  const [isScanningAlerts, setIsScanningAlerts] = useState(false);
  const [isImportingIdsLog, setIsImportingIdsLog] = useState(false);
  const [isRunningExternalIds, setIsRunningExternalIds] = useState(false);

  const [leakIncidents, setLeakIncidents] = useState<DataLeakIncident[]>([]);
  const [anonTraces, setAnonTraces] = useState<AnonTraceReport[]>([]);
  const [anonymizerEntries, setAnonymizerEntries] = useState<AnonymizerEntry[]>([]);
  const [fileAccessEvents, setFileAccessEvents] = useState<FileAccessEvent[]>([]);
  const [isImportingAnonList, setIsImportingAnonList] = useState(false);
  const [isImportingFileLog, setIsImportingFileLog] = useState(false);

  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [integrations, setIntegrations] = useState<IntegrationConfig[]>([]);
  const [lastOutageCheck, setLastOutageCheck] = useState<OutageCheckResult | null>(null);
  const [checkingOutage, setCheckingOutage] = useState(false);
  const [syncingIntegrationId, setSyncingIntegrationId] = useState<string | null>(null);

  const effectiveSessionId = selectedSessionId ?? snapshot?.session?.session_id ?? null;

  const refreshCoreViews = useCallback(async () => {
    try {
      const [snap, sessList, liveSocks, audits] = await Promise.all([
        netpathApi.getDashboardSnapshot(selectedSessionId),
        netpathApi.listSessions(),
        netpathApi.listLiveSockets(),
        netpathApi.listAuditLogs(200),
      ]);
      const resolvedSid = selectedSessionId ?? snap.session?.session_id ?? null;
      const [flowList, pktList] = await Promise.all([
        netpathApi.listFlows(resolvedSid, flowFilter),
        netpathApi.listPackets(resolvedSid, packetFilter),
      ]);
      setSnapshot(snap);
      setSessions(sessList);
      setSockets(liveSocks);
      setFlows(flowList);
      setPackets(pktList);
      setAuditLogs(audits);
    } catch (err) {
      setBannerError(String(err));
    }
  }, [selectedSessionId, flowFilter, packetFilter]);

  const refreshSettingsAndAdapters = useCallback(async () => {
    try {
      const [cfg, adps] = await Promise.all([
        netpathApi.getSettings(),
        netpathApi.listAdapters().catch((err) => {
          setBannerError(String(err));
          return [] as AdapterInfo[];
        }),
      ]);
      setSettings(cfg);
      setAdapters(adps);
    } catch (err) {
      setBannerError(String(err));
    }
  }, []);

  useEffect(() => {
    void refreshSettingsAndAdapters();
    void refreshCoreViews();
    void Promise.all([
      netpathApi.discoverLan().then(setLanSnapshot),
      netpathApi.listRouteTraces(50).then(setTraces),
      netpathApi.getTopology(null).then(setTopology),
      netpathApi.getSubmarineCables().then(setCables),
    ]).catch((err) => setBannerError(String(err)));
  }, [refreshSettingsAndAdapters, refreshCoreViews]);

  // Keep flows, packets, and sockets refreshed smoothly while viewing active sessions.
  useEffect(() => {
    const id = window.setInterval(() => {
      void Promise.all([
        netpathApi.listLiveSockets().then(setSockets),
        netpathApi.listFlows(effectiveSessionId, flowFilter).then(setFlows),
        netpathApi.listPackets(effectiveSessionId, packetFilter).then(setPackets),
      ]).catch(() => undefined);
    }, 1000);
    return () => window.clearInterval(id);
  }, [effectiveSessionId, flowFilter, packetFilter]);

  useEffect(() => {
    let unlistenStats: (() => void) | undefined;
    let unlistenErr: (() => void) | undefined;

    netpathApi
      .onCaptureStats((ev) => {
        setSnapshot((prev) => {
          if (!prev) return prev;
          const activeViewingMatches =
            selectedSessionId === null || selectedSessionId === ev.session_id;
          if (!activeViewingMatches) return prev;
          return {
            ...prev,
            total_flows: ev.total_flows,
            total_packets: ev.total_packets,
            evicted_packets: ev.evicted_packets,
            total_bytes: ev.total_bytes,
            throughput_series: ev.throughput_series,
            sensor_stats: ev.sensor_stats,
            interface_throughputs: ev.interface_throughputs,
            live_socket_count: ev.live_socket_count,
            live_process_count: ev.live_process_count,
            packets_per_sec: ev.packets_per_sec,
            mbps: ev.mbps,
          };
        });
      })
      .then((fn) => {
        unlistenStats = fn;
      })
      .catch(() => undefined);

    netpathApi
      .onCaptureError((ev) => {
        setBannerError(ev.fatal ? `Capture failed: ${ev.message}` : ev.message);
      })
      .then((fn) => {
        unlistenErr = fn;
      })
      .catch(() => undefined);

    return () => {
      unlistenStats?.();
      unlistenErr?.();
    };
  }, [selectedSessionId]);

  const handleSelectFlow = async (flowId: string) => {
    setSelectedFlowId(flowId);
    setEvidenceLoading(true);
    setEvidenceError(null);
    try {
      const ev = await netpathApi.getFlowEvidence(flowId);
      setFlowEvidence(ev);
    } catch (err) {
      setEvidenceError(String(err));
      setFlowEvidence(null);
    } finally {
      setEvidenceLoading(false);
    }
  };

  const handleStartCapture = async () => {
    setBannerError(null);
    let targets: AdapterCaptureConfig[] = settings?.selected_adapters ?? [];
    if (targets.length === 0) {
      const supportedUp = adapters.filter((a) => a.supported && a.is_up);
      if (supportedUp.length === 0) {
        setActiveTab("settings");
        setBannerError("Select at least one supported Npcap adapter in Settings before starting capture.");
        return;
      }
      targets = supportedUp.map((a) => ({
        id: a.id,
        name: a.name,
        link_type: a.link_type,
        bpf_filter: null,
        promiscuous: !a.is_loopback,
      }));
    }

    setIsStarting(true);
    try {
      const session = await netpathApi.startCapture(targets);
      setSelectedSessionId(session.session_id);
      await refreshCoreViews();
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsStarting(false);
    }
  };

  const handleStopCapture = async () => {
    setIsStopping(true);
    setBannerError(null);
    try {
      await netpathApi.stopCapture();
      await refreshCoreViews();
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsStopping(false);
    }
  };

  const handleImportPcap = async () => {
    setBannerError(null);
    try {
      const selected = await open({
        multiple: false,
        title: "Import PCAP / PCAPNG Capture File",
        filters: [
          { name: "Packet Captures", extensions: ["pcap", "pcapng", "cap"] },
        ],
      });
      if (!selected || Array.isArray(selected)) return;

      setIsImporting(true);
      const session = await netpathApi.importPcap(selected);
      setSelectedSessionId(session.session_id);
      setSelectedFlowId(null);
      setFlowEvidence(null);
      await refreshCoreViews();
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsImporting(false);
    }
  };

  const handleSaveSettings = async (next: AppSettings) => {
    const saved = await netpathApi.updateSettings(next);
    setSettings(saved);
    await refreshCoreViews();
  };

  const handleResetData = async () => {
    await netpathApi.resetSessionData();
    setSelectedSessionId(null);
    setSelectedFlowId(null);
    setFlowEvidence(null);
    setSelectedTraceId(null);
    setTraces([]);
    const [lan, topo] = await Promise.all([
      netpathApi.discoverLan().catch(() => null),
      netpathApi.getTopology(null).catch(() => null),
    ]);
    if (lan) setLanSnapshot(lan);
    if (topo) setTopology(topo);
    setLastSnmpPoll(null);
    await refreshCoreViews();
    await refreshInventoryState();
    await refreshStage4State();
    await refreshStage5State();
    await refreshStage6State();
  };

  const refreshStage6State = useCallback(async () => {
    const [incList, intList] = await Promise.all([
      netpathApi.listIncidents().catch(() => []),
      netpathApi.listIntegrations().catch(() => []),
    ]);
    setIncidents(incList);
    setIntegrations(intList);
  }, []);

  useEffect(() => {
    void refreshStage6State();
  }, [refreshStage6State, activeTab]);

  const refreshStage5State = useCallback(async () => {
    const [incList, traceList, anonList, fileList] = await Promise.all([
      netpathApi.listDataLeakIncidents({ session_id: effectiveSessionId, limit: 200 }).catch(() => []),
      netpathApi.listAnonTraces(effectiveSessionId).catch(() => []),
      netpathApi.listAnonymizerEntries().catch(() => []),
      netpathApi.listFileAccessEvents(500).catch(() => []),
    ]);
    setLeakIncidents(incList);
    setAnonTraces(traceList);
    setAnonymizerEntries(anonList);
    setFileAccessEvents(fileList);
  }, [effectiveSessionId]);

  useEffect(() => {
    void refreshStage5State();
  }, [refreshStage5State, activeTab, sessions.length]);

  const refreshStage4State = useCallback(async () => {
    const [alertList, ruleList, baselineList, avail] = await Promise.all([
      netpathApi.listAlerts({ session_id: effectiveSessionId, limit: 500 }).catch(() => []),
      netpathApi.listDetectionRules().catch(() => []),
      netpathApi.listHostBaselines().catch(() => []),
      netpathApi.getIdsAvailability().catch(() => null),
    ]);
    setAlerts(alertList);
    setDetectionRules(ruleList);
    setHostBaselines(baselineList);
    if (avail) setIdsAvailability(avail);
  }, [effectiveSessionId]);

  useEffect(() => {
    void refreshStage4State();
  }, [refreshStage4State, activeTab, sessions.length]);

  const refreshInventoryState = useCallback(async () => {
    const [l2, targets, assets, topo] = await Promise.all([
      netpathApi.listL2Discoveries(effectiveSessionId).catch(() => []),
      netpathApi.listSnmpTargets().catch(() => []),
      netpathApi.listInventoryAssets().catch(() => []),
      netpathApi.getTopology(effectiveSessionId).catch(() => null),
    ]);
    setL2Discoveries(l2);
    setSnmpTargets(targets);
    setInventoryAssets(assets);
    if (topo) setTopology(topo);
  }, [effectiveSessionId]);

  useEffect(() => {
    void refreshInventoryState();
  }, [refreshInventoryState, activeTab, sessions.length]);

  const refreshStage2Views = useCallback(async () => {
    const [lan, traceList, topo] = await Promise.all([
      netpathApi.discoverLan(),
      netpathApi.listRouteTraces(50),
      netpathApi.getTopology(effectiveSessionId),
    ]);
    setLanSnapshot(lan);
    setTraces(traceList);
    setTopology(topo);
  }, [effectiveSessionId]);

  const handleTraceTarget = async (
    target: string,
    tcpPort: number | null = null,
    flowId: string | null = null,
  ) => {
    setIsTracing(true);
    setBannerError(null);
    try {
      const trace = await netpathApi.traceRoute(
        target,
        tcpPort,
        effectiveSessionId,
        flowId,
      );
      setSelectedTraceId(trace.trace_id);
      await refreshStage2Views();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
      setActiveTab("infrastructure");
    } finally {
      setIsTracing(false);
    }
  };

  const handleRefreshLan = async () => {
    setIsRefreshingLan(true);
    try {
      const lan = await netpathApi.discoverLan();
      setLanSnapshot(lan);
      const topo = await netpathApi.getTopology(effectiveSessionId);
      setTopology(topo);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsRefreshingLan(false);
    }
  };

  const handleCompareRipeAtlas = async (targetIp: string, localTraceId: string) => {
    setIsComparingAtlas(true);
    try {
      const atlasTraces = await netpathApi.queryRipeAtlas(targetIp, localTraceId);
      await refreshStage2Views();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
      if (atlasTraces.length === 0) {
        setBannerError(`No recent public RIPE Atlas traceroute measurements found for ${targetIp}.`);
      } else {
        setSelectedTraceId(atlasTraces[0].trace_id);
      }
    } finally {
      setIsComparingAtlas(false);
    }
  };

  const handleEnrichIpOnline = async (ip: string) => {
    const geo = await netpathApi.enrichIpOnline(ip);
    await refreshStage2Views();
    await netpathApi.listAuditLogs(200).then(setAuditLogs);
    return geo;
  };

  const handleRefreshTopology = async () => {
    setIsRefreshingTopology(true);
    try {
      const topo = await netpathApi.getTopology(effectiveSessionId);
      setTopology(topo);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsRefreshingTopology(false);
    }
  };

  const handleSaveSnmpTarget = async (target: SnmpTargetConfig) => {
    setSavingSnmpTarget(true);
    setBannerError(null);
    try {
      await netpathApi.saveSnmpTarget(target);
      await refreshInventoryState();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } finally {
      setSavingSnmpTarget(false);
    }
  };

  const handleDeleteSnmpTarget = async (targetId: string) => {
    setBannerError(null);
    try {
      await netpathApi.deleteSnmpTarget(targetId);
      if (lastSnmpPoll?.target_id === targetId) {
        setLastSnmpPoll(null);
      }
      await refreshInventoryState();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handlePollSnmpTarget = async (targetId: string) => {
    setPollingTargetId(targetId);
    setBannerError(null);
    try {
      const res = await netpathApi.pollSnmpTarget(targetId);
      setLastSnmpPoll(res);
      await refreshInventoryState();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
      await refreshInventoryState();
    } finally {
      setPollingTargetId(null);
    }
  };

  const handleImportInventory = async (path: string) => {
    setImportingInventory(true);
    setBannerError(null);
    try {
      await netpathApi.importInventoryFile(path);
      await refreshInventoryState();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setImportingInventory(false);
    }
  };

  const handleRunDetectionScan = async () => {
    setIsScanningAlerts(true);
    setBannerError(null);
    try {
      await netpathApi.runDetectionScan(effectiveSessionId);
      await refreshStage4State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsScanningAlerts(false);
    }
  };

  const handleUpdateAlertStatus = async (
    alertId: string,
    status: AlertStatus,
    note: string | null,
  ) => {
    setBannerError(null);
    try {
      await netpathApi.updateAlertStatus(alertId, status, note);
      await refreshStage4State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleToggleRule = async (ruleId: string, enabled: boolean) => {
    setBannerError(null);
    try {
      await netpathApi.setDetectionRuleEnabled(ruleId, enabled);
      await refreshStage4State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleImportIdsLog = async (path: string, engine: string | null) => {
    setIsImportingIdsLog(true);
    setBannerError(null);
    try {
      const res = await netpathApi.importIdsLogFile(path, engine, effectiveSessionId);
      await refreshStage4State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
      if (res.alerts_imported === 0 && res.skipped_lines > 0) {
        setBannerError(
          `Imported 0 alerts (${res.skipped_lines} malformed/skipped lines). Verify log format.`,
        );
      }
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsImportingIdsLog(false);
    }
  };

  const handleRunExternalIds = async (engine: "suricata" | "zeek") => {
    if (!effectiveSessionId) return;
    setIsRunningExternalIds(true);
    setBannerError(null);
    try {
      await netpathApi.runExternalIdsOnSession(engine, effectiveSessionId);
      await refreshStage4State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsRunningExternalIds(false);
    }
  };

  const handleImportAnonymizerList = async (
    path: string,
    defaultKind: AnonymizerKind | null,
  ) => {
    setIsImportingAnonList(true);
    setBannerError(null);
    try {
      await netpathApi.importAnonymizerList(path, defaultKind);
      await refreshStage5State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsImportingAnonList(false);
    }
  };

  const handleImportFileAccessLog = async (path: string) => {
    setIsImportingFileLog(true);
    setBannerError(null);
    try {
      await netpathApi.importFileAccessLog(path);
      await refreshStage5State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setIsImportingFileLog(false);
    }
  };

  const handleCreateIncident = async (
    title: string,
    summary: string,
    severity: AlertSeverity,
    targetIp: string | null,
  ) => {
    setBannerError(null);
    try {
      await netpathApi.createIncident(title, summary, severity, targetIp, null);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleUpdateIncidentStatus = async (
    incidentId: string,
    status: IncidentStatus,
    note: string | null,
  ) => {
    setBannerError(null);
    try {
      await netpathApi.updateIncidentStatus(incidentId, status, note);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleAddIncidentNote = async (incidentId: string, message: string) => {
    setBannerError(null);
    try {
      await netpathApi.addIncidentNote(incidentId, message, null, null);
      await refreshStage6State();
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleSaveIncidentPostmortem = async (incidentId: string, note: string) => {
    setBannerError(null);
    try {
      await netpathApi.saveIncidentPostmortem(incidentId, note);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleCheckOutage = async (targetIp: string, tcpPort: number | null) => {
    setCheckingOutage(true);
    setBannerError(null);
    try {
      const res = await netpathApi.checkTargetOutage(targetIp, tcpPort);
      setLastOutageCheck(res);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setCheckingOutage(false);
    }
  };

  const handleSaveIntegration = async (config: IntegrationConfig) => {
    setBannerError(null);
    await netpathApi.saveIntegration(config);
    await refreshStage6State();
    await netpathApi.listAuditLogs(200).then(setAuditLogs);
  };

  const handleDeleteIntegration = async (integrationId: string) => {
    setBannerError(null);
    try {
      await netpathApi.deleteIntegration(integrationId);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const handleSyncIntegration = async (
    integrationId: string,
    incidentId: string | null,
  ) => {
    setSyncingIntegrationId(integrationId);
    setBannerError(null);
    try {
      await netpathApi.syncIntegration(integrationId, incidentId);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    } finally {
      setSyncingIntegrationId(null);
    }
  };

  const handleExportWebhook = async (integrationId: string, incidentId: string) => {
    setBannerError(null);
    try {
      await netpathApi.exportIncidentWebhook(integrationId, incidentId);
      await refreshStage6State();
      await netpathApi.listAuditLogs(200).then(setAuditLogs);
    } catch (err) {
      setBannerError(String(err));
    }
  };

  const openAlertCount = alerts.filter((a) => a.status === "open").length;
  const openIncidentCount = incidents.filter((i) => i.status !== "resolved").length;
  const activeSessionHasPcap = Boolean(
    sessions.find((s) => s.session_id === effectiveSessionId)?.source_file_path,
  );

  const navItems: { id: ScreenTab; label: string; icon: typeof Activity; badge?: number }[] = [
    { id: "monitor", label: "Live Monitor", icon: Activity },
    { id: "connections", label: "Connections", icon: Network },
    { id: "alerts", label: "Alerts", icon: ShieldAlert, badge: openAlertCount },
    { id: "incidents", label: "Incidents", icon: Siren, badge: openIncidentCount },
    { id: "dataleak", label: "Data Leak & Anon", icon: EyeOff },
    { id: "infrastructure", label: "Infrastructure", icon: Radar },
    { id: "inventory", label: "Inventory", icon: Boxes },
    { id: "topology", label: "Topology Graph", icon: GitFork },
    { id: "timeline", label: "Timeline", icon: Clock },
    { id: "map", label: "Global Map", icon: Globe },
    { id: "packets", label: "Packet Inspector", icon: FileSearch },
    { id: "academy", label: "Academy Lab", icon: GraduationCap },
    { id: "settings", label: "Settings & Audit", icon: Settings },
  ];

  const isCaptureActive = snapshot?.sensor_stats.capture_mode === "live_npcap";

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-[#0B1016] text-slate-100">
      <TopStatusRail
        snapshot={snapshot}
        sessions={sessions}
        selectedSessionId={selectedSessionId}
        onSelectSession={(sid) => {
          setSelectedSessionId(sid);
          setSelectedFlowId(null);
          setFlowEvidence(null);
        }}
        onStartCapture={handleStartCapture}
        onStopCapture={handleStopCapture}
        onImportPcap={handleImportPcap}
        isStarting={isStarting}
        isStopping={isStopping}
        isImporting={isImporting}
        onJumpToMonitor={() => setActiveTab("monitor")}
      />

      {bannerError && (
        <div className="flex items-center justify-between gap-2 border-b border-rose-500/40 bg-rose-500/15 px-4 py-2 text-xs text-rose-200">
          <div className="flex items-center gap-2">
            <AlertOctagon className="h-4 w-4 shrink-0 text-rose-300" />
            <span>{bannerError}</span>
          </div>
          <button
            type="button"
            onClick={() => setBannerError(null)}
            className="rounded p-0.5 hover:bg-rose-500/20"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      <div className="flex flex-1 overflow-hidden">
        <nav className="flex w-48 shrink-0 flex-col gap-1 border-r border-[#1E2B3A] bg-[#0F151E] p-2.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-left text-xs font-medium transition ${
                  active
                    ? "border border-cyan-500/40 bg-cyan-500/15 text-cyan-200"
                    : "border border-transparent text-slate-400 hover:bg-[#16202C] hover:text-slate-200"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="flex-1 truncate">{item.label}</span>
                {item.badge !== undefined && item.badge > 0 && (
                  <span className="rounded bg-amber-500/20 px-1.5 py-0.5 font-mono-tabular text-[10px] font-semibold text-amber-200">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <main className="flex-1 overflow-y-auto p-4">
          <Suspense
            fallback={
              <div className="flex h-48 items-center justify-center text-xs text-slate-400">
                Loading view...
              </div>
            }
          >
          {activeTab === "monitor" && (
            <LiveMonitorView
              snapshot={snapshot}
              onInspectProcessFlows={(pid) => {
                setFlowFilter({ limit: 250, process_id: pid });
                setActiveTab("connections");
              }}
              onInspectRemoteFlows={(ip) => {
                setFlowFilter({ limit: 250, ip });
                setActiveTab("connections");
              }}
            />
          )}

          {activeTab === "connections" && (
            <ConnectionsView
              flows={flows}
              sockets={sockets}
              filter={flowFilter}
              onChangeFilter={setFlowFilter}
              selectedFlowId={selectedFlowId}
              onSelectFlow={handleSelectFlow}
              onTraceEndpoint={(ip, port, fid) => {
                void handleTraceTarget(ip, port, fid ?? null).catch((err) =>
                  setBannerError(String(err)),
                );
              }}
            />
          )}

          {activeTab === "alerts" && (
            <AlertCenterView
              alerts={alerts}
              rules={detectionRules}
              baselines={hostBaselines}
              idsAvailability={idsAvailability}
              sysmonStatus={snapshot?.sensor_stats.sysmon_status ?? "Unknown"}
              selectedSessionId={effectiveSessionId}
              hasSessionPcap={activeSessionHasPcap}
              scanning={isScanningAlerts}
              importingLog={isImportingIdsLog}
              runningExternalIds={isRunningExternalIds}
              onRunScan={handleRunDetectionScan}
              onUpdateAlertStatus={handleUpdateAlertStatus}
              onToggleRule={handleToggleRule}
              onImportIdsLog={handleImportIdsLog}
              onRunExternalIds={handleRunExternalIds}
              onRefresh={refreshStage4State}
              onInspectFlow={(flowId) => void handleSelectFlow(flowId)}
              onInspectPackets={(flowId) => {
                setPacketFilter({ flow_id: flowId, limit: 200, offset: 0 });
                setActiveTab("packets");
              }}
            />
          )}

          {activeTab === "incidents" && (
            <IncidentCenterView
              incidents={incidents}
              integrations={integrations}
              lastOutageCheck={lastOutageCheck}
              checkingOutage={checkingOutage}
              syncingIntegrationId={syncingIntegrationId}
              onCreateIncident={handleCreateIncident}
              onUpdateStatus={handleUpdateIncidentStatus}
              onAddNote={handleAddIncidentNote}
              onSavePostmortem={handleSaveIncidentPostmortem}
              onCheckOutage={handleCheckOutage}
              onSaveIntegration={handleSaveIntegration}
              onDeleteIntegration={handleDeleteIntegration}
              onSyncIntegration={handleSyncIntegration}
              onExportWebhook={handleExportWebhook}
              onRefresh={refreshStage6State}
            />
          )}

          {activeTab === "dataleak" && (
            <DataLeakAnonView
              incidents={leakIncidents}
              anonTraces={anonTraces}
              anonymizerEntries={anonymizerEntries}
              fileEvents={fileAccessEvents}
              importingAnonList={isImportingAnonList}
              importingFileLog={isImportingFileLog}
              onImportAnonymizerList={handleImportAnonymizerList}
              onImportFileAccessLog={handleImportFileAccessLog}
              onRefresh={refreshStage5State}
              onInspectFlow={(flowId) => void handleSelectFlow(flowId)}
              onInspectPackets={(flowId) => {
                setPacketFilter({ flow_id: flowId, limit: 200, offset: 0 });
                setActiveTab("packets");
              }}
            />
          )}

          {activeTab === "infrastructure" && (
            <InfrastructureExplorerView
              lanSnapshot={lanSnapshot}
              traces={traces}
              selectedTraceId={selectedTraceId}
              onSelectTrace={setSelectedTraceId}
              onlineOptIn={settings?.online_enrichment_opt_in ?? false}
              tracing={isTracing}
              refreshingLan={isRefreshingLan}
              comparingAtlas={isComparingAtlas}
              onTraceTarget={(target, port) => handleTraceTarget(target, port, null)}
              onRefreshLan={handleRefreshLan}
              onCompareRipeAtlas={handleCompareRipeAtlas}
              onEnrichIpOnline={handleEnrichIpOnline}
            />
          )}

          {activeTab === "inventory" && (
            <InventoryView
              topology={topology}
              onlineOptIn={settings?.online_enrichment_opt_in ?? false}
              l2Discoveries={l2Discoveries}
              snmpTargets={snmpTargets}
              inventoryAssets={inventoryAssets}
              lastSnmpPoll={lastSnmpPoll}
              pollingTargetId={pollingTargetId}
              importingInventory={importingInventory}
              savingSnmpTarget={savingSnmpTarget}
              onSaveSnmpTarget={handleSaveSnmpTarget}
              onDeleteSnmpTarget={handleDeleteSnmpTarget}
              onPollSnmpTarget={handlePollSnmpTarget}
              onImportInventory={handleImportInventory}
              onRefresh={refreshInventoryState}
              onTraceIp={(ip) => handleTraceTarget(ip, null, null)}
              onEnrichIpOnline={handleEnrichIpOnline}
            />
          )}

          {activeTab === "topology" && (
            <TopologyDiagramView
              topology={topology}
              alerts={alerts}
              onlineOptIn={settings?.online_enrichment_opt_in ?? false}
              loading={isRefreshingTopology}
              onRefresh={handleRefreshTopology}
              onTraceIp={(ip) => handleTraceTarget(ip, null, null)}
              onEnrichIpOnline={handleEnrichIpOnline}
            />
          )}

          {activeTab === "timeline" && (
            <PacketTimelineView
              packets={packets}
              alerts={alerts}
              traces={traces}
              onInspectPacketFlow={(flowId) => {
                setPacketFilter({ flow_id: flowId, limit: 200, offset: 0 });
                setActiveTab("packets");
              }}
              onJumpToAlerts={() => setActiveTab("alerts")}
              onJumpToTrace={(traceId) => {
                setSelectedTraceId(traceId);
                setActiveTab("infrastructure");
              }}
            />
          )}

          {activeTab === "map" && (
            <GlobalMapView
              traces={traces}
              selectedTraceId={selectedTraceId}
              onSelectTrace={setSelectedTraceId}
              cables={cables}
              onlineOptIn={settings?.online_enrichment_opt_in ?? false}
              onTraceIp={(ip) => handleTraceTarget(ip, null, null)}
              onEnrichIpOnline={handleEnrichIpOnline}
            />
          )}

          {activeTab === "packets" && (
            <PacketInspectorView
              packets={packets}
              filter={packetFilter}
              onChangeFilter={setPacketFilter}
            />
          )}

          {activeTab === "academy" && <AcademyView />}

          {activeTab === "settings" && (
            <SettingsAuditView
              settings={settings}
              adapters={adapters}
              auditLogs={auditLogs}
              isCaptureActive={isCaptureActive}
              onRefreshAdapters={() => void refreshSettingsAndAdapters()}
              onSaveSettings={handleSaveSettings}
              onResetSessionData={handleResetData}
            />
          )}
          </Suspense>
        </main>
      </div>

      <EvidenceMicroscopeDrawer
        evidence={flowEvidence}
        loading={evidenceLoading}
        error={evidenceError}
        onClose={() => {
          setSelectedFlowId(null);
          setFlowEvidence(null);
          setEvidenceError(null);
        }}
        onInspectPackets={(flowId) => {
          setPacketFilter({ flow_id: flowId, limit: 200, offset: 0 });
          setActiveTab("packets");
          setSelectedFlowId(null);
          setFlowEvidence(null);
        }}
        onTraceTarget={(ip, port, flowId) => {
          setSelectedFlowId(null);
          setFlowEvidence(null);
          void handleTraceTarget(ip, port, flowId).catch((err) =>
            setBannerError(String(err)),
          );
        }}
      />
    </div>
  );
}

export default App;
