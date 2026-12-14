import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  FileSearch,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Upload,
  X,
} from "lucide-react";
import type {
  AlertRecord,
  AlertSeverity,
  AlertSource,
  AlertStatus,
  DetectionRule,
  ExternalIdsAvailability,
  HostBaseline,
} from "../types/netpath";
import { confidenceBadgeClass, formatDateTimeNs } from "../utils/format";

interface AlertCenterViewProps {
  alerts: AlertRecord[];
  rules: DetectionRule[];
  baselines: HostBaseline[];
  idsAvailability: ExternalIdsAvailability | null;
  sysmonStatus: string;
  selectedSessionId: string | null;
  hasSessionPcap: boolean;
  scanning: boolean;
  importingLog: boolean;
  runningExternalIds: boolean;
  onRunScan: () => Promise<void>;
  onUpdateAlertStatus: (
    alertId: string,
    status: AlertStatus,
    note: string | null,
  ) => Promise<void>;
  onToggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  onImportIdsLog: (path: string, engine: string | null) => Promise<void>;
  onRunExternalIds: (engine: "suricata" | "zeek") => Promise<void>;
  onRefresh: () => Promise<void>;
  onInspectFlow: (flowId: string) => void;
  onInspectPackets: (flowId: string) => void;
}

function severityBadgeClass(sev: AlertSeverity): string {
  switch (sev) {
    case "critical":
      return "border-rose-500/60 bg-rose-500/20 text-rose-200";
    case "high":
      return "border-orange-500/50 bg-orange-500/20 text-orange-200";
    case "medium":
      return "border-amber-500/45 bg-amber-500/15 text-amber-200";
    case "low":
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-200";
    default:
      return "border-slate-500/40 bg-slate-600/20 text-slate-300";
  }
}

function statusBadgeClass(status: AlertStatus): string {
  switch (status) {
    case "confirmed":
      return "border-rose-500/45 bg-rose-500/15 text-rose-200";
    case "benign":
      return "border-emerald-500/45 bg-emerald-500/15 text-emerald-200";
    case "resolved":
      return "border-cyan-500/45 bg-cyan-500/15 text-cyan-200";
    default:
      return "border-amber-500/45 bg-amber-500/15 text-amber-200";
  }
}

function formatByteCount(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(2)} MiB`;
  if (bytes >= 1_024) return `${(bytes / 1_024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

export function AlertCenterView({
  alerts,
  rules,
  baselines,
  idsAvailability,
  sysmonStatus,
  selectedSessionId,
  hasSessionPcap,
  scanning,
  importingLog,
  runningExternalIds,
  onRunScan,
  onUpdateAlertStatus,
  onToggleRule,
  onImportIdsLog,
  onRunExternalIds,
  onRefresh,
  onInspectFlow,
  onInspectPackets,
}: AlertCenterViewProps) {
  const [severityFilter, setSeverityFilter] = useState<"all" | AlertSeverity>("all");
  const [statusFilter, setStatusFilter] = useState<"all" | AlertStatus>("all");
  const [sourceFilter, setSourceFilter] = useState<"all" | AlertSource>("all");
  const [search, setSearch] = useState("");
  const [selectedAlertId, setSelectedAlertId] = useState<string | null>(null);
  const [noteDraft, setNoteDraft] = useState("");
  const [savingStatus, setSavingStatus] = useState(false);
  const [showRulesPanel, setShowRulesPanel] = useState(false);
  const [refreshing, setRefreshing] = useState(false);

  const filteredAlerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return alerts.filter((a) => {
      if (severityFilter !== "all" && a.severity !== severityFilter) return false;
      if (statusFilter !== "all" && a.status !== statusFilter) return false;
      if (sourceFilter !== "all" && a.source !== sourceFilter) return false;
      if (q) {
        const hay = [
          a.title,
          a.description,
          a.rule_id,
          a.src_ip ?? "",
          a.dst_ip ?? "",
          a.process_name ?? "",
          a.mitre?.technique_id ?? "",
          a.evidence_summary,
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [alerts, severityFilter, statusFilter, sourceFilter, search]);

  const selectedAlert = useMemo(
    () => alerts.find((a) => a.alert_id === selectedAlertId) ?? null,
    [alerts, selectedAlertId],
  );

  useEffect(() => {
    setNoteDraft(selectedAlert?.analyst_note ?? "");
  }, [selectedAlert?.alert_id, selectedAlert?.analyst_note]);

  const counts = useMemo(() => {
    let open = 0;
    let highCrit = 0;
    let confirmed = 0;
    let benign = 0;
    for (const a of alerts) {
      if (a.status === "open") open += 1;
      if (a.severity === "high" || a.severity === "critical") highCrit += 1;
      if (a.status === "confirmed") confirmed += 1;
      if (a.status === "benign") benign += 1;
    }
    return { open, highCrit, confirmed, benign };
  }, [alerts]);

  const handleImportLog = async () => {
    const sel = await open({
      multiple: false,
      title: "Import Suricata EVE JSON or Zeek Log",
      filters: [{ name: "IDS Logs", extensions: ["json", "log", "txt"] }],
    });
    if (typeof sel === "string" && sel.trim()) {
      await onImportIdsLog(sel, null);
    }
  };

  const handleStatusChange = async (status: AlertStatus) => {
    if (!selectedAlert) return;
    setSavingStatus(true);
    try {
      await onUpdateAlertStatus(selectedAlert.alert_id, status, noteDraft.trim() || null);
    } finally {
      setSavingStatus(false);
    }
  };

  const suricataOk = idsAvailability?.suricata_available ?? false;
  const zeekOk = idsAvailability?.zeek_available ?? false;

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto pr-1">
        {/* KPI Header & Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
              <ShieldAlert className="h-4 w-4 text-amber-300" />
              Alert Center
            </span>
            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-amber-200">
              Open: {counts.open}
            </span>
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-rose-200">
              High / Crit: {counts.highCrit}
            </span>
            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-emerald-200">
              Benign: {counts.benign}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-slate-300">
              Confirmed: {counts.confirmed}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={scanning}
              onClick={() => void onRunScan()}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/45 bg-cyan-500/15 px-2.5 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <Play className={`h-3.5 w-3.5 ${scanning ? "animate-pulse" : ""}`} />
              {scanning ? "Scanning..." : "Run Detection Scan"}
            </button>
            <button
              type="button"
              disabled={importingLog}
              onClick={() => void handleImportLog()}
              className="inline-flex items-center gap-1.5 rounded border border-teal-500/45 bg-teal-500/15 px-2.5 py-1.5 font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {importingLog ? "Importing..." : "Import EVE / Zeek"}
            </button>
            <button
              type="button"
              onClick={() => setShowRulesPanel((v) => !v)}
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 font-medium ${
                showRulesPanel
                  ? "border-amber-500/50 bg-amber-500/20 text-amber-200"
                  : "border-[#243447] bg-[#0B1016] text-slate-300 hover:bg-[#16202C]"
              }`}
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              Rules &amp; Baselines ({rules.filter((r) => r.enabled).length}/{rules.length})
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => {
                setRefreshing(true);
                void onRefresh().finally(() => setRefreshing(false));
              }}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C] disabled:opacity-50"
              title="Refresh alerts"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        {/* Sensor / External IDS Availability Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#1E2B3A] bg-[#0F151E] px-3 py-2 text-[11px]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-emerald-200">
              Native Rust Core: Active ({rules.filter((r) => r.enabled).length} rules)
            </span>
            <span
              className={`rounded border px-2 py-0.5 ${
                suricataOk
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                  : "border-slate-600/40 bg-slate-700/20 text-slate-400"
              }`}
            >
              Suricata: {idsAvailability?.suricata_status ?? "Checking..."}
            </span>
            <span
              className={`rounded border px-2 py-0.5 ${
                zeekOk
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-200"
                  : "border-slate-600/40 bg-slate-700/20 text-slate-400"
              }`}
            >
              Zeek: {idsAvailability?.zeek_status ?? "Checking..."}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 text-slate-300">
              Sysmon: {sysmonStatus}
            </span>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={!suricataOk || !selectedSessionId || !hasSessionPcap || runningExternalIds}
              onClick={() => void onRunExternalIds("suricata")}
              title={
                !suricataOk
                  ? "Install Suricata or configure path override in Settings"
                  : !hasSessionPcap
                    ? "Select an imported PCAP session first"
                    : "Run Suricata CLI over selected PCAP"
              }
              className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-[10px] text-slate-300 hover:bg-[#16202C] disabled:cursor-not-allowed disabled:opacity-40"
            >
              Run Suricata
            </button>
            <button
              type="button"
              disabled={!zeekOk || !selectedSessionId || !hasSessionPcap || runningExternalIds}
              onClick={() => void onRunExternalIds("zeek")}
              title={
                !zeekOk
                  ? "Install Zeek or configure path override in Settings"
                  : !hasSessionPcap
                    ? "Select an imported PCAP session first"
                    : "Run Zeek CLI over selected PCAP"
              }
              className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-[10px] text-slate-300 hover:bg-[#16202C] disabled:cursor-not-allowed disabled:opacity-40"
            >
              Run Zeek
            </button>
          </div>
        </div>

        {/* Collapsible Rules & Baselines */}
        {showRulesPanel && (
          <section className="grid grid-cols-1 gap-3 rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs lg:grid-cols-3">
            <div className="space-y-2 lg:col-span-2">
              <div className="flex items-center justify-between">
                <h3 className="flex items-center gap-1.5 font-semibold text-slate-100">
                  <Shield className="h-4 w-4 text-cyan-300" />
                  Built-In Detection Rules
                </h3>
                <span className="text-[10px] text-slate-400">
                  Toggles persist across restarts &amp; session resets
                </span>
              </div>
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {rules.map((r) => (
                  <label
                    key={r.rule_id}
                    className="flex cursor-pointer items-start gap-2 rounded border border-[#1E2B3A] bg-[#121923] px-2.5 py-2 hover:border-[#2C3E52]"
                  >
                    <input
                      type="checkbox"
                      checked={r.enabled}
                      onChange={() => void onToggleRule(r.rule_id, !r.enabled)}
                      className="mt-0.5 accent-cyan-500"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <span className="font-medium text-slate-100">{r.name}</span>
                        <span
                          className={`rounded border px-1 py-0.5 text-[9px] uppercase ${severityBadgeClass(r.severity)}`}
                        >
                          {r.severity}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-slate-400">
                        {r.category}
                        {r.mitre ? ` · ${r.mitre.technique_id}` : ""}
                      </div>
                    </div>
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <h3 className="flex items-center gap-1.5 font-semibold text-slate-100">
                <Activity className="h-4 w-4 text-emerald-300" />
                Learned Host Baselines ({baselines.length})
              </h3>
              <div className="max-h-56 overflow-y-auto rounded border border-[#1E2B3A] bg-[#0B1016]">
                {baselines.length === 0 ? (
                  <div className="px-3 py-4 text-center text-[11px] text-slate-400">
                    Run a detection scan to build outbound baselines.
                  </div>
                ) : (
                  <table className="w-full text-left font-mono-tabular text-[10px]">
                    <thead className="border-b border-[#1E2B3A] font-sans text-slate-400">
                      <tr>
                        <th className="px-2 py-1.5">Host</th>
                        <th className="px-2 py-1.5">Flows</th>
                        <th className="px-2 py-1.5">Avg TX</th>
                        <th className="px-2 py-1.5">Max TX</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#172230]">
                      {baselines.map((b) => (
                        <tr key={b.baseline_key}>
                          <td className="px-2 py-1.5 text-cyan-200">{b.host_ip}</td>
                          <td className="px-2 py-1.5 text-slate-300">{b.flow_count}</td>
                          <td className="px-2 py-1.5 text-slate-300">
                            {formatByteCount(b.avg_bytes_tx)}
                          </td>
                          <td className="px-2 py-1.5 text-slate-200">
                            {formatByteCount(b.max_bytes_tx)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </section>
        )}

        {/* Filter Bar */}
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] px-3 py-2 text-xs">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as "all" | AlertSeverity)}
            className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-slate-200"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "all" | AlertStatus)}
            className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-slate-200"
          >
            <option value="all">All Statuses</option>
            <option value="open">Open</option>
            <option value="confirmed">Confirmed</option>
            <option value="benign">Benign</option>
            <option value="resolved">Resolved</option>
          </select>

          <select
            value={sourceFilter}
            onChange={(e) => setSourceFilter(e.target.value as "all" | AlertSource)}
            className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-slate-200"
          >
            <option value="all">All Sources</option>
            <option value="native_rule">Native Rule</option>
            <option value="behavioral">Behavioral</option>
            <option value="sysmon">Sysmon</option>
            <option value="suricata">Suricata</option>
            <option value="zeek">Zeek</option>
          </select>

          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search alert title, IP, PID, process, MITRE..."
            className="min-w-48 flex-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1 text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        {/* Alerts Table */}
        <div className="flex-1 overflow-auto rounded-lg border border-[#1E2B3A] bg-[#0F151E]">
          {filteredAlerts.length === 0 ? (
            <div className="flex h-48 flex-col items-center justify-center gap-2 px-4 text-center text-xs text-slate-400">
              <ShieldCheck className="h-7 w-7 text-emerald-400/70" />
              <div>
                No alerts match the current filter. Import a PCAP, run a Detection Scan, or import a Suricata `eve.json` / Zeek log.
              </div>
            </div>
          ) : (
            <table className="w-full text-left font-mono-tabular text-[11px]">
              <thead className="sticky top-0 border-b border-[#1E2B3A] bg-[#121923] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                <tr>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Alert / Rule</th>
                  <th className="px-3 py-2">MITRE</th>
                  <th className="px-3 py-2">Source</th>
                  <th className="px-3 py-2">Endpoints</th>
                  <th className="px-3 py-2">Process</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172230]">
                {filteredAlerts.map((a) => {
                  const selected = selectedAlertId === a.alert_id;
                  return (
                    <tr
                      key={a.alert_id}
                      onClick={() => setSelectedAlertId(a.alert_id)}
                      className={`cursor-pointer transition ${
                        selected ? "bg-cyan-500/15" : "hover:bg-[#141D29]"
                      }`}
                    >
                      <td className="px-3 py-2 font-sans">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${severityBadgeClass(a.severity)}`}
                        >
                          {a.severity}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <div className="font-medium text-slate-100">{a.title}</div>
                        <div className="font-mono-tabular text-[10px] text-slate-400">
                          {a.rule_id} · {formatDateTimeNs(a.observed_at_ns)}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-amber-200">
                        {a.mitre ? a.mitre.technique_id : "—"}
                      </td>
                      <td className="px-3 py-2 font-sans text-slate-300">
                        {a.source.replaceAll("_", " ")}
                      </td>
                      <td className="px-3 py-2 text-cyan-200">
                        {a.src_ip ?? "—"} &rarr; {a.dst_ip ?? "—"}
                        {a.dst_port ? `:${a.dst_port}` : ""}
                      </td>
                      <td className="px-3 py-2 font-sans text-slate-300">
                        {a.process_name
                          ? `${a.process_name}${a.process_id ? ` (${a.process_id})` : ""}`
                          : a.process_id
                            ? `PID ${a.process_id}`
                            : "Unknown"}
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${statusBadgeClass(a.status)}`}
                        >
                          {a.status}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Alert Evidence Drawer */}
      {selectedAlert && (
        <aside className="flex w-96 shrink-0 flex-col border-l border-[#1E2B3A] bg-[#0F151E] text-xs">
          <div className="flex items-start justify-between gap-2 border-b border-[#1E2B3A] px-3.5 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${severityBadgeClass(selectedAlert.severity)}`}
                >
                  {selectedAlert.severity}
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${statusBadgeClass(selectedAlert.status)}`}
                >
                  {selectedAlert.status}
                </span>
              </div>
              <h3 className="mt-1.5 text-sm font-semibold text-slate-100">
                {selectedAlert.title}
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setSelectedAlertId(null)}
              className="rounded border border-[#243447] p-1 text-slate-400 hover:text-slate-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
            <p className="leading-relaxed text-slate-200">{selectedAlert.description}</p>

            <div className="flex items-center justify-between rounded border border-[#1E2B3A] bg-[#121923] px-2.5 py-2">
              <span className="text-[11px] text-slate-400">Evidence Confidence</span>
              <span
                className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(selectedAlert.confidence)}`}
              >
                {selectedAlert.confidence}
              </span>
            </div>

            {selectedAlert.mitre && (
              <div className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-amber-200">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  MITRE ATT&amp;CK · {selectedAlert.mitre.technique_id}
                </div>
                <div className="mt-1 text-[11px] text-amber-100">
                  {selectedAlert.mitre.technique_name} ({selectedAlert.mitre.tactic})
                </div>
              </div>
            )}

            <dl className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5 font-mono-tabular text-[11px]">
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Rule / Engine</dt>
                <dd className="text-slate-200">
                  {selectedAlert.rule_id} ({selectedAlert.source})
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Observed Endpoints</dt>
                <dd className="break-all text-cyan-200">
                  {selectedAlert.src_ip ?? "Unknown"} &rarr; {selectedAlert.dst_ip ?? "Unknown"}
                  {selectedAlert.dst_port ? `:${selectedAlert.dst_port}` : ""}{" "}
                  {selectedAlert.protocol ? `(${selectedAlert.protocol})` : ""}
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Process Attribution</dt>
                <dd className="text-slate-200">
                  {selectedAlert.process_name ?? "Unknown"}{" "}
                  {selectedAlert.process_id !== null ? `(PID ${selectedAlert.process_id})` : ""}
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Evidence Summary</dt>
                <dd className="mt-0.5 break-all rounded bg-[#0B1016] p-1.5 text-[10px] text-slate-300">
                  {selectedAlert.evidence_summary}
                </dd>
              </div>
            </dl>

            {selectedAlert.flow_ids.length > 0 && (
              <div className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
                <div className="text-[11px] font-medium text-slate-200">
                  Linked Flows ({selectedAlert.flow_ids.length})
                </div>
                <div className="space-y-1">
                  {selectedAlert.flow_ids.slice(0, 5).map((fid) => (
                    <div
                      key={fid}
                      className="flex items-center justify-between gap-1.5 rounded border border-[#1E2B3A] bg-[#0B1016] px-2 py-1"
                    >
                      <span className="truncate font-mono-tabular text-[10px] text-slate-300">
                        {fid}
                      </span>
                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          onClick={() => onInspectFlow(fid)}
                          className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 text-[10px] text-cyan-200 hover:bg-cyan-500/25"
                        >
                          <Eye className="h-3 w-3" />
                          Flow
                        </button>
                        <button
                          type="button"
                          onClick={() => onInspectPackets(fid)}
                          className="inline-flex items-center gap-1 rounded border border-teal-500/40 bg-teal-500/15 px-1.5 py-0.5 text-[10px] text-teal-200 hover:bg-teal-500/25"
                        >
                          <FileSearch className="h-3 w-3" />
                          Packets
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Analyst Feedback */}
            <div className="space-y-2 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
              <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-100">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-300" />
                Analyst Triage &amp; Feedback
              </div>
              <textarea
                rows={3}
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
                placeholder="Optional note (persisted & preserved across re-scans)..."
                className="w-full resize-none rounded border border-[#243447] bg-[#0B1016] p-2 text-[11px] text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  disabled={savingStatus}
                  onClick={() => void handleStatusChange("confirmed")}
                  className="rounded border border-rose-500/45 bg-rose-500/15 px-2.5 py-1.5 font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-50"
                >
                  Confirm Threat
                </button>
                <button
                  type="button"
                  disabled={savingStatus}
                  onClick={() => void handleStatusChange("benign")}
                  className="rounded border border-emerald-500/45 bg-emerald-500/15 px-2.5 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  Mark Benign
                </button>
                <button
                  type="button"
                  disabled={savingStatus}
                  onClick={() => void handleStatusChange("resolved")}
                  className="rounded border border-cyan-500/45 bg-cyan-500/15 px-2.5 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
                >
                  Resolve
                </button>
                <button
                  type="button"
                  disabled={savingStatus}
                  onClick={() => void handleStatusChange("open")}
                  className="rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-medium text-slate-300 hover:bg-[#16202C] disabled:opacity-50"
                >
                  Reopen
                </button>
              </div>
            </div>
          </div>
        </aside>
      )}
    </div>
  );
}
