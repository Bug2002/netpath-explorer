import { useEffect, useMemo, useState } from "react";
import {
  Activity,
  Clock,
  GitCommitHorizontal,
  Link2,
  Lock,
  Plus,
  Radio,
  RefreshCw,
  Send,
  Siren,
  Trash2,
  X,
} from "lucide-react";
import type {
  AlertSeverity,
  IncidentRecord,
  IncidentStatus,
  IntegrationConfig,
  IntegrationKind,
  OutageCheckResult,
  OutageHealthStatus,
} from "../types/netpath";
import { formatDateTimeNs } from "../utils/format";

interface IncidentCenterViewProps {
  incidents: IncidentRecord[];
  integrations: IntegrationConfig[];
  lastOutageCheck: OutageCheckResult | null;
  checkingOutage: boolean;
  syncingIntegrationId: string | null;
  onCreateIncident: (
    title: string,
    summary: string,
    severity: AlertSeverity,
    targetIp: string | null,
  ) => Promise<void>;
  onUpdateStatus: (
    incidentId: string,
    status: IncidentStatus,
    note: string | null,
  ) => Promise<void>;
  onAddNote: (incidentId: string, message: string) => Promise<void>;
  onSavePostmortem: (incidentId: string, note: string) => Promise<void>;
  onCheckOutage: (targetIp: string, tcpPort: number | null) => Promise<void>;
  onSaveIntegration: (config: IntegrationConfig) => Promise<void>;
  onDeleteIntegration: (integrationId: string) => Promise<void>;
  onSyncIntegration: (integrationId: string, incidentId: string | null) => Promise<void>;
  onExportWebhook: (integrationId: string, incidentId: string) => Promise<void>;
  onRefresh: () => Promise<void>;
}

function sevClass(sev: AlertSeverity): string {
  switch (sev) {
    case "critical":
      return "border-rose-500/60 bg-rose-500/20 text-rose-200";
    case "high":
      return "border-orange-500/50 bg-orange-500/20 text-orange-200";
    case "medium":
      return "border-amber-500/45 bg-amber-500/15 text-amber-200";
    default:
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-200";
  }
}

function outageClass(status: OutageHealthStatus): string {
  switch (status) {
    case "healthy":
      return "border-emerald-500/45 bg-emerald-500/15 text-emerald-200";
    case "icmp_filtered_tcp_up":
      return "border-cyan-500/45 bg-cyan-500/15 text-cyan-200";
    case "degraded":
      return "border-amber-500/45 bg-amber-500/15 text-amber-200";
    case "unreachable":
      return "border-rose-500/55 bg-rose-500/20 text-rose-200";
  }
}

export function IncidentCenterView({
  incidents,
  integrations,
  lastOutageCheck,
  checkingOutage,
  syncingIntegrationId,
  onCreateIncident,
  onUpdateStatus,
  onAddNote,
  onSavePostmortem,
  onCheckOutage,
  onSaveIntegration,
  onDeleteIntegration,
  onSyncIntegration,
  onExportWebhook,
  onRefresh,
}: IncidentCenterViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showNewForm, setShowNewForm] = useState(false);
  const [showIntegrations, setShowIntegrations] = useState(false);

  const [probeIp, setProbeIp] = useState("");
  const [probePort, setProbePort] = useState("443");

  const [newTitle, setNewTitle] = useState("");
  const [newSummary, setNewSummary] = useState("");
  const [newSev, setNewSev] = useState<AlertSeverity>("high");
  const [newTarget, setNewTarget] = useState("");

  const [noteDraft, setNoteDraft] = useState("");
  const [postmortemDraft, setPostmortemDraft] = useState("");
  const [replayIndex, setReplayIndex] = useState<number>(0);

  const [intKind, setIntKind] = useState<IntegrationKind>("github");
  const [intName, setIntName] = useState("");
  const [intBaseUrl, setIntBaseUrl] = useState("");
  const [intProject, setIntProject] = useState("");
  const [intSecret, setIntSecret] = useState("");
  const [intError, setIntError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const selected = useMemo(
    () => incidents.find((i) => i.incident_id === selectedId) ?? null,
    [incidents, selectedId],
  );

  useEffect(() => {
    setPostmortemDraft(selected?.postmortem_note ?? "");
    setReplayIndex(Math.max(0, (selected?.timeline.length ?? 1) - 1));
  }, [selected?.incident_id, selected?.postmortem_note, selected?.timeline.length]);

  const counts = useMemo(() => {
    let open = 0;
    let active = 0;
    let resolved = 0;
    for (const i of incidents) {
      if (i.status === "open") open += 1;
      else if (i.status === "resolved") resolved += 1;
      else active += 1;
    }
    return { open, active, resolved };
  }, [incidents]);

  const readonlyIntegrations = integrations.filter(
    (i) => i.enabled && !i.kind.endsWith("_webhook"),
  );
  const webhookIntegrations = integrations.filter(
    (i) => i.enabled && i.kind.endsWith("_webhook"),
  );

  const handleRunOutage = async (e: React.FormEvent) => {
    e.preventDefault();
    const ip = probeIp.trim();
    if (!ip) return;
    const portNum = probePort.trim() ? Number.parseInt(probePort, 10) : null;
    await onCheckOutage(
      ip,
      portNum && portNum >= 1 && portNum <= 65535 ? portNum : null,
    );
  };

  const handleSubmitIncident = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    await onCreateIncident(
      newTitle.trim(),
      newSummary.trim() || "Operator-recorded incident.",
      newSev,
      newTarget.trim() || null,
    );
    setNewTitle("");
    setNewSummary("");
    setNewTarget("");
    setShowNewForm(false);
  };

  const handleSubmitIntegration = async (e: React.FormEvent) => {
    e.preventDefault();
    setIntError(null);
    if (!intName.trim()) {
      setIntError("Integration name is required.");
      return;
    }
    const isWebhook = intKind.endsWith("_webhook");
    if (isWebhook && !intSecret.trim()) {
      setIntError("Webhook URL is required.");
      return;
    }
    try {
      await onSaveIntegration({
        integration_id: "",
        kind: intKind,
        name: intName.trim(),
        base_url: intBaseUrl.trim() || null,
        project_or_repo: intProject.trim() || null,
        token_or_webhook: intSecret.trim(),
        enabled: true,
        read_only: !isWebhook,
        last_sync_ns: null,
        last_status: null,
      });
      setIntName("");
      setIntBaseUrl("");
      setIntProject("");
      setIntSecret("");
    } catch (err) {
      setIntError(String(err));
    }
  };

  const visibleTimeline = selected
    ? selected.timeline.slice(0, Math.min(selected.timeline.length, replayIndex + 1))
    : [];

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto pr-1">
        {/* Header KPIs */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
              <Siren className="h-4 w-4 text-rose-300" />
              Incident Center
            </span>
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-rose-200">
              Open: {counts.open}
            </span>
            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-amber-200">
              Active: {counts.active}
            </span>
            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-emerald-200">
              Resolved: {counts.resolved}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setShowNewForm((v) => !v)}
              className="inline-flex items-center gap-1 rounded border border-rose-500/45 bg-rose-500/15 px-2.5 py-1.5 font-medium text-rose-200 hover:bg-rose-500/25"
            >
              <Plus className="h-3.5 w-3.5" />
              New Incident
            </button>
            <button
              type="button"
              onClick={() => setShowIntegrations((v) => !v)}
              className={`inline-flex items-center gap-1 rounded border px-2.5 py-1.5 font-medium ${
                showIntegrations
                  ? "border-cyan-500/50 bg-cyan-500/20 text-cyan-200"
                  : "border-[#243447] bg-[#0B1016] text-slate-300 hover:bg-[#16202C]"
              }`}
            >
              <Link2 className="h-3.5 w-3.5" />
              Integrations ({integrations.length})
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => {
                setRefreshing(true);
                void onRefresh().finally(() => setRefreshing(false));
              }}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
              title="Refresh incidents"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        {/* Dual Outage Confirmation Bar */}
        <form
          onSubmit={(e) => void handleRunOutage(e)}
          className="flex flex-wrap items-end gap-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3 text-xs"
        >
          <div className="min-w-48 flex-1">
            <label className="mb-1 flex items-center gap-1 text-[10px] text-slate-400">
              <Radio className="h-3 w-3 text-cyan-300" />
              Dual Outage Check Target IP (ICMP + TCP)
            </label>
            <input
              type="text"
              value={probeIp}
              onChange={(e) => setProbeIp(e.target.value)}
              placeholder="192.168.1.1 or 1.1.1.1"
              className="w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div className="w-24">
            <label className="mb-1 block text-[10px] text-slate-400">TCP Port</label>
            <input
              type="number"
              min={1}
              max={65535}
              value={probePort}
              onChange={(e) => setProbePort(e.target.value)}
              className="w-full rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 font-mono-tabular text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={checkingOutage}
            className="inline-flex items-center gap-1.5 rounded border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
          >
            <Activity className={`h-3.5 w-3.5 ${checkingOutage ? "animate-pulse" : ""}`} />
            {checkingOutage ? "Probing..." : "Run Dual Check"}
          </button>

          {lastOutageCheck && (
            <div
              className={`mt-1 flex w-full flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-[11px] ${outageClass(lastOutageCheck.status)}`}
            >
              <span>
                <strong>{lastOutageCheck.target_ip}</strong> — {lastOutageCheck.diagnosis}
              </span>
              <span className="font-mono-tabular text-[10px]">
                ICMP: {lastOutageCheck.icmp_reachable ? `UP (${lastOutageCheck.icmp_rtt_ms?.toFixed(1) ?? "?"}ms)` : "SILENT"} · TCP:{" "}
                {lastOutageCheck.tcp_reachable === null
                  ? "N/A"
                  : lastOutageCheck.tcp_reachable
                    ? `OPEN (${lastOutageCheck.tcp_connect_ms?.toFixed(1) ?? "?"}ms)`
                    : "CLOSED/TIMEOUT"}
              </span>
            </div>
          )}
        </form>

        {/* New Incident Form */}
        {showNewForm && (
          <form
            onSubmit={(e) => void handleSubmitIncident(e)}
            className="grid grid-cols-1 gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] p-3 text-xs md:grid-cols-12"
          >
            <input
              type="text"
              value={newTitle}
              onChange={(e) => setNewTitle(e.target.value)}
              placeholder="Incident title (e.g. Local gateway unreachable)"
              className="rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 md:col-span-4"
            />
            <input
              type="text"
              value={newTarget}
              onChange={(e) => setNewTarget(e.target.value)}
              placeholder="Target IP / Device (optional)"
              className="rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 md:col-span-3"
            />
            <select
              value={newSev}
              onChange={(e) => setNewSev(e.target.value as AlertSeverity)}
              className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 text-slate-200 md:col-span-2"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <button
              type="submit"
              className="rounded border border-rose-500/45 bg-rose-500/20 px-3 py-1.5 font-medium text-rose-200 hover:bg-rose-500/30 md:col-span-3"
            >
              Create Incident
            </button>
            <input
              type="text"
              value={newSummary}
              onChange={(e) => setNewSummary(e.target.value)}
              placeholder="Summary of observed impact..."
              className="rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 md:col-span-12"
            />
          </form>
        )}

        {/* Opt-In Integrations Panel */}
        {showIntegrations && (
          <section className="rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs space-y-2.5">
            <div>
              <h3 className="flex items-center gap-1.5 font-semibold text-slate-100">
                <Lock className="h-3.5 w-3.5 text-amber-300" />
                Explicit Opt-In Integrations (Read-Only First · Masked Secrets)
              </h3>
              <p className="text-[11px] text-slate-400">
                No ambient calls occur. Tokens and webhook URLs are masked in audit logs and never echoed in errors.
              </p>
            </div>
            <form
              onSubmit={(e) => void handleSubmitIntegration(e)}
              className="grid grid-cols-1 gap-2 rounded border border-[#1E2B3A] bg-[#121923] p-2.5 md:grid-cols-12"
            >
              <select
                value={intKind}
                onChange={(e) => setIntKind(e.target.value as IntegrationKind)}
                className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 text-slate-200 md:col-span-2"
              >
                <option value="github">GitHub (RO)</option>
                <option value="pagerduty">PagerDuty (RO)</option>
                <option value="jira">Jira (RO)</option>
                <option value="slack_webhook">Slack Webhook</option>
                <option value="teams_webhook">Teams Webhook</option>
              </select>
              <input
                type="text"
                value={intName}
                onChange={(e) => setIntName(e.target.value)}
                placeholder="Label"
                className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 text-slate-100 md:col-span-2"
              />
              <input
                type="text"
                value={intBaseUrl}
                onChange={(e) => setIntBaseUrl(e.target.value)}
                placeholder="Base URL (optional)"
                className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 font-mono-tabular text-slate-100 md:col-span-3"
              />
              <input
                type="text"
                value={intProject}
                onChange={(e) => setIntProject(e.target.value)}
                placeholder="owner/repo or project"
                className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 font-mono-tabular text-slate-100 md:col-span-2"
              />
              <input
                type="password"
                autoComplete="off"
                value={intSecret}
                onChange={(e) => setIntSecret(e.target.value)}
                placeholder="Token / Webhook URL"
                className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 text-slate-100 md:col-span-2"
              />
              <button
                type="submit"
                className="rounded border border-emerald-500/45 bg-emerald-500/20 px-2 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/30 md:col-span-1"
              >
                Save
              </button>
            </form>
            {intError && (
              <div className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-1 text-[11px] text-rose-200">
                {intError}
              </div>
            )}
            {integrations.length > 0 && (
              <div className="space-y-1.5">
                {integrations.map((cfg) => (
                  <div
                    key={cfg.integration_id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B3A] bg-[#121923] px-2.5 py-2 text-[11px]"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-100">{cfg.name}</span>
                      <span className="rounded border border-[#243447] bg-[#0B1016] px-1.5 py-0.5 font-mono-tabular text-[10px] text-cyan-200">
                        {cfg.kind}
                      </span>
                      <span className="text-slate-500">••••••••</span>
                      {cfg.last_status && (
                        <span className="text-slate-300">{cfg.last_status}</span>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {!cfg.kind.endsWith("_webhook") && (
                        <button
                          type="button"
                          disabled={syncingIntegrationId !== null}
                          onClick={() => void onSyncIntegration(cfg.integration_id, selected?.incident_id ?? null)}
                          className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[10px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-45"
                        >
                          {syncingIntegrationId === cfg.integration_id ? "Syncing..." : "Sync RO"}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => void onDeleteIntegration(cfg.integration_id)}
                        className="rounded border border-rose-500/35 bg-rose-500/10 p-1 text-rose-300 hover:bg-rose-500/20"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {/* Incidents List */}
        <div className="flex-1 overflow-auto rounded-lg border border-[#1E2B3A] bg-[#0F151E]">
          {incidents.length === 0 ? (
            <div className="flex h-48 items-center justify-center px-4 text-center text-xs text-slate-400">
              No incidents recorded yet. Run a Dual Outage Check above or create an incident manually to track timelines &amp; blast radius.
            </div>
          ) : (
            <table className="w-full text-left font-mono-tabular text-[11px]">
              <thead className="sticky top-0 border-b border-[#1E2B3A] bg-[#121923] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                <tr>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Incident</th>
                  <th className="px-3 py-2">Target</th>
                  <th className="px-3 py-2">Blast</th>
                  <th className="px-3 py-2">Events</th>
                  <th className="px-3 py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#172230]">
                {incidents.map((inc) => (
                  <tr
                    key={inc.incident_id}
                    onClick={() => setSelectedId(inc.incident_id)}
                    className={`cursor-pointer transition ${
                      selectedId === inc.incident_id ? "bg-cyan-500/15" : "hover:bg-[#141D29]"
                    }`}
                  >
                    <td className="px-3 py-2 font-sans">
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${sevClass(inc.severity)}`}>
                        {inc.severity}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-sans">
                      <div className="font-medium text-slate-100">{inc.title}</div>
                      <div className="font-mono-tabular text-[10px] text-slate-400">
                        {formatDateTimeNs(inc.updated_at_ns)}
                      </div>
                    </td>
                    <td className="px-3 py-2 text-cyan-200">{inc.target_ip ?? "—"}</td>
                    <td className="px-3 py-2 text-amber-200">
                      {inc.blast_radius ? `${inc.blast_radius.impacted_device_ids.length} deps` : "—"}
                    </td>
                    <td className="px-3 py-2 text-slate-300">{inc.timeline.length}</td>
                    <td className="px-3 py-2 font-sans uppercase text-slate-200">{inc.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {/* Incident Detail & Replay Drawer */}
      {selected && (
        <aside className="flex w-96 shrink-0 flex-col border-l border-[#1E2B3A] bg-[#0F151E] text-xs">
          <div className="flex items-start justify-between gap-2 border-b border-[#1E2B3A] px-3.5 py-3">
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${sevClass(selected.severity)}`}>
                  {selected.severity}
                </span>
                <span className="text-[10px] uppercase text-slate-400">{selected.status}</span>
              </div>
              <h3 className="mt-1 text-sm font-semibold text-slate-100">{selected.title}</h3>
            </div>
            <button
              type="button"
              onClick={() => setSelectedId(null)}
              className="rounded border border-[#243447] p-1 text-slate-400 hover:text-slate-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
            <p className="text-slate-200">{selected.summary}</p>

            {/* Lifecycle Transitions */}
            <div className="flex flex-wrap gap-1.5">
              {(["open", "acknowledged", "investigating", "mitigated", "resolved"] as IncidentStatus[]).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => void onUpdateStatus(selected.incident_id, st, null)}
                  className={`rounded border px-2 py-1 text-[10px] capitalize ${
                    selected.status === st
                      ? "border-cyan-500/50 bg-cyan-500/20 text-cyan-200"
                      : "border-[#243447] bg-[#0B1016] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>

            {/* Blast Radius */}
            {selected.blast_radius && (
              <div className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11px]">
                <div className="font-semibold text-amber-200">
                  Blast Radius from {selected.blast_radius.root_label} ({selected.blast_radius.impacted_device_ids.length} downstream)
                </div>
                {selected.blast_radius.impacted_device_names.length > 0 && (
                  <div className="mt-1 text-amber-100">
                    Devices: {selected.blast_radius.impacted_device_names.slice(0, 8).join(", ")}
                  </div>
                )}
                {selected.blast_radius.impacted_countries.length > 0 && (
                  <div className="mt-0.5 text-amber-100/80">
                    Countries: {selected.blast_radius.impacted_countries.join(", ")}
                  </div>
                )}
              </div>
            )}

            {/* Replay Timeline Scrubber */}
            <div className="space-y-2 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
              <div className="flex items-center justify-between text-[11px] font-semibold text-slate-100">
                <span className="inline-flex items-center gap-1.5">
                  <Clock className="h-3.5 w-3.5 text-cyan-300" />
                  Timeline Replay ({visibleTimeline.length}/{selected.timeline.length})
                </span>
              </div>
              {selected.timeline.length > 1 && (
                <input
                  type="range"
                  min={0}
                  max={selected.timeline.length - 1}
                  value={Math.min(replayIndex, selected.timeline.length - 1)}
                  onChange={(e) => setReplayIndex(Number(e.target.value))}
                  className="w-full accent-cyan-500"
                />
              )}
              <ol className="max-h-44 space-y-1.5 overflow-y-auto pr-1">
                {visibleTimeline.map((ev) => (
                  <li key={ev.event_id} className="rounded border border-[#1E2B3A] bg-[#0B1016] p-1.5 text-[10px]">
                    <div className="flex items-center justify-between text-slate-400">
                      <span className="uppercase text-cyan-300">{ev.kind.replaceAll("_", " ")}</span>
                      <span className="font-mono-tabular">{formatDateTimeNs(ev.timestamp_ns)}</span>
                    </div>
                    <div className="mt-0.5 text-slate-200">{ev.message}</div>
                  </li>
                ))}
              </ol>
              <div className="flex gap-1.5 pt-1">
                <input
                  type="text"
                  value={noteDraft}
                  onChange={(e) => setNoteDraft(e.target.value)}
                  placeholder="Add investigation step..."
                  className="min-w-0 flex-1 rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-[11px] text-slate-100"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (!noteDraft.trim()) return;
                    void onAddNote(selected.incident_id, noteDraft.trim()).then(() => setNoteDraft(""));
                  }}
                  className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[10px] text-cyan-200"
                >
                  Add
                </button>
              </div>
            </div>

            {/* Commit / External Refs & Explicit Exports */}
            {(selected.commit_refs.length > 0 || readonlyIntegrations.length > 0 || webhookIntegrations.length > 0) && (
              <div className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
                <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-100">
                  <GitCommitHorizontal className="h-3.5 w-3.5 text-teal-300" />
                  External Commits &amp; ChatOps
                </div>
                {selected.commit_refs.map((c) => (
                  <div key={c.sha} className="rounded bg-[#0B1016] px-2 py-1 font-mono-tabular text-[10px] text-slate-300">
                    <span className="text-teal-300">{c.sha}</span> · {c.message}
                  </div>
                ))}
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {readonlyIntegrations.map((cfg) => (
                    <button
                      key={cfg.integration_id}
                      type="button"
                      onClick={() => void onSyncIntegration(cfg.integration_id, selected.incident_id)}
                      className="rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[10px] text-cyan-200"
                    >
                      Sync {cfg.name}
                    </button>
                  ))}
                  {webhookIntegrations.map((cfg) => (
                    <button
                      key={cfg.integration_id}
                      type="button"
                      onClick={() => void onExportWebhook(cfg.integration_id, selected.incident_id)}
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-1 text-[10px] text-emerald-200"
                    >
                      <Send className="h-3 w-3" />
                      Send {cfg.name}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Postmortem */}
            <div className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
              <div className="text-[11px] font-semibold text-slate-100">Postmortem &amp; Lessons Learned</div>
              <textarea
                rows={3}
                value={postmortemDraft}
                onChange={(e) => setPostmortemDraft(e.target.value)}
                placeholder="Document root cause, fix applied, and follow-up lessons..."
                className="w-full resize-none rounded border border-[#243447] bg-[#0B1016] p-2 text-[11px] text-slate-100"
              />
              <button
                type="button"
                onClick={() => void onSavePostmortem(selected.incident_id, postmortemDraft)}
                className="w-full rounded border border-emerald-500/45 bg-emerald-500/15 px-3 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/25"
              >
                Save Postmortem
              </button>
            </div>
          </div>
        </aside>
      )}
    </div>
  );
}
