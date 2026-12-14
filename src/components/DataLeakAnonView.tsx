import { useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  ArrowRight,
  Eye,
  EyeOff,
  FileSearch,
  FileText,
  Info,
  Lock,
  RefreshCw,
  ShieldAlert,
  Upload,
  X,
} from "lucide-react";
import type {
  AlertSeverity,
  AnonTraceReport,
  AnonymizerEntry,
  AnonymizerKind,
  DataLeakIncident,
  FileAccessEvent,
} from "../types/netpath";
import { confidenceBadgeClass, formatDateTimeNs } from "../utils/format";

interface DataLeakAnonViewProps {
  incidents: DataLeakIncident[];
  anonTraces: AnonTraceReport[];
  anonymizerEntries: AnonymizerEntry[];
  fileEvents: FileAccessEvent[];
  importingAnonList: boolean;
  importingFileLog: boolean;
  onImportAnonymizerList: (path: string, defaultKind: AnonymizerKind | null) => Promise<void>;
  onImportFileAccessLog: (path: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onInspectFlow: (flowId: string) => void;
  onInspectPackets: (flowId: string) => void;
}

function formatByteCount(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes >= 1_048_576) return `${(bytes / 1_048_576).toFixed(2)} MiB`;
  if (bytes >= 1_024) return `${(bytes / 1_024).toFixed(1)} KiB`;
  return `${Math.round(bytes)} B`;
}

function riskBadgeClass(level: AlertSeverity): string {
  switch (level) {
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

function kindBadgeClass(kind: AnonymizerKind): string {
  switch (kind) {
    case "tor_exit":
      return "border-purple-500/50 bg-purple-500/20 text-purple-200";
    case "vpn":
      return "border-indigo-500/45 bg-indigo-500/20 text-indigo-200";
    case "proxy":
      return "border-amber-500/45 bg-amber-500/15 text-amber-200";
    case "cloud_storage":
      return "border-teal-500/45 bg-teal-500/15 text-teal-200";
    default:
      return "border-slate-600/40 bg-slate-700/20 text-slate-400";
  }
}

export function DataLeakAnonView({
  incidents,
  anonTraces,
  anonymizerEntries,
  fileEvents,
  importingAnonList,
  importingFileLog,
  onImportAnonymizerList,
  onImportFileAccessLog,
  onRefresh,
  onInspectFlow,
  onInspectPackets,
}: DataLeakAnonViewProps) {
  const [subTab, setSubTab] = useState<"leaks" | "anon">("leaks");
  const [anonOnly, setAnonOnly] = useState(false);
  const [search, setSearch] = useState("");
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const filteredIncidents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return incidents.filter((inc) => {
      if (anonOnly && inc.anonymizer_kind === "none") return false;
      if (q) {
        const hay = [
          inc.title,
          inc.src_ip,
          inc.dst_ip,
          inc.sni ?? "",
          inc.provider ?? "",
          inc.process_name ?? "",
          ...inc.correlated_files.map((f) => f.file_path),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [incidents, anonOnly, search]);

  const selectedIncident = useMemo(
    () => incidents.find((i) => i.incident_id === selectedIncidentId) ?? null,
    [incidents, selectedIncidentId],
  );

  const handlePickAnonList = async () => {
    const sel = await open({
      multiple: false,
      title: "Import Local Anonymizer / Tor Exit List (TXT, CSV, JSON)",
      filters: [{ name: "IP / CIDR Lists", extensions: ["txt", "csv", "json"] }],
    });
    if (typeof sel === "string" && sel.trim()) {
      await onImportAnonymizerList(sel, null);
    }
  };

  const handlePickFileLog = async () => {
    const sel = await open({
      multiple: false,
      title: "Import Local File-Access / Sysmon-11 Log (CSV, JSON)",
      filters: [{ name: "File-Access Logs", extensions: ["csv", "json"] }],
    });
    if (typeof sel === "string" && sel.trim()) {
      await onImportFileAccessLog(sel);
    }
  };

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto pr-1">
        {/* Header & Imports */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
              <EyeOff className="h-4 w-4 text-purple-300" />
              Data Leak &amp; ANON TRACE
            </span>
            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-rose-200">
              Incidents: {incidents.length}
            </span>
            <span className="rounded border border-purple-500/40 bg-purple-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-purple-200">
              Anon Flows: {anonTraces.length}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-slate-300">
              IP/CIDR List: {anonymizerEntries.length}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-slate-300">
              File Logs: {fileEvents.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={importingAnonList}
              onClick={() => void handlePickAnonList()}
              className="inline-flex items-center gap-1.5 rounded border border-purple-500/45 bg-purple-500/15 px-2.5 py-1.5 font-medium text-purple-200 hover:bg-purple-500/25 disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {importingAnonList ? "Importing List..." : "Import Tor / VPN List"}
            </button>
            <button
              type="button"
              disabled={importingFileLog}
              onClick={() => void handlePickFileLog()}
              className="inline-flex items-center gap-1.5 rounded border border-teal-500/45 bg-teal-500/15 px-2.5 py-1.5 font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-50"
            >
              <FileText className="h-3.5 w-3.5" />
              {importingFileLog ? "Importing Logs..." : "Import File-Access Log"}
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => {
                setRefreshing(true);
                void onRefresh().finally(() => setRefreshing(false));
              }}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C] disabled:opacity-50"
              title="Refresh correlations"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>

        {/* Anti-Fabrication Visibility Disclaimer */}
        <div className="flex items-start gap-2 rounded-md border border-indigo-500/35 bg-indigo-500/10 px-3 py-2 text-[11px] text-indigo-100">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-indigo-300" />
          <span>
            NETPATH never claims to deanonymize encrypted VPN, proxy, or Tor traffic beyond the last visible hop. Opaque tunnel segments remain explicitly marked unknown without out-of-band provider or endpoint telemetry.
          </span>
        </div>

        {/* Mode Tabs & Filter */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] px-3 py-2 text-xs">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setSubTab("leaks")}
              className={`rounded px-3 py-1 font-medium ${
                subTab === "leaks"
                  ? "border border-cyan-500/45 bg-cyan-500/20 text-cyan-200"
                  : "border border-[#243447] bg-[#0B1016] text-slate-400 hover:text-slate-200"
              }`}
            >
              Data Leak Investigator ({incidents.length})
            </button>
            <button
              type="button"
              onClick={() => setSubTab("anon")}
              className={`rounded px-3 py-1 font-medium ${
                subTab === "anon"
                  ? "border border-purple-500/45 bg-purple-500/20 text-purple-200"
                  : "border border-[#243447] bg-[#0B1016] text-slate-400 hover:text-slate-200"
              }`}
            >
              ANON TRACE Explorer ({anonTraces.length})
            </button>
          </div>

          {subTab === "leaks" && (
            <div className="flex flex-wrap items-center gap-2">
              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={anonOnly}
                  onChange={(e) => setAnonOnly(e.target.checked)}
                  className="accent-purple-500"
                />
                Anonymizer / Cloud only
              </label>
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search process, SNI, IP, file path..."
                className="w-60 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1 text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          )}
        </div>

        {/* Sub-view 1: Data Leak Investigator */}
        {subTab === "leaks" && (
          <div className="flex-1 overflow-auto rounded-lg border border-[#1E2B3A] bg-[#0F151E]">
            {filteredIncidents.length === 0 ? (
              <div className="flex h-48 items-center justify-center px-4 text-center text-xs text-slate-400">
                No large outbound transfers, anonymizer flows, or file-correlated incidents observed for the current session.
              </div>
            ) : (
              <table className="w-full text-left font-mono-tabular text-[11px]">
                <thead className="sticky top-0 border-b border-[#1E2B3A] bg-[#121923] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                  <tr>
                    <th className="px-3 py-2">Risk</th>
                    <th className="px-3 py-2">Transfer Incident</th>
                    <th className="px-3 py-2">Category</th>
                    <th className="px-3 py-2">Process</th>
                    <th className="px-3 py-2">TX Bytes</th>
                    <th className="px-3 py-2">Baseline</th>
                    <th className="px-3 py-2">Files</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172230]">
                  {filteredIncidents.map((inc) => {
                    const selected = selectedIncidentId === inc.incident_id;
                    return (
                      <tr
                        key={inc.incident_id}
                        onClick={() => setSelectedIncidentId(inc.incident_id)}
                        className={`cursor-pointer transition ${
                          selected ? "bg-cyan-500/15" : "hover:bg-[#141D29]"
                        }`}
                      >
                        <td className="px-3 py-2 font-sans">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${riskBadgeClass(inc.risk_level)}`}
                          >
                            {inc.risk_level}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-sans">
                          <div className="font-medium text-slate-100">{inc.title}</div>
                          <div className="font-mono-tabular text-[10px] text-slate-400">
                            {inc.src_ip} &rarr; {inc.dst_ip}:{inc.dst_port} ·{" "}
                            {formatDateTimeNs(inc.observed_at_ns)}
                          </div>
                        </td>
                        <td className="px-3 py-2 font-sans">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${kindBadgeClass(inc.anonymizer_kind)}`}
                          >
                            {inc.anonymizer_kind.replaceAll("_", " ")}
                          </span>
                        </td>
                        <td className="px-3 py-2 font-sans text-slate-300">
                          {inc.process_name
                            ? `${inc.process_name}${inc.process_id ? ` (${inc.process_id})` : ""}`
                            : "Unknown"}
                        </td>
                        <td className="px-3 py-2 text-cyan-200">{formatByteCount(inc.bytes_tx)}</td>
                        <td className="px-3 py-2 text-amber-200">
                          {inc.baseline_ratio !== null ? `${inc.baseline_ratio.toFixed(1)}x` : "N/A"}
                        </td>
                        <td className="px-3 py-2 text-slate-300">{inc.correlated_files.length}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Sub-view 2: ANON TRACE Explorer */}
        {subTab === "anon" && (
          <div className="space-y-2.5">
            {anonTraces.length === 0 ? (
              <div className="flex h-48 items-center justify-center rounded-lg border border-[#1E2B3A] bg-[#0F151E] px-4 text-center text-xs text-slate-400">
                No VPN, proxy, Tor exit, virtual tunnel adapter, or cloud-storage flows detected yet. Import a Tor/VPN IP list or capture tunnel traffic.
              </div>
            ) : (
              anonTraces.map((rep) => (
                <article
                  key={rep.flow_id}
                  className="rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${kindBadgeClass(rep.detected_kind)}`}
                      >
                        {rep.detected_kind.replaceAll("_", " ")}
                      </span>
                      <span className="font-semibold text-slate-100">
                        Last Observed: {rep.last_observed_host}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(rep.confidence)}`}
                      >
                        {rep.confidence}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => onInspectFlow(rep.flow_id)}
                        className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-1 text-[10px] text-cyan-200 hover:bg-cyan-500/25"
                      >
                        <Eye className="h-3 w-3" />
                        Flow
                      </button>
                      <button
                        type="button"
                        onClick={() => onInspectPackets(rep.flow_id)}
                        className="inline-flex items-center gap-1 rounded border border-teal-500/40 bg-teal-500/15 px-2 py-1 text-[10px] text-teal-200 hover:bg-teal-500/25"
                      >
                        <FileSearch className="h-3 w-3" />
                        Packets
                      </button>
                    </div>
                  </div>

                  {/* Hop Chain */}
                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    {rep.hops.map((hop, idx) => (
                      <div key={idx} className="flex items-center gap-2">
                        <div
                          className={`rounded-md border px-2.5 py-1.5 text-[11px] ${
                            hop.is_opaque
                              ? "border-dashed border-amber-500/50 bg-amber-500/10 text-amber-200"
                              : "border-[#243447] bg-[#121923] text-slate-100"
                          }`}
                        >
                          <div className="flex items-center gap-1 font-medium">
                            {hop.is_opaque && <Lock className="h-3 w-3 text-amber-300" />}
                            <span>{hop.label}</span>
                          </div>
                          <div className="mt-0.5 text-[10px] text-slate-400">
                            {hop.evidence_note}
                          </div>
                        </div>
                        {idx < rep.hops.length - 1 && (
                          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                        )}
                      </div>
                    ))}
                  </div>

                  <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1 font-mono-tabular text-[10px] text-slate-400">
                    <span>TX {formatByteCount(rep.bytes_tx)} / RX {formatByteCount(rep.bytes_rx)}</span>
                    <span>Process: {rep.process_name ?? "Unknown"}{rep.process_id ? ` (${rep.process_id})` : ""}</span>
                    {rep.final_visible_destination && (
                      <span>Visible Dest: {rep.final_visible_destination}</span>
                    )}
                    {rep.outer_flow_id && <span>Outer Flow: {rep.outer_flow_id}</span>}
                  </div>

                  {rep.unknowns.length > 0 && (
                    <ul className="mt-2 list-disc space-y-0.5 rounded border border-amber-500/30 bg-amber-500/10 py-1.5 pl-6 pr-3 text-[11px] text-amber-200">
                      {rep.unknowns.map((u, idx) => (
                        <li key={idx}>{u}</li>
                      ))}
                    </ul>
                  )}
                </article>
              ))
            )}
          </div>
        )}
      </div>

      {/* Leak Incident Forensic Drawer */}
      {subTab === "leaks" && selectedIncident && (
        <aside className="flex w-96 shrink-0 flex-col border-l border-[#1E2B3A] bg-[#0F151E] text-xs">
          <div className="flex items-start justify-between gap-2 border-b border-[#1E2B3A] px-3.5 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${riskBadgeClass(selectedIncident.risk_level)}`}
                >
                  {selectedIncident.risk_level}
                </span>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] uppercase ${kindBadgeClass(selectedIncident.anonymizer_kind)}`}
                >
                  {selectedIncident.anonymizer_kind.replaceAll("_", " ")}
                </span>
              </div>
              <h3 className="mt-1.5 text-sm font-semibold text-slate-100">
                {selectedIncident.title}
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setSelectedIncidentId(null)}
              className="rounded border border-[#243447] p-1 text-slate-400 hover:text-slate-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
            <dl className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5 font-mono-tabular text-[11px]">
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Flow Endpoints</dt>
                <dd className="text-cyan-200">
                  {selectedIncident.src_ip} &rarr; {selectedIncident.dst_ip}:{selectedIncident.dst_port} ({selectedIncident.protocol})
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Volume / Duration</dt>
                <dd className="text-slate-200">
                  TX {formatByteCount(selectedIncident.bytes_tx)} · RX {formatByteCount(selectedIncident.bytes_rx)} · {selectedIncident.duration_ms.toFixed(0)} ms
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Process Lineage</dt>
                <dd className="text-slate-200">
                  {selectedIncident.parent_process_name ? `${selectedIncident.parent_process_name} -> ` : ""}
                  {selectedIncident.process_name ?? "Unknown"}
                  {selectedIncident.process_id ? ` (PID ${selectedIncident.process_id})` : ""}
                </dd>
              </div>
              <div>
                <dt className="font-sans text-[10px] text-slate-500">Provider / SNI / DNS</dt>
                <dd className="break-all text-slate-300">
                  {[selectedIncident.provider, selectedIncident.sni, selectedIncident.dns_query]
                    .filter(Boolean)
                    .join(" · ") || "Unknown"}
                </dd>
              </div>
            </dl>

            <div className="space-y-1.5 rounded border border-[#1E2B3A] bg-[#121923] p-2.5">
              <div className="text-[11px] font-medium text-slate-200">
                Correlated File Metadata ({selectedIncident.correlated_files.length})
              </div>
              {selectedIncident.correlated_files.length === 0 ? (
                <div className="text-[11px] text-slate-400">
                  No file-access records linked in this time window.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {selectedIncident.correlated_files.map((cf) => (
                    <div
                      key={cf.event_id}
                      className="rounded border border-[#1E2B3A] bg-[#0B1016] p-2 text-[10px]"
                    >
                      <div className="break-all font-mono-tabular text-slate-100">
                        {cf.file_path}
                      </div>
                      <div className="mt-0.5 text-slate-400">
                        {cf.action} · {cf.size_bytes !== null ? formatByteCount(cf.size_bytes) : "Size Unknown"}
                        {cf.sha256 ? ` · SHA256 ${cf.sha256.slice(0, 12)}...` : ""}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {selectedIncident.unknowns.length > 0 && (
              <div className="rounded border border-amber-500/35 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
                <div className="mb-1 flex items-center gap-1 font-medium">
                  <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
                  Visibility Limits
                </div>
                <ul className="list-disc space-y-0.5 pl-4">
                  {selectedIncident.unknowns.map((u, idx) => (
                    <li key={idx}>{u}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => onInspectFlow(selectedIncident.flow_id)}
                className="inline-flex items-center justify-center gap-1.5 rounded border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25"
              >
                <Eye className="h-3.5 w-3.5" />
                Inspect Flow
              </button>
              <button
                type="button"
                onClick={() => onInspectPackets(selectedIncident.flow_id)}
                className="inline-flex items-center justify-center gap-1.5 rounded border border-teal-500/45 bg-teal-500/15 px-3 py-1.5 font-medium text-teal-200 hover:bg-teal-500/25"
              >
                <FileSearch className="h-3.5 w-3.5" />
                Inspect Packets
              </button>
            </div>
          </div>
        </aside>
      )}
    </div>
  );
}
