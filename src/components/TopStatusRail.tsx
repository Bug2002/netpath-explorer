import {
  Activity,
  AlertTriangle,
  FileUp,
  Play,
  ShieldAlert,
  ShieldCheck,
  Square,
} from "lucide-react";
import type { CaptureMode, CaptureSession, HostDashboardSnapshot } from "../types/netpath";

interface TopStatusRailProps {
  snapshot: HostDashboardSnapshot | null;
  sessions: CaptureSession[];
  selectedSessionId: string | null;
  onSelectSession: (sessionId: string | null) => void;
  onStartCapture: () => void;
  onStopCapture: () => void;
  onImportPcap: () => void;
  isStarting: boolean;
  isStopping: boolean;
  isImporting: boolean;
  onJumpToMonitor: () => void;
}

function modeBadge(mode: CaptureMode): { label: string; className: string } {
  switch (mode) {
    case "live_npcap":
      return {
        label: "Live Npcap [Admin]",
        className: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40",
      };
    case "pcap_import":
      return {
        label: "PCAP Import",
        className: "bg-cyan-500/15 text-cyan-300 border-cyan-500/40",
      };
    case "socket_only":
    default:
      return {
        label: "Idle / Socket-Only",
        className: "bg-slate-700/40 text-slate-200 border-slate-600/60",
      };
  }
}

export function TopStatusRail({
  snapshot,
  sessions,
  selectedSessionId,
  onSelectSession,
  onStartCapture,
  onStopCapture,
  onImportPcap,
  isStarting,
  isStopping,
  isImporting,
  onJumpToMonitor,
}: TopStatusRailProps) {
  const health = snapshot?.sensor_stats;
  const mode = health?.capture_mode ?? "socket_only";
  const isLive = mode === "live_npcap";
  const isElevated = health?.is_elevated ?? false;
  const badge = modeBadge(mode);
  const totalDropped =
    (health?.packets_dropped_total ?? 0) +
    (health?.if_dropped_total ?? 0) +
    (health?.channel_dropped_total ?? 0);

  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E2B3A] bg-[#0F151E] px-4 py-2.5">
      <div className="flex items-center gap-3">
        <div className="flex h-8 w-8 items-center justify-center rounded-md border border-cyan-500/35 bg-cyan-500/10 text-cyan-300">
          <Activity className="h-4 w-4" />
        </div>
        <div>
          <div className="flex items-center gap-2">
            <h1 className="text-sm font-semibold tracking-wider text-slate-100">
              NETPATH EXPLORER
            </h1>
            <span className="rounded border border-[#243447] bg-[#16202C] px-1.5 py-0.5 text-[10px] font-medium text-slate-400">
              STAGE 1 • ENDPOINT
            </span>
          </div>
          <p className="text-[11px] text-slate-400">
            Evidence-first packet, socket &amp; process attribution
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        <label className="flex items-center gap-1.5 text-xs text-slate-400">
          <span>Session</span>
          <select
            value={selectedSessionId ?? ""}
            onChange={(e) => onSelectSession(e.target.value === "" ? null : e.target.value)}
            className="max-w-[240px] rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
          >
            <option value="">Auto (Active / Latest)</option>
            {sessions.map((s) => {
              const name =
                s.source_file_path?.split(/[\\/]/).pop() ??
                (s.mode === "live_npcap"
                  ? `Live (${s.adapters.map((a) => a.adapter_name).join(", ") || "Npcap"})`
                  : s.mode);
              return (
                <option key={s.session_id} value={s.session_id}>
                  {s.mode === "pcap_import" ? "[PCAP] " : "[LIVE] "}
                  {name} ({s.session_id.slice(0, 8)})
                </option>
              );
            })}
          </select>
        </label>

        <span className={`rounded border px-2 py-0.5 text-xs font-medium ${badge.className}`}>
          {badge.label}
        </span>

        <span
          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${
            isElevated
              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
              : "border-amber-500/35 bg-amber-500/10 text-amber-300"
          }`}
          title={
            isElevated
              ? "Elevated privileges active for raw Npcap capture and Sysmon"
              : "UI runs unprivileged; live Npcap/Sysmon launches elevated helper via UAC"
          }
        >
          {isElevated ? (
            <ShieldCheck className="h-3.5 w-3.5" />
          ) : (
            <ShieldAlert className="h-3.5 w-3.5" />
          )}
          {isElevated ? "Elevated" : "Unprivileged"}
        </span>

        <div className="flex items-center gap-3 rounded border border-[#1E2B3A] bg-[#0B1016] px-2.5 py-1 text-xs font-mono-tabular">
          <span className="text-slate-400">
            <strong className="text-slate-100">
              {(snapshot?.packets_per_sec ?? 0).toFixed(1)}
            </strong>{" "}
            pps
          </span>
          <span className="h-3 w-px bg-[#1E2B3A]" />
          <span className="text-slate-400">
            <strong className="text-cyan-300">{(snapshot?.mbps ?? 0).toFixed(2)}</strong> Mbps
          </span>
        </div>

        {totalDropped > 0 && (
          <button
            type="button"
            onClick={onJumpToMonitor}
            className="inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-500/20 px-2 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/30"
            title="Capture or IPC queue drops occurred — click to inspect Sensor Health"
          >
            <AlertTriangle className="h-3.5 w-3.5 text-rose-400" />
            {totalDropped.toLocaleString()} dropped
          </button>
        )}

        <div className="flex items-center gap-2">
          {isLive ? (
            <button
              type="button"
              onClick={onStopCapture}
              disabled={isStopping}
              className="inline-flex items-center gap-1.5 rounded border border-rose-500/45 bg-rose-500/20 px-3 py-1 text-xs font-medium text-rose-200 hover:bg-rose-500/30 disabled:opacity-50"
            >
              <Square className="h-3.5 w-3.5 fill-current" />
              {isStopping ? "Stopping..." : "Stop Capture"}
            </button>
          ) : (
            <button
              type="button"
              onClick={onStartCapture}
              disabled={isStarting}
              className="inline-flex items-center gap-1.5 rounded border border-emerald-500/45 bg-emerald-500/20 px-3 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-50"
            >
              <Play className="h-3.5 w-3.5 fill-current" />
              {isStarting ? "Starting (UAC)..." : "Start Live Capture"}
            </button>
          )}

          <button
            type="button"
            onClick={onImportPcap}
            disabled={isImporting}
            className="inline-flex items-center gap-1.5 rounded border border-[#2B3B4E] bg-[#16202C] px-3 py-1 text-xs font-medium text-slate-200 hover:border-cyan-500/45 hover:text-cyan-200 disabled:opacity-50"
          >
            <FileUp className="h-3.5 w-3.5" />
            {isImporting ? "Importing..." : "Import PCAP"}
          </button>
        </div>
      </div>
    </header>
  );
}
