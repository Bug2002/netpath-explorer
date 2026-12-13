import { useState } from "react";
import {
  AlertCircle,
  Cpu,
  HardDrive,
  Network,
  Radio,
  Shield,
  Terminal,
} from "lucide-react";
import type { HostDashboardSnapshot, ThroughputBucket } from "../types/netpath";
import {
  confidenceBadgeClass,
  formatBytes,
  formatNullable,
  formatRate,
  formatTimestampNs,
} from "../utils/format";

interface LiveMonitorViewProps {
  snapshot: HostDashboardSnapshot | null;
  onInspectProcessFlows: (pid: number) => void;
  onInspectRemoteFlows: (ip: string) => void;
}

function ThroughputChart({
  buckets,
  isSocketOnly,
}: {
  buckets: ThroughputBucket[];
  isSocketOnly: boolean;
}) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const width = 760;
  const height = 210;
  const pad = { top: 18, right: 16, bottom: 26, left: 56 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  if (buckets.length === 0) {
    return (
      <div className="flex h-[210px] items-center justify-center rounded border border-dashed border-[#243447] bg-[#0B1016]/60 text-xs text-slate-400">
        {isSocketOnly
          ? "Collecting Windows GetIfTable2 interface baseline (waiting for next 500 ms delta)..."
          : "No packet throughput buckets recorded for this session."}
      </div>
    );
  }

  const maxVal = Math.max(
    1,
    ...buckets.map((b) => Math.max(b.ingress_bytes, b.egress_bytes, b.other_bytes)),
  );

  const toX = (idx: number) =>
    buckets.length <= 1
      ? pad.left + plotW / 2
      : pad.left + (idx / (buckets.length - 1)) * plotW;

  const toY = (val: number) => pad.top + plotH - (val / maxVal) * plotH;

  const buildPolyline = (getter: (b: ThroughputBucket) => number) =>
    buckets.map((b, i) => `${toX(i).toFixed(1)},${toY(getter(b)).toFixed(1)}`).join(" ");

  const buildArea = (getter: (b: ThroughputBucket) => number) => {
    const pts = buildPolyline(getter);
    const lastX = toX(buckets.length - 1).toFixed(1);
    const firstX = toX(0).toFixed(1);
    const baseY = (pad.top + plotH).toFixed(1);
    return `${firstX},${baseY} ${pts} ${lastX},${baseY}`;
  };

  const hovered = hoveredIdx !== null ? buckets[hoveredIdx] ?? null : null;

  return (
    <div className="relative">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-[220px] w-full overflow-visible select-none"
        onMouseLeave={() => setHoveredIdx(null)}
      >
        <defs>
          <linearGradient id="ingressGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.02" />
          </linearGradient>
          <linearGradient id="egressGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#f59e0b" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
          const y = pad.top + plotH * (1 - frac);
          return (
            <g key={frac}>
              <line
                x1={pad.left}
                x2={width - pad.right}
                y1={y}
                y2={y}
                stroke="#1E2B3A"
                strokeDasharray="3 3"
              />
              <text
                x={pad.left - 8}
                y={y + 3}
                textAnchor="end"
                className="fill-slate-400 text-[10px] font-mono-tabular"
              >
                {formatBytes(Math.round(maxVal * frac))}
              </text>
            </g>
          );
        })}

        <polygon points={buildArea((b) => b.ingress_bytes)} fill="url(#ingressGrad)" />
        <polygon points={buildArea((b) => b.egress_bytes)} fill="url(#egressGrad)" />

        <polyline
          fill="none"
          stroke="#94a3b8"
          strokeWidth="1.25"
          strokeOpacity="0.7"
          points={buildPolyline((b) => b.other_bytes)}
        />
        <polyline
          fill="none"
          stroke="#f59e0b"
          strokeWidth="1.75"
          points={buildPolyline((b) => b.egress_bytes)}
        />
        <polyline
          fill="none"
          stroke="#22d3ee"
          strokeWidth="2"
          points={buildPolyline((b) => b.ingress_bytes)}
        />

        {buckets.map((b, i) => {
          const x = toX(i);
          const colW = buckets.length > 1 ? plotW / buckets.length : plotW;
          return (
            <rect
              key={`${b.bucket_start_ns}-${i}`}
              x={x - colW / 2}
              y={pad.top}
              width={Math.max(colW, 6)}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoveredIdx(i)}
            />
          );
        })}

        {hoveredIdx !== null && hovered && (
          <line
            x1={toX(hoveredIdx)}
            x2={toX(hoveredIdx)}
            y1={pad.top}
            y2={pad.top + plotH}
            stroke="#38bdf8"
            strokeOpacity="0.5"
            strokeDasharray="2 2"
          />
        )}

        <text
          x={pad.left}
          y={height - 6}
          className="fill-slate-500 text-[10px] font-mono-tabular"
        >
          {formatTimestampNs(buckets[0].bucket_start_ns)}
        </text>
        <text
          x={width - pad.right}
          y={height - 6}
          textAnchor="end"
          className="fill-slate-500 text-[10px] font-mono-tabular"
        >
          {formatTimestampNs(buckets[buckets.length - 1].bucket_end_ns)}
        </text>
      </svg>

      {hovered && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded border border-[#243447] bg-[#0B1016] px-3 py-1.5 text-xs font-mono-tabular">
          <span className="text-slate-400">
            Window: {formatTimestampNs(hovered.bucket_start_ns)} →{" "}
            {formatTimestampNs(hovered.bucket_end_ns)}
          </span>
          <div className="flex items-center gap-4">
            <span className="text-cyan-300">Ingress: {formatBytes(hovered.ingress_bytes)}</span>
            <span className="text-amber-300">Egress: {formatBytes(hovered.egress_bytes)}</span>
            <span className="text-slate-300">Other: {formatBytes(hovered.other_bytes)}</span>
            <span className="text-slate-400">Packets: {hovered.packet_count}</span>
          </div>
        </div>
      )}
    </div>
  );
}

export function LiveMonitorView({
  snapshot,
  onInspectProcessFlows,
  onInspectRemoteFlows,
}: LiveMonitorViewProps) {
  const health = snapshot?.sensor_stats;
  const isSocketOnly = (health?.capture_mode ?? "socket_only") === "socket_only";
  const ringPct =
    health && health.ring_buffer_bytes_cap > 0
      ? Math.min(100, (health.ring_buffer_bytes_used / health.ring_buffer_bytes_cap) * 100)
      : 0;

  return (
    <div className="space-y-4">
      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
          <div className="text-xs text-slate-400">Observed Flows (Session)</div>
          <div className="mt-1 text-2xl font-semibold text-slate-100 font-mono-tabular">
            {(snapshot?.total_flows ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Interface-scoped bidirectional 5-tuples
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
          <div className="text-xs text-slate-400">Packet Records (SQLite)</div>
          <div className="mt-1 flex items-baseline gap-2 text-2xl font-semibold text-slate-100 font-mono-tabular">
            {(snapshot?.total_packets ?? 0).toLocaleString()}
            {(snapshot?.evicted_packets ?? 0) > 0 && (
              <span className="text-xs font-normal text-amber-300">
                ({snapshot?.evicted_packets.toLocaleString()} raw evicted)
              </span>
            )}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Privacy mode: {snapshot?.session?.privacy_mode ?? "metadata_first"}
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
          <div className="text-xs text-slate-400">Observed Volume</div>
          <div className="mt-1 text-2xl font-semibold text-cyan-300 font-mono-tabular">
            {formatBytes(snapshot?.total_bytes ?? 0)}
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            {isSocketOnly
              ? "Live NIC counter rate shown in chart below"
              : "Aggregated from reconstructed flows"}
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
          <div className="text-xs text-slate-400">Live OS Sockets / Processes</div>
          <div className="mt-1 text-2xl font-semibold text-slate-100 font-mono-tabular">
            {(snapshot?.live_socket_count ?? 0).toLocaleString()}{" "}
            <span className="text-sm font-normal text-slate-400">
              / {(snapshot?.live_process_count ?? 0).toLocaleString()} procs
            </span>
          </div>
          <div className="mt-1 text-[11px] text-slate-500">
            Source: Windows IP Helper (GetExtendedTcpTable / GetExtendedUdpTable)
          </div>
        </div>
      </div>

      {/* Throughput Chart */}
      <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Network Throughput Timeline
            </h2>
            <p className="text-xs text-slate-400">
              {isSocketOnly
                ? "Source: Windows GetIfTable2 (aggregate NIC counters across 500 ms polls)"
                : "Source: Reconstructed packet timestamps (ingress / egress / loopback-other)"}
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs">
            <span className="inline-flex items-center gap-1.5 text-cyan-300">
              <span className="h-2 w-2 rounded-full bg-cyan-400" /> Ingress
            </span>
            <span className="inline-flex items-center gap-1.5 text-amber-300">
              <span className="h-2 w-2 rounded-full bg-amber-400" /> Egress
            </span>
            <span className="inline-flex items-center gap-1.5 text-slate-300">
              <span className="h-2 w-2 rounded-full bg-slate-400" /> Loopback / Other
            </span>
          </div>
        </div>
        <ThroughputChart
          buckets={snapshot?.throughput_series ?? []}
          isSocketOnly={isSocketOnly}
        />
      </div>

      {/* 4 Sensor Health Cards */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Radio className="h-4 w-4 text-cyan-300" />
              Npcap Packet Capture
            </div>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 text-xs text-slate-200">
              {health?.npcap_status ?? "Idle"}
            </span>
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-xs font-mono-tabular">
            <div className="rounded bg-[#0B1016] p-2">
              <div className="text-[10px] text-slate-500">Received</div>
              <div className="text-slate-100">
                {(health?.packets_received_total ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="rounded bg-[#0B1016] p-2">
              <div className="text-[10px] text-slate-500">Kernel Drop</div>
              <div
                className={
                  (health?.packets_dropped_total ?? 0) > 0
                    ? "text-rose-300 font-semibold"
                    : "text-slate-100"
                }
              >
                {(health?.packets_dropped_total ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="rounded bg-[#0B1016] p-2">
              <div className="text-[10px] text-slate-500">NIC Drop</div>
              <div
                className={
                  (health?.if_dropped_total ?? 0) > 0
                    ? "text-rose-300 font-semibold"
                    : "text-slate-100"
                }
              >
                {(health?.if_dropped_total ?? 0).toLocaleString()}
              </div>
            </div>
            <div className="rounded bg-[#0B1016] p-2">
              <div className="text-[10px] text-slate-500">IPC Drop</div>
              <div
                className={
                  (health?.channel_dropped_total ?? 0) > 0
                    ? "text-rose-300 font-semibold"
                    : "text-slate-100"
                }
              >
                {(health?.channel_dropped_total ?? 0).toLocaleString()}
              </div>
            </div>
          </div>
          {(health?.adapters.length ?? 0) > 0 && (
            <div className="mt-2.5 space-y-1 text-xs">
              {health?.adapters.map((a) => (
                <div
                  key={a.adapter_id}
                  className="flex items-center justify-between rounded border border-[#1E2B3A] bg-[#0B1016]/70 px-2.5 py-1 font-mono-tabular"
                >
                  <span className="truncate text-slate-200">{a.adapter_name}</span>
                  <span className="text-slate-400">
                    rx {a.packets_received} | drop {a.packets_dropped + a.if_dropped + a.channel_dropped}
                    {a.last_error ? ` — ${a.last_error}` : ""}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Network className="h-4 w-4 text-emerald-300" />
              Windows IP Helper (GetIfTable2)
            </div>
            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
              {health?.ip_helper_status ?? "Standby"}
            </span>
          </div>
          <div className="mt-2.5 max-h-36 space-y-1 overflow-y-auto pr-1 text-xs">
            {(snapshot?.interface_throughputs ?? [])
              .filter((i) => i.oper_status === "Up" || (i.rx_bytes_total + i.tx_bytes_total > 0))
              .slice(0, 6)
              .map((nic) => (
                <div
                  key={nic.interface_luid}
                  className="flex items-center justify-between rounded border border-[#1E2B3A] bg-[#0B1016]/70 px-2.5 py-1 font-mono-tabular"
                >
                  <div className="min-w-0">
                    <span className="font-medium text-slate-200">{nic.alias}</span>{" "}
                    <span
                      className={`text-[10px] ${
                        nic.oper_status === "Up" ? "text-emerald-400" : "text-slate-500"
                      }`}
                    >
                      [{nic.oper_status}]
                    </span>
                  </div>
                  <div className="text-slate-300">
                    <span className="text-cyan-300">↓ {formatRate(nic.rx_bytes_per_sec)}</span>
                    <span className="mx-1.5 text-slate-600">|</span>
                    <span className="text-amber-300">↑ {formatRate(nic.tx_bytes_per_sec)}</span>
                  </div>
                </div>
              ))}
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <Shield className="h-4 w-4 text-amber-300" />
              Sysmon Process &amp; DNS Event Log
            </div>
            <span
              className={`rounded border px-2 py-0.5 text-xs ${
                health?.sysmon_status.startsWith("Active")
                  ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border-amber-500/35 bg-amber-500/10 text-amber-300"
              }`}
            >
              {health?.sysmon_status ?? "Unavailable — requires Administrator"}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Reads <code className="text-slate-300">Microsoft-Windows-Sysmon/Operational</code>{" "}
            (Event ID 1 ProcessCreate, Event ID 3 NetworkConnect, Event ID 22 DnsQuery) when the
            elevated capture worker runs. Unprivileged sessions fall back honestly to IP Helper
            without fabricating process correlation.
          </p>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <HardDrive className="h-4 w-4 text-indigo-300" />
              PCAPNG Ring Buffer &amp; TShark CLI
            </div>
            <span
              className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-xs ${
                health?.tshark_available
                  ? "border-cyan-500/35 bg-cyan-500/10 text-cyan-300"
                  : "border-slate-600/50 bg-slate-700/40 text-slate-300"
              }`}
            >
              <Terminal className="h-3 w-3" />
              {health?.tshark_available ? "TShark Ready" : "TShark Unavailable"}
            </span>
          </div>
          <div className="mt-3">
            <div className="flex items-center justify-between text-xs font-mono-tabular">
              <span className="text-slate-400">
                Ring Usage ({health?.ring_buffer_segments ?? 0} segments)
              </span>
              <span className="text-slate-200">
                {formatBytes(health?.ring_buffer_bytes_used ?? 0)} /{" "}
                {formatBytes(health?.ring_buffer_bytes_cap ?? 0)}
              </span>
            </div>
            <div className="mt-1.5 h-2 w-full overflow-hidden rounded bg-[#0B1016]">
              <div
                className="h-full bg-indigo-400 transition-all"
                style={{ width: `${ringPct}%` }}
              />
            </div>
            <div className="mt-2 truncate text-[11px] text-slate-500 font-mono-tabular">
              TShark: {formatNullable(health?.tshark_path, "Not detected on host")}
            </div>
          </div>
        </div>
      </div>

      {/* Top Talkers */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Cpu className="h-4 w-4 text-cyan-300" />
            Top Talking Processes
          </div>
          {(snapshot?.top_processes ?? []).length === 0 ? (
            <div className="flex items-center gap-2 rounded border border-[#1E2B3A] bg-[#0B1016] p-3 text-xs text-slate-400">
              <AlertCircle className="h-4 w-4 shrink-0 text-slate-500" />
              N/A (no data — start Live Npcap Capture or import PCAP for per-process byte counters)
            </div>
          ) : (
            <div className="space-y-1.5">
              {snapshot?.top_processes.map((proc, idx) => (
                <button
                  key={`${proc.process_id ?? "unk"}-${idx}`}
                  type="button"
                  onClick={() => proc.process_id !== null && onInspectProcessFlows(proc.process_id)}
                  disabled={proc.process_id === null}
                  className="flex w-full items-center justify-between rounded border border-[#1E2B3A] bg-[#0B1016] px-3 py-2 text-left text-xs hover:border-cyan-500/40 disabled:cursor-default disabled:hover:border-[#1E2B3A]"
                >
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-100">
                      {proc.process_name ?? "Unknown process"}
                    </span>
                    <span className="text-slate-400 font-mono-tabular">
                      PID: {proc.process_id ?? "Unknown"}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                        proc.confidence,
                      )}`}
                    >
                      {proc.confidence}
                    </span>
                  </div>
                  <div className="font-mono-tabular text-slate-200">
                    {formatBytes(proc.bytes_total)}{" "}
                    <span className="text-slate-500">({proc.flow_count} flows)</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Network className="h-4 w-4 text-amber-300" />
            Top Remote Endpoints
          </div>
          {(snapshot?.top_remotes ?? []).length === 0 ? (
            <div className="flex items-center gap-2 rounded border border-[#1E2B3A] bg-[#0B1016] p-3 text-xs text-slate-400">
              <AlertCircle className="h-4 w-4 shrink-0 text-slate-500" />
              N/A (no data — start Live Npcap Capture or import PCAP for per-endpoint byte counters)
            </div>
          ) : (
            <div className="space-y-1.5">
              {snapshot?.top_remotes.map((rem) => (
                <button
                  key={rem.remote_ip}
                  type="button"
                  onClick={() => onInspectRemoteFlows(rem.remote_ip)}
                  className="flex w-full items-center justify-between rounded border border-[#1E2B3A] bg-[#0B1016] px-3 py-2 text-left text-xs hover:border-cyan-500/40"
                >
                  <div className="min-w-0">
                    <div className="font-mono-tabular text-slate-100">{rem.remote_ip}</div>
                    <div className="truncate text-[11px] text-slate-400">
                      SNI: {formatNullable(rem.tls_sni, "N/A (no data)")}
                    </div>
                  </div>
                  <div className="font-mono-tabular text-slate-200">
                    {formatBytes(rem.bytes_total)}{" "}
                    <span className="text-slate-500">({rem.flow_count} flows)</span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
