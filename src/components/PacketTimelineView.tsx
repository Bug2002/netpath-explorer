import { useMemo, useState } from "react";
import { Clock, ZoomIn, ZoomOut } from "lucide-react";
import type { AlertRecord, PacketRecord, RouteTrace } from "../types/netpath";
import { formatDateTimeNs } from "../utils/format";

interface PacketTimelineViewProps {
  packets: PacketRecord[];
  alerts: AlertRecord[];
  traces: RouteTrace[];
  onInspectPacketFlow: (flowId: string) => void;
  onJumpToAlerts: () => void;
  onJumpToTrace: (traceId: string) => void;
}

interface TimelineItem {
  id: string;
  lane: "packet" | "alert" | "trace";
  ts: number;
  label: string;
  detail: string;
  color: string;
  flowId?: string | null;
  traceId?: string;
}

export function PacketTimelineView({
  packets,
  alerts,
  traces,
  onInspectPacketFlow,
  onJumpToAlerts,
  onJumpToTrace,
}: PacketTimelineViewProps) {
  const [zoom, setZoom] = useState(1);
  const [showPackets, setShowPackets] = useState(true);
  const [showAlerts, setShowAlerts] = useState(true);
  const [showTraces, setShowTraces] = useState(true);
  const [selectedItem, setSelectedItem] = useState<TimelineItem | null>(null);

  const items = useMemo(() => {
    const out: TimelineItem[] = [];
    if (showPackets) {
      for (const p of packets.slice(0, 150)) {
        out.push({
          id: `pkt:${p.packet_id}`,
          lane: "packet",
          ts: p.timestamp_ns,
          label: p.app_protocol ?? p.l4_protocol,
          detail: p.summary,
          color: "#38BDF8",
          flowId: p.flow_id,
        });
      }
    }
    if (showAlerts) {
      for (const a of alerts) {
        out.push({
          id: `alert:${a.alert_id}`,
          lane: "alert",
          ts: a.observed_at_ns,
          label: a.title,
          detail: `${a.severity.toUpperCase()} · ${a.rule_id}`,
          color: a.severity === "critical" || a.severity === "high" ? "#FB7185" : "#F59E0B",
        });
      }
    }
    if (showTraces) {
      for (const t of traces) {
        out.push({
          id: `trace:${t.trace_id}`,
          lane: "trace",
          ts: t.started_at_ns,
          label: t.target_host ?? t.target_ip,
          detail: `${t.hops.length} hops (${t.reached_target ? "reached" : "partial"})`,
          color: "#2DD4BF",
          traceId: t.trace_id,
        });
      }
    }
    return out.sort((a, b) => a.ts - b.ts);
  }, [packets, alerts, traces, showPackets, showAlerts, showTraces]);

  const { minTs, spanTs } = useMemo(() => {
    if (items.length === 0) return { minTs: 0, spanTs: 1 };
    const min = items[0].ts;
    const max = items[items.length - 1].ts;
    return { minTs: min, spanTs: Math.max(1, max - min) };
  }, [items]);

  const lanes: { id: "packet" | "alert" | "trace"; title: string; color: string }[] = [
    { id: "packet", title: "Packets", color: "#38BDF8" },
    { id: "alert", title: "Security Alerts", color: "#FB7185" },
    { id: "trace", title: "Route Probes", color: "#2DD4BF" },
  ];

  const widthPct = Math.round(zoom * 100);

  return (
    <div className="flex h-full min-h-0 flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-3">
          <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
            <Clock className="h-4 w-4 text-cyan-300" />
            Packet &amp; Event Timeline
          </span>
          <label className="inline-flex items-center gap-1.5 text-slate-300">
            <input type="checkbox" checked={showPackets} onChange={(e) => setShowPackets(e.target.checked)} className="accent-cyan-400" />
            Packets ({packets.length})
          </label>
          <label className="inline-flex items-center gap-1.5 text-slate-300">
            <input type="checkbox" checked={showAlerts} onChange={(e) => setShowAlerts(e.target.checked)} className="accent-rose-400" />
            Alerts ({alerts.length})
          </label>
          <label className="inline-flex items-center gap-1.5 text-slate-300">
            <input type="checkbox" checked={showTraces} onChange={(e) => setShowTraces(e.target.checked)} className="accent-teal-400" />
            Traces ({traces.length})
          </label>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(1, Number((z - 0.5).toFixed(1))))}
            className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="font-mono-tabular text-[11px] text-slate-400">{zoom.toFixed(1)}x</span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(8, Number((z + 0.5).toFixed(1))))}
            className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-auto rounded-lg border border-[#1E2B3A] bg-[#0B1016] p-4">
        {items.length === 0 ? (
          <div className="flex h-56 items-center justify-center text-xs text-slate-400">
            No packets, alerts, or route probes available in this session yet.
          </div>
        ) : (
          <div style={{ width: `${widthPct}%`, minWidth: "100%" }} className="space-y-4">
            <div className="flex justify-between font-mono-tabular text-[10px] text-slate-500">
              <span>{formatDateTimeNs(minTs)}</span>
              <span>{formatDateTimeNs(minTs + spanTs)}</span>
            </div>
            {lanes.map((lane) => {
              const laneItems = items.filter((i) => i.lane === lane.id);
              return (
                <div key={lane.id} className="space-y-1.5">
                  <div className="flex items-center justify-between text-[11px] font-medium text-slate-300">
                    <span>{lane.title}</span>
                    <span className="font-mono-tabular text-[10px] text-slate-500">
                      {laneItems.length} event(s)
                    </span>
                  </div>
                  <div className="relative h-12 rounded border border-[#1E2B3A] bg-[#0F151E]">
                    {laneItems.map((it) => {
                      const pct = Math.min(98, Math.max(0, ((it.ts - minTs) / spanTs) * 98));
                      const active = selectedItem?.id === it.id;
                      return (
                        <button
                          key={it.id}
                          type="button"
                          onClick={() => setSelectedItem(it)}
                          title={`${it.label} — ${it.detail}`}
                          style={{
                            left: `${pct}%`,
                            backgroundColor: it.color,
                          }}
                          className={`absolute top-2 h-8 w-2 rounded-sm transition ${
                            active ? "ring-2 ring-white" : "opacity-80 hover:opacity-100"
                          }`}
                        />
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {selectedItem && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded px-1.5 py-0.5 text-[10px] uppercase text-slate-950 font-semibold" style={{ backgroundColor: selectedItem.color }}>
                {selectedItem.lane}
              </span>
              <span className="font-semibold text-slate-100">{selectedItem.label}</span>
              <span className="font-mono-tabular text-[10px] text-slate-400">
                {formatDateTimeNs(selectedItem.ts)}
              </span>
            </div>
            <div className="mt-1 text-[11px] text-slate-300">{selectedItem.detail}</div>
          </div>

          <div className="flex items-center gap-2">
            {selectedItem.lane === "packet" && selectedItem.flowId && (
              <button
                type="button"
                onClick={() => onInspectPacketFlow(selectedItem.flowId!)}
                className="rounded border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 text-cyan-200 hover:bg-cyan-500/25"
              >
                Open Flow in Packet Inspector
              </button>
            )}
            {selectedItem.lane === "alert" && (
              <button
                type="button"
                onClick={onJumpToAlerts}
                className="rounded border border-rose-500/45 bg-rose-500/15 px-3 py-1.5 text-rose-200 hover:bg-rose-500/25"
              >
                Open Alert Center
              </button>
            )}
            {selectedItem.lane === "trace" && selectedItem.traceId && (
              <button
                type="button"
                onClick={() => onJumpToTrace(selectedItem.traceId!)}
                className="rounded border border-teal-500/45 bg-teal-500/15 px-3 py-1.5 text-teal-200 hover:bg-teal-500/25"
              >
                Open Route Trace
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
