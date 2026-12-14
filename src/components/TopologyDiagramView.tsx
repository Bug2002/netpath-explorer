import { useMemo, useState } from "react";
import { GitFork, RefreshCw, ZoomIn, ZoomOut } from "lucide-react";
import type {
  AlertRecord,
  Device,
  DeviceType,
  GeoRecord,
  LinkRecord,
  TopologyGraph,
  TopologyLayer,
} from "../types/netpath";
import {
  ComponentIdentityPanel,
  type InspectedEntity,
} from "./ComponentIdentityPanel";
import { formatSpeedBps } from "../utils/format";

interface TopologyDiagramViewProps {
  topology: TopologyGraph | null;
  alerts?: AlertRecord[];
  onlineOptIn: boolean;
  loading: boolean;
  onRefresh: () => Promise<void>;
  onTraceIp: (ip: string) => Promise<void>;
  onEnrichIpOnline: (ip: string) => Promise<GeoRecord>;
}

const ROLE_TIER: Record<DeviceType, number> = {
  local_host: 0,
  adapter: 1,
  switch: 2,
  access_point: 2,
  lan_neighbor: 2,
  firewall: 3,
  gateway: 3,
  router: 4,
  internet_exchange: 5,
  transit_hop: 5,
  unknown: 5,
  cdn_edge: 6,
  cloud_server: 6,
};

function nodeAccent(device: Device): { fill: string; stroke: string; text: string } {
  switch (device.device_type) {
    case "local_host":
      return { fill: "#12263A", stroke: "#38BDF8", text: "#E0F2FE" };
    case "adapter":
      return { fill: "#132A2E", stroke: "#22D3EE", text: "#CFFAFE" };
    case "switch":
      return { fill: "#102C2E", stroke: "#14B8A6", text: "#CCFBF1" };
    case "access_point":
      return { fill: "#1E1B3A", stroke: "#818CF8", text: "#E0E7FF" };
    case "firewall":
      return { fill: "#33171B", stroke: "#FB7185", text: "#FFE4E6" };
    case "gateway":
      return { fill: "#282210", stroke: "#F59E0B", text: "#FEF3C7" };
    case "internet_exchange":
      return { fill: "#122D25", stroke: "#10B981", text: "#D1FAE5" };
    case "cdn_edge":
      return { fill: "#2A1F14", stroke: "#FB923C", text: "#FFEDD5" };
    case "unknown":
      return { fill: "#1D1A22", stroke: "#94A3B8", text: "#CBD5E1" };
    default:
      return { fill: "#141E2B", stroke: "#64748B", text: "#E2E8F0" };
  }
}

function edgeColor(link: LinkRecord): string {
  if (link.cable_name) return "#2DD4BF";
  if (link.layer === "physical") return "#38BDF8";
  if (link.layer === "service") return "#A78BFA";
  if (link.status === "unknown") return "#F59E0B";
  return "#34D399";
}

export function TopologyDiagramView({
  topology,
  alerts = [],
  onlineOptIn,
  loading,
  onRefresh,
  onTraceIp,
  onEnrichIpOnline,
}: TopologyDiagramViewProps) {
  const activeAlertIps = useMemo(() => {
    const set = new Set<string>();
    for (const a of alerts) {
      if (a.status === "open" || a.status === "confirmed") {
        if (a.src_ip) set.add(a.src_ip);
        if (a.dst_ip) set.add(a.dst_ip);
      }
    }
    return set;
  }, [alerts]);
  const [layerFilter, setLayerFilter] = useState<"all" | TopologyLayer>("all");
  const [zoom, setZoom] = useState(1);
  const [inspected, setInspected] = useState<InspectedEntity | null>(null);
  const [enrichedGeo, setEnrichedGeo] = useState<GeoRecord | null>(null);
  const [enrichingIp, setEnrichingIp] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  const visibleGraph = useMemo(() => {
    if (!topology) return { nodes: [], edges: [], positions: new Map<string, { x: number; y: number }>(), width: 920, height: 500 };

    const edges =
      layerFilter === "all"
        ? topology.links
        : topology.links.filter((l) => l.layer === layerFilter);

    const activeNodeIds = new Set<string>();
    edges.forEach((e) => {
      activeNodeIds.add(e.src_device_id);
      activeNodeIds.add(e.dst_device_id);
    });

    const nodes =
      layerFilter === "all"
        ? topology.devices
        : topology.devices.filter((d) => activeNodeIds.has(d.device_id));

    const tiers = new Map<number, Device[]>();
    nodes.forEach((d) => {
      const t = ROLE_TIER[d.device_type] ?? 4;
      const arr = tiers.get(t) ?? [];
      arr.push(d);
      tiers.set(t, arr);
    });

    const sortedTierKeys = Array.from(tiers.keys()).sort((a, b) => a - b);
    const colGap = 210;
    const rowGap = 92;
    const padX = 95;
    const padY = 60;

    let maxPerCol = 1;
    tiers.forEach((list) => {
      if (list.length > maxPerCol) maxPerCol = list.length;
    });

    const height = Math.max(460, maxPerCol * rowGap + padY * 2);
    const width = Math.max(880, sortedTierKeys.length * colGap + padX);
    const positions = new Map<string, { x: number; y: number }>();

    sortedTierKeys.forEach((tierKey, colIdx) => {
      const colNodes = tiers.get(tierKey) ?? [];
      const colHeight = (colNodes.length - 1) * rowGap;
      const startY = (height - colHeight) / 2;
      colNodes.forEach((node, rowIdx) => {
        positions.set(node.device_id, {
          x: padX + colIdx * colGap,
          y: startY + rowIdx * rowGap,
        });
      });
    });

    return { nodes, edges, positions, width, height };
  }, [topology, layerFilter]);

  const handleEnrich = async (ip: string) => {
    setEnrichingIp(true);
    setEnrichError(null);
    try {
      const geo = await onEnrichIpOnline(ip);
      setEnrichedGeo(geo);
    } catch (err) {
      setEnrichError(String(err));
    } finally {
      setEnrichingIp(false);
    }
  };

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-hidden">
        {/* Toolbar */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 inline-flex items-center gap-1.5 font-semibold text-slate-100">
              <GitFork className="h-4 w-4 text-cyan-300" />
              Layered Topology
            </span>
            {(["all", "physical", "network", "service"] as const).map((layer) => (
              <button
                key={layer}
                type="button"
                onClick={() => setLayerFilter(layer)}
                className={`rounded px-2.5 py-1 capitalize transition ${
                  layerFilter === layer
                    ? "border border-cyan-500/45 bg-cyan-500/20 text-cyan-200"
                    : "border border-[#243447] bg-[#0B1016] text-slate-400 hover:text-slate-200"
                }`}
              >
                {layer === "all" ? "All Layers" : layer}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.15).toFixed(2))))}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
              title="Zoom out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <span className="font-mono-tabular text-[11px] text-slate-400">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.8, Number((z + 0.15).toFixed(2))))}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
              title="Zoom in"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => void onRefresh()}
              disabled={loading}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1.5 text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              Rebuild Graph
            </button>
          </div>
        </div>

        {/* SVG Canvas */}
        <div className="relative flex-1 overflow-auto rounded-lg border border-[#1E2B3A] bg-[#0B1016]">
          {visibleGraph.nodes.length === 0 ? (
            <div className="flex h-full items-center justify-center text-xs text-slate-400">
              No devices in this topology layer yet. Run LAN Discovery or Traceroute to populate graph edges.
            </div>
          ) : (
            <svg
              width={visibleGraph.width * zoom}
              height={visibleGraph.height * zoom}
              viewBox={`0 0 ${visibleGraph.width} ${visibleGraph.height}`}
              className="block select-none"
            >
              <defs>
                <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#15202D" strokeWidth="0.8" />
                </pattern>
              </defs>
              <rect width="100%" height="100%" fill="url(#grid)" />

              {/* Links */}
              {visibleGraph.edges.map((link) => {
                const p1 = visibleGraph.positions.get(link.src_device_id);
                const p2 = visibleGraph.positions.get(link.dst_device_id);
                if (!p1 || !p2) return null;
                const midX = (p1.x + p2.x) / 2;
                const pathD = `M ${p1.x + 68} ${p1.y} C ${midX} ${p1.y}, ${midX} ${p2.y}, ${
                  p2.x - 68
                } ${p2.y}`;
                const color = edgeColor(link);
                const midLabelX = (p1.x + p2.x) / 2;
                const midLabelY = (p1.y + p2.y) / 2 - 6;
                const portPart =
                  link.src_port && link.dst_port
                    ? `${link.src_port} <-> ${link.dst_port}`
                    : link.src_port ?? link.dst_port ?? null;
                const vlanPart =
                  link.vlan_id !== null && link.vlan_id !== undefined
                    ? `VLAN ${link.vlan_id}`
                    : null;
                const speedPart = link.speed_bps ? formatSpeedBps(link.speed_bps) : null;
                const detailParts = [portPart, vlanPart, speedPart].filter(Boolean);
                const edgeLabel =
                  detailParts.length > 0
                    ? detailParts.join(" · ")
                    : link.cable_name
                      ? "Est. Cable"
                      : link.rtt_ms !== null
                        ? `${link.rtt_ms.toFixed(1)}ms`
                        : "";

                return (
                  <g key={link.link_id}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={color}
                      strokeOpacity={0.65}
                      strokeWidth={link.estimated ? 1.6 : 2}
                      strokeDasharray={link.estimated || link.status === "unknown" ? "5 4" : undefined}
                    />
                    {edgeLabel && (
                      <text
                        x={midLabelX}
                        y={midLabelY}
                        textAnchor="middle"
                        fill="#94A3B8"
                        fontSize={9}
                        fontFamily="monospace"
                      >
                        {edgeLabel.slice(0, 38)}
                      </text>
                    )}
                  </g>
                );
              })}

              {/* Nodes */}
              {visibleGraph.nodes.map((dev) => {
                const pos = visibleGraph.positions.get(dev.device_id);
                if (!pos) return null;
                const accent = nodeAccent(dev);
                const selected =
                  inspected?.kind === "device" && inspected.device.device_id === dev.device_id;
                const hasActiveAlert = dev.ips.some((ip) => activeAlertIps.has(ip));
                const label = (dev.name ?? dev.ips[0] ?? dev.device_id).slice(0, 20);
                const sub = dev.ips[0] ?? dev.device_type.replaceAll("_", " ");

                return (
                  <g
                    key={dev.device_id}
                    transform={`translate(${pos.x - 68}, ${pos.y - 26})`}
                    onClick={() => {
                      setEnrichedGeo(null);
                      setEnrichError(null);
                      setInspected({ kind: "device", device: dev });
                    }}
                    className="cursor-pointer"
                  >
                    {hasActiveAlert && (
                      <rect
                        x={-3}
                        y={-3}
                        width={142}
                        height={58}
                        rx={10}
                        fill="none"
                        stroke="#FB7185"
                        className="netpath-alert-pulse"
                      />
                    )}
                    <rect
                      width={136}
                      height={52}
                      rx={8}
                      fill={accent.fill}
                      stroke={selected ? "#38BDF8" : accent.stroke}
                      strokeWidth={selected ? 2.4 : 1.4}
                      strokeDasharray={
                        dev.device_type === "unknown" || dev.discovery_method === "cmdb_import"
                          ? "4 3"
                          : undefined
                      }
                    />
                    <text
                      x={10}
                      y={20}
                      fill={accent.text}
                      fontSize={11}
                      fontWeight={600}
                    >
                      {label}
                    </text>
                    <text
                      x={10}
                      y={37}
                      fill="#94A3B8"
                      fontSize={9.5}
                      fontFamily="monospace"
                    >
                      {sub.slice(0, 22)}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        {/* Legend */}
        <div className="flex flex-wrap items-center gap-4 rounded-lg border border-[#1E2B3A] bg-[#0F151E] px-3.5 py-2 text-[11px] text-slate-400">
          <span className="text-cyan-300">● Physical (Host / NIC / ARP / L2 Ports)</span>
          <span className="text-teal-300">● Switch</span>
          <span className="text-indigo-300">● Access Point</span>
          <span className="text-rose-300">● Firewall</span>
          <span className="text-emerald-300">● Network (Gateway / Traceroute Hop)</span>
          <span className="text-violet-300">● Service (Observed Flows / SNI)</span>
          <span className="text-amber-300">┈ Unknown / Inventory-Only / Estimated</span>
          <span className="text-teal-300">┈ Estimated Submarine Cable</span>
        </div>
      </div>

      <ComponentIdentityPanel
        entity={inspected}
        enrichedGeo={enrichedGeo}
        onlineOptIn={onlineOptIn}
        enrichingIp={enrichingIp}
        enrichError={enrichError}
        onClose={() => setInspected(null)}
        onTraceIp={(ip) => void onTraceIp(ip)}
        onEnrichOnline={(ip) => void handleEnrich(ip)}
      />
    </div>
  );
}
