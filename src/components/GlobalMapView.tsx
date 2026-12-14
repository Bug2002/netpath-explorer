import { useMemo, useRef, useState } from "react";
import { geoGraticule10, geoNaturalEarth1, geoOrthographic, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import worldAtlas from "world-atlas/countries-110m.json";
import { Globe, Info, Map as MapIcon, ZoomIn, ZoomOut } from "lucide-react";
import type { GeoRecord, RouteHop, RouteTrace, SubmarineCable } from "../types/netpath";
import {
  ComponentIdentityPanel,
  type InspectedEntity,
} from "./ComponentIdentityPanel";

interface GlobalMapViewProps {
  traces: RouteTrace[];
  selectedTraceId: string | null;
  onSelectTrace: (traceId: string) => void;
  cables: SubmarineCable[];
  onlineOptIn: boolean;
  onTraceIp: (ip: string) => Promise<void>;
  onEnrichIpOnline: (ip: string) => Promise<GeoRecord>;
}

const SVG_W = 860;
const SVG_H = 470;

export function GlobalMapView({
  traces,
  selectedTraceId,
  onSelectTrace,
  cables,
  onlineOptIn,
  onTraceIp,
  onEnrichIpOnline,
}: GlobalMapViewProps) {
  const [projectionMode, setProjectionMode] = useState<"globe" | "flat">("globe");
  const [showCables, setShowCables] = useState(true);
  const [animateFlow, setAnimateFlow] = useState(true);
  const [rotation, setRotation] = useState<[number, number, number]>([-20, -25, 0]);
  const [scaleMul, setScaleMul] = useState(1);
  const [hoveredCable, setHoveredCable] = useState<string | null>(null);
  const [inspected, setInspected] = useState<InspectedEntity | null>(null);
  const [enrichedGeo, setEnrichedGeo] = useState<GeoRecord | null>(null);
  const [enrichingIp, setEnrichingIp] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  const dragStartRef = useRef<{ x: number; y: number; rot: [number, number, number] } | null>(null);

  const countriesGeo = useMemo(() => {
    const topo = worldAtlas as unknown as Parameters<typeof feature>[0];
    const obj = (worldAtlas as unknown as { objects: { countries: Parameters<typeof feature>[1] } })
      .objects.countries;
    return feature(topo, obj);
  }, []);

  const activeTrace = useMemo(() => {
    if (traces.length === 0) return null;
    if (selectedTraceId) {
      const found = traces.find((t) => t.trace_id === selectedTraceId);
      if (found) return found;
    }
    return traces[0];
  }, [traces, selectedTraceId]);

  const { projection, pathGen } = useMemo(() => {
    const proj =
      projectionMode === "globe"
        ? geoOrthographic()
            .scale(205 * scaleMul)
            .translate([SVG_W / 2, SVG_H / 2])
            .clipAngle(90)
            .rotate(rotation)
        : geoNaturalEarth1()
            .scale(155 * scaleMul)
            .translate([SVG_W / 2, SVG_H / 2 + 12]);
    return { projection: proj, pathGen: geoPath(proj) };
  }, [projectionMode, rotation, scaleMul]);

  const locatedHops: RouteHop[] = useMemo(() => {
    if (!activeTrace) return [];
    return activeTrace.hops.filter(
      (h) => !h.is_unknown_hop && h.geo && h.geo.lat !== null && h.geo.lon !== null,
    );
  }, [activeTrace]);

  const omittedHopCount = activeTrace
    ? activeTrace.hops.length - locatedHops.length
    : 0;

  const hopArcs = useMemo(() => {
    const arcs: { key: string; d: string; cable: string | null }[] = [];
    for (let i = 1; i < locatedHops.length; i += 1) {
      const prev = locatedHops[i - 1].geo!;
      const curr = locatedHops[i].geo!;
      const d = pathGen({
        type: "LineString",
        coordinates: [
          [prev.lon!, prev.lat!],
          [curr.lon!, curr.lat!],
        ],
      });
      if (d) {
        arcs.push({
          key: `${locatedHops[i - 1].hop_id}->${locatedHops[i].hop_id}`,
          d,
          cable: locatedHops[i].estimated_cable,
        });
      }
    }
    return arcs;
  }, [locatedHops, pathGen]);

  const landPath = useMemo(() => pathGen(countriesGeo) ?? "", [pathGen, countriesGeo]);
  const graticulePath = useMemo(() => pathGen(geoGraticule10()) ?? "", [pathGen]);
  const spherePath = useMemo(() => pathGen({ type: "Sphere" }) ?? "", [pathGen]);

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (projectionMode !== "globe") return;
    dragStartRef.current = { x: e.clientX, y: e.clientY, rot: rotation };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragStartRef.current || projectionMode !== "globe") return;
    const dx = e.clientX - dragStartRef.current.x;
    const dy = e.clientY - dragStartRef.current.y;
    setRotation([
      dragStartRef.current.rot[0] + dx * 0.35,
      Math.max(-80, Math.min(80, dragStartRef.current.rot[1] - dy * 0.35)),
      0,
    ]);
  };

  const handlePointerUp = () => {
    dragStartRef.current = null;
  };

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
        {/* Controls */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded border border-[#243447] bg-[#0B1016] p-0.5">
              <button
                type="button"
                onClick={() => setProjectionMode("globe")}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1 ${
                  projectionMode === "globe"
                    ? "bg-cyan-500/20 text-cyan-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Globe className="h-3.5 w-3.5" />
                3D Globe
              </button>
              <button
                type="button"
                onClick={() => setProjectionMode("flat")}
                className={`inline-flex items-center gap-1 rounded px-2.5 py-1 ${
                  projectionMode === "flat"
                    ? "bg-cyan-500/20 text-cyan-200"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <MapIcon className="h-3.5 w-3.5" />
                2D Flat Map
              </button>
            </div>

            {traces.length > 0 && (
              <select
                value={activeTrace?.trace_id ?? ""}
                onChange={(e) => onSelectTrace(e.target.value)}
                className="max-w-xs rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-200 focus:border-cyan-500/60 focus:outline-none"
              >
                {traces.map((tr) => (
                  <option key={tr.trace_id} value={tr.trace_id}>
                    {tr.target_host ? `${tr.target_host} (${tr.target_ip})` : tr.target_ip} ·{" "}
                    {tr.hops.length} hops
                  </option>
                ))}
              </select>
            )}

            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-300">
              <input
                type="checkbox"
                checked={showCables}
                onChange={(e) => setShowCables(e.target.checked)}
                className="accent-teal-400"
              />
              Estimated Submarine Cables ({cables.length})
            </label>

            <label className="inline-flex cursor-pointer items-center gap-1.5 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-300">
              <input
                type="checkbox"
                checked={animateFlow}
                onChange={(e) => setAnimateFlow(e.target.checked)}
                className="accent-cyan-400"
              />
              Animate Flow
            </label>
          </div>

          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={() => setScaleMul((s) => Math.max(0.7, Number((s - 0.15).toFixed(2))))}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setScaleMul((s) => Math.min(2.4, Number((s + 0.15).toFixed(2))))}
              className="rounded border border-[#243447] bg-[#0B1016] p-1.5 text-slate-300 hover:bg-[#16202C]"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Vector Map Canvas */}
        <div className="relative flex flex-1 items-center justify-center overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#080D13]">
          <svg
            viewBox={`0 0 ${SVG_W} ${SVG_H}`}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerLeave={handlePointerUp}
            className={`h-full w-full select-none ${
              projectionMode === "globe" ? "cursor-grab active:cursor-grabbing" : ""
            }`}
          >
            {/* Sphere / Ocean */}
            {spherePath && (
              <path d={spherePath} fill="#0B131E" stroke="#1E3046" strokeWidth={1.2} />
            )}

            {/* Graticule */}
            {graticulePath && (
              <path d={graticulePath} fill="none" stroke="#162231" strokeWidth={0.6} />
            )}

            {/* Landmass (bundled Natural Earth 110m) */}
            {landPath && (
              <path d={landPath} fill="#182433" stroke="#2D425A" strokeWidth={0.7} />
            )}

            {/* Estimated Submarine Cable Overlay */}
            {showCables &&
              cables.map((cable) => {
                const d = pathGen({
                  type: "LineString",
                  coordinates: cable.coordinates,
                });
                if (!d) return null;
                return (
                  <path
                    key={cable.cable_id}
                    d={d}
                    fill="none"
                    stroke="#2DD4BF"
                    strokeOpacity={hoveredCable === cable.name ? 0.9 : 0.45}
                    strokeWidth={hoveredCable === cable.name ? 2.2 : 1.2}
                    strokeDasharray="3 3"
                    onMouseEnter={() => setHoveredCable(cable.name)}
                    onMouseLeave={() => setHoveredCable(null)}
                  />
                );
              })}

            {/* Route Trace Arcs */}
            {hopArcs.map((arc) => (
              <g key={arc.key}>
                <path
                  d={arc.d}
                  fill="none"
                  stroke={arc.cable ? "#2DD4BF" : "#38BDF8"}
                  strokeWidth={2}
                  strokeOpacity={0.45}
                />
                {animateFlow && (
                  <path
                    d={arc.d}
                    fill="none"
                    stroke={arc.cable ? "#5EEAD4" : "#7DD3FC"}
                    strokeWidth={2.2}
                    strokeDasharray="6 6"
                    className="netpath-flow-arc"
                  />
                )}
              </g>
            ))}

            {/* Geolocated Hop Markers */}
            {locatedHops.map((hop) => {
              const projected = projection([hop.geo!.lon!, hop.geo!.lat!]);
              if (!projected) return null;
              const [cx, cy] = projected;
              // For orthographic globe, d3-geo handles path clipping, so check point hemisphere cleanly:
              const visiblePath = pathGen({
                type: "Point",
                coordinates: [hop.geo!.lon!, hop.geo!.lat!],
              });
              if (!visiblePath) return null;

              const isSelected =
                inspected?.kind === "hop" && inspected.hop.hop_id === hop.hop_id;
              return (
                <g
                  key={hop.hop_id}
                  onClick={() => {
                    setEnrichedGeo(null);
                    setEnrichError(null);
                    setInspected({ kind: "hop", hop });
                  }}
                  className="cursor-pointer"
                >
                  <circle
                    cx={cx}
                    cy={cy}
                    r={isSelected ? 7 : 5}
                    fill={hop.geo?.is_anycast_or_cdn ? "#F59E0B" : "#38BDF8"}
                    stroke="#0B1016"
                    strokeWidth={1.5}
                  />
                  <text
                    x={cx + 8}
                    y={cy + 3}
                    fill="#E2E8F0"
                    fontSize={9.5}
                    fontFamily="monospace"
                  >
                    TTL {hop.ttl} {hop.geo?.country ? `(${hop.geo.country})` : ""}
                  </text>
                </g>
              );
            })}
          </svg>

          {hoveredCable && (
            <div className="pointer-events-none absolute left-3 top-3 rounded border border-teal-500/40 bg-[#0F151E]/95 px-2.5 py-1 text-[11px] text-teal-200">
              {hoveredCable}
            </div>
          )}
        </div>

        {/* Non-Fabrication Footer */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#0F151E] px-3.5 py-2 text-[11px] text-slate-400">
          <div className="flex items-center gap-2">
            <Info className="h-3.5 w-3.5 shrink-0 text-cyan-300" />
            <span>
              {activeTrace
                ? `${locatedHops.length} geolocated hop(s) plotted · ${omittedHopCount} hop(s) omitted (unknown '* * *' timeouts, local RFC1918 hops, or unlocated without GeoLite2-City.mmdb / opt-in RDAP).`
                : "Offline vector map bundled cleanly (Natural Earth 110m + submarine corridors). Run a traceroute to plot geolocated hops."}
            </span>
          </div>
          {projectionMode === "globe" && (
            <span className="text-slate-500">Drag globe to rotate</span>
          )}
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
