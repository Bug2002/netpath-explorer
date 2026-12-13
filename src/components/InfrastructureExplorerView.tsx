import { useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Compass,
  Globe,
  Network,
  Radar,
  RefreshCw,
  Route,
  XCircle,
} from "lucide-react";
import type {
  GeoRecord,
  LanDiscoverySnapshot,
  RouteTrace,
} from "../types/netpath";
import { confidenceBadgeClass, formatDateTimeNs, formatNullable } from "../utils/format";
import {
  ComponentIdentityPanel,
  type InspectedEntity,
} from "./ComponentIdentityPanel";

interface InfrastructureExplorerViewProps {
  lanSnapshot: LanDiscoverySnapshot | null;
  traces: RouteTrace[];
  selectedTraceId: string | null;
  onSelectTrace: (traceId: string) => void;
  onlineOptIn: boolean;
  tracing: boolean;
  refreshingLan: boolean;
  comparingAtlas: boolean;
  onTraceTarget: (target: string, tcpPort: number | null) => Promise<void>;
  onRefreshLan: () => Promise<void>;
  onCompareRipeAtlas: (targetIp: string, localTraceId: string) => Promise<void>;
  onEnrichIpOnline: (ip: string) => Promise<GeoRecord>;
}

export function InfrastructureExplorerView({
  lanSnapshot,
  traces,
  selectedTraceId,
  onSelectTrace,
  onlineOptIn,
  tracing,
  refreshingLan,
  comparingAtlas,
  onTraceTarget,
  onRefreshLan,
  onCompareRipeAtlas,
  onEnrichIpOnline,
}: InfrastructureExplorerViewProps) {
  const [targetInput, setTargetInput] = useState("1.1.1.1");
  const [portInput, setPortInput] = useState("443");
  const [inspected, setInspected] = useState<InspectedEntity | null>(null);
  const [enrichedGeo, setEnrichedGeo] = useState<GeoRecord | null>(null);
  const [enrichingIp, setEnrichingIp] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  const activeTrace = useMemo(() => {
    if (traces.length === 0) return null;
    if (selectedTraceId) {
      const found = traces.find((t) => t.trace_id === selectedTraceId);
      if (found) return found;
    }
    return traces[0];
  }, [traces, selectedTraceId]);

  const handleRunTrace = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = targetInput.trim();
    if (!target) {
      setLocalError("Enter a valid IPv4/IPv6 address or hostname.");
      return;
    }
    setLocalError(null);
    const parsedPort = portInput.trim() ? Number(portInput.trim()) : null;
    if (
      parsedPort !== null &&
      (Number.isNaN(parsedPort) || parsedPort < 1 || parsedPort > 65535)
    ) {
      setLocalError("TCP probe port must be between 1 and 65535.");
      return;
    }
    try {
      await onTraceTarget(target, parsedPort);
    } catch (err) {
      setLocalError(String(err));
    }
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

  const conflicts = lanSnapshot?.arp_conflicts ?? [];

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto pr-1">
        {/* Trace Command Bar */}
        <form
          onSubmit={handleRunTrace}
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] p-3 text-xs"
        >
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <Radar className="h-4 w-4 text-cyan-300" />
              Active Path Traceroute
            </div>
            <input
              type="text"
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder="Target IP or hostname (e.g. 1.1.1.1)"
              className="w-60 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
            <input
              type="text"
              value={portInput}
              onChange={(e) => setPortInput(e.target.value)}
              placeholder="TCP port"
              title="Optional TCP reachability verification port (e.g. 443)"
              className="w-24 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
            <button
              type="submit"
              disabled={tracing}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/50 bg-cyan-500/20 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <Route className="h-3.5 w-3.5" />
              {tracing ? "Tracing Hops..." : "Trace Route"}
            </button>
          </div>

          <div className="flex items-center gap-2">
            {traces.length > 0 && (
              <select
                value={activeTrace?.trace_id ?? ""}
                onChange={(e) => onSelectTrace(e.target.value)}
                className="max-w-xs rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
              >
                {traces.map((tr) => (
                  <option key={tr.trace_id} value={tr.trace_id}>
                    {tr.probe_protocol === "ripe_atlas" ? "[Atlas] " : "[ICMP] "}
                    {tr.target_host ? `${tr.target_host} (${tr.target_ip})` : tr.target_ip} ·{" "}
                    {tr.hops.length} hops
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={() => void onRefreshLan()}
              disabled={refreshingLan}
              className="inline-flex items-center gap-1.5 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-300 hover:bg-[#16202C] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshingLan ? "animate-spin" : ""}`} />
              Refresh LAN
            </button>
          </div>
        </form>

        {localError && (
          <div className="rounded-md border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
            {localError}
          </div>
        )}

        {/* ARP Conflict Alert Banner */}
        {conflicts.length > 0 && (
          <div className="rounded-lg border border-rose-500/45 bg-rose-500/10 p-3 text-xs">
            <div className="flex items-center gap-2 font-semibold text-rose-200">
              <AlertTriangle className="h-4 w-4 text-rose-300" />
              LAN ARP / NDP IP-to-MAC Change Detected ({conflicts.length})
            </div>
            <div className="mt-2 space-y-1 font-mono-tabular text-[11px] text-rose-100/90">
              {conflicts.slice(0, 5).map((c) => (
                <div key={c.conflict_id}>
                  [{c.interface_alias}] {c.ip_address}: {c.previous_mac} → {c.observed_mac} (
                  {formatDateTimeNs(c.detected_at_ns)})
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Active Route Trace Table */}
        <section className="overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#121923]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2B3A] bg-[#0F151E] px-3.5 py-2.5 text-xs">
            {activeTrace ? (
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-semibold text-slate-100 font-mono-tabular">
                  {activeTrace.target_host
                    ? `${activeTrace.target_host} (${activeTrace.target_ip})`
                    : activeTrace.target_ip}
                </span>
                <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 text-[10px] uppercase text-slate-300">
                  {activeTrace.probe_protocol === "ripe_atlas"
                    ? "RIPE Atlas External"
                    : "Windows ICMP"}
                </span>
                {activeTrace.reached_target ? (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 text-[10px] text-emerald-300">
                    <CheckCircle2 className="h-3 w-3" />
                    Target Reached
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-amber-500/15 px-2 py-0.5 text-[10px] text-amber-300">
                    <XCircle className="h-3 w-3" />
                    Target Unreached
                  </span>
                )}
                {activeTrace.tcp_probe_port !== null && (
                  <span
                    className={`rounded border px-2 py-0.5 text-[10px] font-mono-tabular ${
                      activeTrace.tcp_reachable
                        ? "border-emerald-500/35 bg-emerald-500/15 text-emerald-300"
                        : "border-rose-500/35 bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    TCP:{activeTrace.tcp_probe_port}{" "}
                    {activeTrace.tcp_reachable
                      ? `Open (${activeTrace.tcp_connect_ms?.toFixed(1) ?? "?"} ms)`
                      : "Blocked / Timeout"}
                  </span>
                )}
              </div>
            ) : (
              <div className="flex items-center gap-2 text-slate-400">
                <Compass className="h-4 w-4 text-slate-500" />
                No route traces recorded yet. Run a traceroute above or click "Trace Route" from Connections.
              </div>
            )}

            {activeTrace && activeTrace.probe_protocol === "icmp" && (
              <button
                type="button"
                disabled={!onlineOptIn || comparingAtlas}
                onClick={() =>
                  void onCompareRipeAtlas(activeTrace.target_ip, activeTrace.trace_id).catch((e) =>
                    setLocalError(String(e)),
                  )
                }
                title={
                  onlineOptIn
                    ? "Fetch public RIPE Atlas traceroutes to detect asymmetric routing divergence"
                    : "Enable External Online Enrichment opt-in in Settings to compare with RIPE Atlas"
                }
                className="inline-flex items-center gap-1.5 rounded border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <Globe className="h-3.5 w-3.5" />
                {comparingAtlas
                  ? "Querying RIPE Atlas..."
                  : onlineOptIn
                    ? "Compare External Vantage (RIPE Atlas)"
                    : "Atlas Opt-In Disabled"}
              </button>
            )}
          </div>

          {activeTrace?.asymmetric_divergence && (
            <div className="border-b border-amber-500/35 bg-amber-500/10 px-3.5 py-2 text-xs text-amber-200">
              <strong>Asymmetric Divergence Detected:</strong>{" "}
              {activeTrace.divergence_note ?? "External RIPE Atlas path diverges from local trace."}
            </div>
          )}

          {activeTrace && (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E2B3A] bg-[#0F151E] text-[11px] uppercase tracking-wide text-slate-400">
                    <th className="px-3 py-2">TTL</th>
                    <th className="px-3 py-2">Responder IP</th>
                    <th className="px-3 py-2">rDNS PTR</th>
                    <th className="px-3 py-2 text-right">Min / Avg / Max</th>
                    <th className="px-3 py-2 text-right">Probes</th>
                    <th className="px-3 py-2">ASN / Provider / IXP</th>
                    <th className="px-3 py-2">Cable Est.</th>
                    <th className="px-3 py-2">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
                  {activeTrace.hops.map((hop) => (
                    <tr
                      key={hop.hop_id}
                      onClick={() => {
                        setEnrichedGeo(null);
                        setEnrichError(null);
                        setInspected({ kind: "hop", hop });
                      }}
                      className="cursor-pointer hover:bg-[#182230]"
                    >
                      <td className="px-3 py-2 text-slate-400">{hop.ttl}</td>
                      <td className="px-3 py-2">
                        {hop.is_unknown_hop || !hop.hop_ip ? (
                          <span className="italic text-amber-300/80">
                            * * * Unknown Network Hop
                          </span>
                        ) : (
                          <span className="text-slate-100">{hop.hop_ip}</span>
                        )}
                      </td>
                      <td className="max-w-[220px] truncate px-3 py-2 text-slate-300">
                        {formatNullable(hop.rdns_hostname, "N/A")}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-200">
                        {hop.rtt_avg_ms !== null
                          ? `${hop.rtt_min_ms?.toFixed(1) ?? "?"} / ${hop.rtt_avg_ms.toFixed(
                              1,
                            )} / ${hop.rtt_max_ms?.toFixed(1) ?? "?"} ms`
                          : "* * *"}
                      </td>
                      <td className="px-3 py-2 text-right text-slate-400">
                        {hop.probes_received}/{hop.probes_sent}
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <div className="flex flex-wrap items-center gap-1">
                          {hop.asn !== null && (
                            <span className="text-slate-200">
                              AS{hop.asn} {hop.as_org ? `· ${hop.as_org}` : ""}
                            </span>
                          )}
                          {hop.geo?.cdn_provider && (
                            <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
                              {hop.geo.cdn_provider}
                            </span>
                          )}
                          {hop.ixp_name && (
                            <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200">
                              {hop.ixp_name}
                            </span>
                          )}
                          {hop.asn === null && !hop.geo?.cdn_provider && !hop.ixp_name && (
                            <span className="text-slate-500">N/A</span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2 font-sans text-[11px] text-teal-300">
                        {hop.estimated_cable ?? "—"}
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                            hop.confidence,
                          )}`}
                        >
                          {hop.confidence}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Gateways & LAN ARP/NDP Neighbors */}
        <div className="grid gap-3 lg:grid-cols-2">
          <section className="overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#121923]">
            <div className="flex items-center gap-2 border-b border-[#1E2B3A] bg-[#0F151E] px-3.5 py-2 text-xs font-semibold text-slate-100">
              <Network className="h-3.5 w-3.5 text-cyan-300" />
              Windows Gateways &amp; Routes ({lanSnapshot?.gateways.length ?? 0})
            </div>
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E2B3A] bg-[#0F151E] text-[10px] uppercase text-slate-400">
                    <th className="px-3 py-1.5">Interface</th>
                    <th className="px-3 py-1.5">Prefix</th>
                    <th className="px-3 py-1.5">Next Hop</th>
                    <th className="px-3 py-1.5 text-right">Metric</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
                  {(lanSnapshot?.gateways ?? []).slice(0, 60).map((gw, idx) => (
                    <tr key={`${gw.interface_luid}-${gw.destination_prefix}-${idx}`}>
                      <td className="px-3 py-1.5 font-sans text-slate-300">
                        {gw.interface_alias}
                        {gw.is_default && (
                          <span className="ml-1.5 rounded border border-cyan-500/35 bg-cyan-500/10 px-1 text-[9px] text-cyan-300">
                            DEFAULT
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-1.5 text-slate-200">{gw.destination_prefix}</td>
                      <td className="px-3 py-1.5 text-slate-300">
                        {gw.next_hop ?? "On-link"}
                      </td>
                      <td className="px-3 py-1.5 text-right text-slate-400">{gw.metric}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#121923]">
            <div className="flex items-center gap-2 border-b border-[#1E2B3A] bg-[#0F151E] px-3.5 py-2 text-xs font-semibold text-slate-100">
              <Network className="h-3.5 w-3.5 text-emerald-300" />
              LAN ARP / NDP Neighbors ({lanSnapshot?.neighbors.length ?? 0})
            </div>
            <div className="max-h-72 overflow-y-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1E2B3A] bg-[#0F151E] text-[10px] uppercase text-slate-400">
                    <th className="px-3 py-1.5">IP Address</th>
                    <th className="px-3 py-1.5">MAC / OUI Vendor</th>
                    <th className="px-3 py-1.5">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
                  {(lanSnapshot?.neighbors ?? []).slice(0, 80).map((n, idx) => (
                    <tr
                      key={`${n.interface_luid}-${n.ip_address}-${idx}`}
                      onClick={() => {
                        setEnrichedGeo(null);
                        setEnrichError(null);
                        setInspected({ kind: "neighbor", neighbor: n });
                      }}
                      className="cursor-pointer hover:bg-[#182230]"
                    >
                      <td className="px-3 py-1.5 text-slate-100">
                        {n.ip_address}
                        {n.is_router && (
                          <span className="ml-1.5 rounded border border-amber-500/35 bg-amber-500/10 px-1 font-sans text-[9px] text-amber-200">
                            Router
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-1.5">
                        <div className="text-slate-300">{n.mac_address ?? "N/A"}</div>
                        {n.vendor && (
                          <div className="font-sans text-[10px] text-slate-500">{n.vendor}</div>
                        )}
                      </td>
                      <td className="px-3 py-1.5 font-sans text-slate-400">
                        {n.interface_alias} · {n.state}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>

      <ComponentIdentityPanel
        entity={inspected}
        enrichedGeo={enrichedGeo}
        onlineOptIn={onlineOptIn}
        enrichingIp={enrichingIp}
        enrichError={enrichError}
        onClose={() => setInspected(null)}
        onTraceIp={(ip) => {
          setTargetInput(ip);
          void onTraceTarget(ip, null).catch((e) => setLocalError(String(e)));
        }}
        onEnrichOnline={(ip) => void handleEnrich(ip)}
      />
    </div>
  );
}
