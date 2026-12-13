import { Globe, Radar, Server, ShieldAlert, X } from "lucide-react";
import type { Confidence, Device, GeoRecord, LanNeighbor, RouteHop } from "../types/netpath";
import { confidenceBadgeClass, formatNullable } from "../utils/format";

export type InspectedEntity =
  | { kind: "device"; device: Device }
  | { kind: "hop"; hop: RouteHop }
  | { kind: "neighbor"; neighbor: LanNeighbor };

interface ComponentIdentityPanelProps {
  entity: InspectedEntity | null;
  enrichedGeo: GeoRecord | null;
  onlineOptIn: boolean;
  enrichingIp: boolean;
  enrichError: string | null;
  onClose: () => void;
  onTraceIp: (ip: string) => void;
  onEnrichOnline: (ip: string) => void;
}

function isProbablyPrivateIp(ip: string | null): boolean {
  if (!ip) return true;
  if (ip === "127.0.0.1" || ip === "::1" || ip.startsWith("fe80:") || ip.startsWith("fc") || ip.startsWith("fd")) {
    return true;
  }
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function ComponentIdentityPanel({
  entity,
  enrichedGeo,
  onlineOptIn,
  enrichingIp,
  enrichError,
  onClose,
  onTraceIp,
  onEnrichOnline,
}: ComponentIdentityPanelProps) {
  if (!entity) return null;

  let title = "Component Identity";
  let roleLabel = "unknown";
  let confidence: Confidence = "unknown";
  let primaryIp: string | null = null;
  let allIps: string[] = [];
  let macs: string[] = [];
  let vendor: string | null = null;
  let rdns: string | null = null;
  let asn: number | null = null;
  let asOrg: string | null = null;
  let geo: GeoRecord | null = null;
  let cable: string | null = null;
  let missingNotes: string[] = [];
  let sourceLabel = "unknown";

  if (entity.kind === "device") {
    const d = entity.device;
    title = d.name ?? d.rdns_hostname ?? d.ips[0] ?? d.device_id;
    roleLabel = d.device_type.replaceAll("_", " ");
    confidence = d.confidence;
    primaryIp = d.ips[0] ?? null;
    allIps = d.ips;
    macs = d.mac_addresses;
    vendor = d.vendor;
    rdns = d.rdns_hostname;
    asn = d.asn;
    asOrg = d.as_org;
    missingNotes = d.missing_notes;
    sourceLabel = d.discovery_method;
  } else if (entity.kind === "hop") {
    const h = entity.hop;
    title = h.is_unknown_hop
      ? `* * * Unknown Hop (TTL ${h.ttl})`
      : h.rdns_hostname ?? h.hop_ip ?? `TTL ${h.ttl}`;
    roleLabel = h.is_unknown_hop ? "unresponsive router" : `transit ttl ${h.ttl}`;
    confidence = h.confidence;
    primaryIp = h.hop_ip;
    allIps = h.hop_ip ? [h.hop_ip] : [];
    rdns = h.rdns_hostname;
    asn = h.asn;
    asOrg = h.as_org;
    geo = h.geo;
    cable = h.estimated_cable;
    sourceLabel = h.geo?.source ?? (h.is_unknown_hop ? "icmp_timeout" : "windows_icmp");
    if (h.is_unknown_hop) {
      missingNotes = ["Router dropped or suppressed ICMP Time Exceeded replies."];
    }
  } else {
    const n = entity.neighbor;
    title = n.vendor ?? n.ip_address;
    roleLabel = n.is_router ? "lan router / gateway" : "lan neighbor";
    confidence = "verified";
    primaryIp = n.ip_address;
    allIps = [n.ip_address];
    macs = n.mac_address ? [n.mac_address] : [];
    vendor = n.vendor;
    sourceLabel = `iphelper_${n.state.toLowerCase()}`;
  }

  const effectiveGeo =
    enrichedGeo && primaryIp && enrichedGeo.ip === primaryIp ? enrichedGeo : geo;
  if (effectiveGeo) {
    asn = effectiveGeo.asn ?? asn;
    asOrg = effectiveGeo.as_org ?? asOrg;
  }

  const privateIp = isProbablyPrivateIp(primaryIp);
  const canLookupOnline = Boolean(primaryIp && onlineOptIn && !privateIp && !enrichingIp);

  return (
    <aside className="flex w-80 shrink-0 flex-col border-l border-[#1E2B3A] bg-[#0F151E] text-xs">
      <div className="flex items-start justify-between gap-2 border-b border-[#1E2B3A] px-3.5 py-3">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[10px] uppercase tracking-wide text-cyan-300">
            <Server className="h-3.5 w-3.5 shrink-0" />
            <span>{roleLabel}</span>
          </div>
          <h3 className="mt-1 truncate text-sm font-semibold text-slate-100">{title}</h3>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded border border-[#243447] p-1 text-slate-400 hover:text-slate-100"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      <div className="flex-1 space-y-3 overflow-y-auto p-3.5">
        <div className="flex items-center justify-between">
          <span className="text-[11px] text-slate-400">Evidence Confidence</span>
          <span
            className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(confidence)}`}
          >
            {confidence}
          </span>
        </div>

        <dl className="space-y-2 rounded-md border border-[#1E2B3A] bg-[#121923] p-2.5 font-mono-tabular">
          <div>
            <dt className="font-sans text-[10px] text-slate-500">IP Addresses</dt>
            <dd className="mt-0.5 break-all text-slate-100">
              {allIps.length > 0 ? allIps.join(", ") : "Unknown (no reply)"}
            </dd>
          </div>
          <div>
            <dt className="font-sans text-[10px] text-slate-500">Reverse DNS (PTR)</dt>
            <dd className="mt-0.5 break-all text-slate-300">
              {formatNullable(rdns, "Unavailable")}
            </dd>
          </div>
          <div>
            <dt className="font-sans text-[10px] text-slate-500">MAC / OUI Vendor</dt>
            <dd className="mt-0.5 text-slate-300">
              {macs.length > 0 ? macs.join(", ") : "Not observable past L2"}
              {vendor ? ` (${vendor})` : ""}
            </dd>
          </div>
          <div>
            <dt className="font-sans text-[10px] text-slate-500">ASN / Organization</dt>
            <dd className="mt-0.5 text-slate-200">
              {asn !== null ? `AS${asn}` : "N/A"} {asOrg ? `· ${asOrg}` : ""}
            </dd>
          </div>
          <div>
            <dt className="font-sans text-[10px] text-slate-500">Discovery Source</dt>
            <dd className="mt-0.5 text-slate-400">{sourceLabel}</dd>
          </div>
        </dl>

        {/* Geo & Tags */}
        <div className="space-y-1.5 rounded-md border border-[#1E2B3A] bg-[#121923] p-2.5">
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-200">
            <Globe className="h-3.5 w-3.5 text-cyan-300" />
            Geographic &amp; Infrastructure Tags
          </div>
          {effectiveGeo ? (
            <div className="space-y-1 font-mono-tabular text-slate-300">
              <div>
                Location:{" "}
                {effectiveGeo.city || effectiveGeo.country
                  ? [effectiveGeo.city, effectiveGeo.country].filter(Boolean).join(", ")
                  : "Unknown"}
              </div>
              <div>
                Coordinates:{" "}
                {effectiveGeo.lat !== null && effectiveGeo.lon !== null
                  ? `${effectiveGeo.lat.toFixed(3)}, ${effectiveGeo.lon.toFixed(3)}`
                  : "None (offline / unlocated)"}
              </div>
              {effectiveGeo.cdn_provider && (
                <div className="text-amber-300">CDN / Anycast: {effectiveGeo.cdn_provider}</div>
              )}
              {effectiveGeo.ixp_name && (
                <div className="text-emerald-300">IXP Peering: {effectiveGeo.ixp_name}</div>
              )}
            </div>
          ) : (
            <div className="text-[11px] text-slate-400">
              No MMDB geo record loaded. Coordinates remain unset rather than estimated.
            </div>
          )}
          {cable && (
            <div className="rounded border border-teal-500/35 bg-teal-500/10 px-2 py-1 text-[11px] text-teal-200">
              {cable}
            </div>
          )}
        </div>

        {missingNotes.length > 0 && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-2.5 text-[11px] text-amber-200">
            <div className="mb-1 flex items-center gap-1 font-medium">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              Observed Gaps
            </div>
            <ul className="list-disc space-y-0.5 pl-4">
              {missingNotes.map((note, idx) => (
                <li key={idx}>{note}</li>
              ))}
            </ul>
          </div>
        )}

        {enrichError && (
          <div className="rounded border border-rose-500/40 bg-rose-500/15 p-2 text-[11px] text-rose-200">
            {enrichError}
          </div>
        )}

        {primaryIp && (
          <div className="space-y-2 pt-1">
            <button
              type="button"
              onClick={() => onTraceIp(primaryIp)}
              className="flex w-full items-center justify-center gap-1.5 rounded border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25"
            >
              <Radar className="h-3.5 w-3.5" />
              Trace Route to {primaryIp}
            </button>

            <button
              type="button"
              disabled={!canLookupOnline}
              onClick={() => onEnrichOnline(primaryIp)}
              title={
                privateIp
                  ? "Private/loopback/reserved IPs are never sent to external RDAP/RIPEstat APIs"
                  : !onlineOptIn
                    ? "Enable External Online Enrichment opt-in in Settings to query RDAP / RIPEstat"
                    : "Query RDAP + RIPEstat for ASN & geolocation"
              }
              className="flex w-full items-center justify-center gap-1.5 rounded border border-emerald-500/40 bg-emerald-500/15 px-3 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Globe className="h-3.5 w-3.5" />
              {enrichingIp
                ? "Querying RDAP / RIPEstat..."
                : privateIp
                  ? "Private IP (Online Blocked)"
                  : !onlineOptIn
                    ? "Online Opt-In Disabled"
                    : "Enrich Online (RDAP / RIPEstat)"}
            </button>
          </div>
        )}
      </div>
    </aside>
  );
}
