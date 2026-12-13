import { useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  Boxes,
  CheckCircle2,
  Database,
  FileSpreadsheet,
  Lock,
  Network,
  Play,
  Plus,
  RefreshCw,
  Server,
  Trash2,
  Upload,
} from "lucide-react";
import type {
  Device,
  GeoRecord,
  InventoryAsset,
  L2DiscoveryEvent,
  L2DiscoveryProtocol,
  SnmpPollResult,
  SnmpTargetConfig,
  TopologyGraph,
} from "../types/netpath";
import { confidenceBadgeClass } from "../utils/format";
import {
  ComponentIdentityPanel,
  type InspectedEntity,
} from "./ComponentIdentityPanel";

interface InventoryViewProps {
  topology: TopologyGraph | null;
  onlineOptIn: boolean;
  l2Discoveries: L2DiscoveryEvent[];
  snmpTargets: SnmpTargetConfig[];
  inventoryAssets: InventoryAsset[];
  lastSnmpPoll: SnmpPollResult | null;
  pollingTargetId: string | null;
  importingInventory: boolean;
  savingSnmpTarget: boolean;
  onSaveSnmpTarget: (target: SnmpTargetConfig) => Promise<void>;
  onDeleteSnmpTarget: (targetId: string) => Promise<void>;
  onPollSnmpTarget: (targetId: string) => Promise<void>;
  onImportInventory: (path: string) => Promise<void>;
  onRefresh: () => Promise<void>;
  onTraceIp: (ip: string) => Promise<void>;
  onEnrichIpOnline: (ip: string) => Promise<GeoRecord>;
}

function normalizeMacHex(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const hex = raw.replace(/[^a-fA-F0-9]/g, "").toLowerCase();
  return hex.length === 12 ? hex : null;
}

function formatNsTime(ns: number | null | undefined): string {
  if (!ns || ns <= 0) return "Never";
  return new Date(Math.floor(ns / 1_000_000)).toLocaleString();
}

function findDeviceMatch(
  devices: Device[],
  ips: (string | null | undefined)[],
  macs: (string | null | undefined)[],
  hostname: string | null | undefined,
  includeCmdbOnly: boolean,
): Device | null {
  const macSet = new Set(
    macs.map((m) => normalizeMacHex(m)).filter((m): m is string => Boolean(m)),
  );
  const ipSet = new Set(ips.filter((ip): ip is string => Boolean(ip?.trim())));
  const normHost = hostname?.trim().toLowerCase() || null;

  for (const dev of devices) {
    if (!includeCmdbOnly && dev.discovery_method === "cmdb_import") continue;
    if (dev.mac_addresses.some((m) => macSet.has(normalizeMacHex(m) ?? ""))) {
      return dev;
    }
    if (dev.ips.some((ip) => ipSet.has(ip))) {
      return dev;
    }
    if (normHost && dev.name && dev.name.trim().toLowerCase() === normHost) {
      return dev;
    }
  }
  return null;
}

function deviceFromL2Event(ev: L2DiscoveryEvent): Device {
  const capLower = ev.capabilities.map((c) => c.toLowerCase());
  const deviceType = capLower.some((c) => c.includes("wlan") || c.includes("ap"))
    ? "access_point"
    : capLower.some((c) => c.includes("bridge") || c.includes("switch"))
      ? "switch"
      : capLower.some((c) => c.includes("router"))
        ? "router"
        : "lan_neighbor";

  return {
    device_id: `l2:${ev.protocol}:${ev.src_mac}`,
    device_type: deviceType,
    name: ev.system_name ?? ev.chassis_id ?? ev.src_mac,
    vendor: null,
    model: null,
    mac_addresses: [ev.src_mac],
    ips: ev.management_ip ? [ev.management_ip] : [],
    rdns_hostname: null,
    asn: null,
    as_org: null,
    country: null,
    serial_number: null,
    firmware: ev.system_description,
    site: null,
    rack: null,
    uptime_seconds: null,
    discovery_method: `${ev.protocol}_passive`,
    confidence: ev.confidence,
    first_seen_ns: ev.observed_at_ns,
    last_seen_ns: ev.observed_at_ns,
    missing_notes: ev.management_ip
      ? []
      : ["Management IP TLV absent in observed frame"],
  };
}

function deviceFromInventoryAsset(asset: InventoryAsset): Device {
  return {
    device_id: `cmdb:${asset.asset_id}`,
    device_type: asset.device_type ?? "unknown",
    name: asset.hostname ?? asset.ip_address ?? asset.mac_address ?? asset.asset_id,
    vendor: asset.vendor,
    model: asset.model,
    mac_addresses: asset.mac_address ? [asset.mac_address] : [],
    ips: asset.ip_address ? [asset.ip_address] : [],
    rdns_hostname: null,
    asn: null,
    as_org: null,
    country: null,
    serial_number: asset.serial_number,
    firmware: null,
    site: asset.site,
    rack: asset.rack,
    uptime_seconds: null,
    discovery_method: "cmdb_import",
    confidence: "estimated",
    first_seen_ns: asset.imported_at_ns,
    last_seen_ns: asset.imported_at_ns,
    missing_notes: ["Inventory Only (Unobserved on Wire)"],
  };
}

export function InventoryView({
  topology,
  onlineOptIn,
  l2Discoveries,
  snmpTargets,
  inventoryAssets,
  lastSnmpPoll,
  pollingTargetId,
  importingInventory,
  savingSnmpTarget,
  onSaveSnmpTarget,
  onDeleteSnmpTarget,
  onPollSnmpTarget,
  onImportInventory,
  onRefresh,
  onTraceIp,
  onEnrichIpOnline,
}: InventoryViewProps) {
  const [host, setHost] = useState("");
  const [port, setPort] = useState("161");
  const [community, setCommunity] = useState("");
  const [label, setLabel] = useState("");
  const [timeoutMs, setTimeoutMs] = useState("2000");
  const [enabled, setEnabled] = useState(true);
  const [formError, setFormError] = useState<string | null>(null);

  const [protocolFilter, setProtocolFilter] = useState<"all" | L2DiscoveryProtocol>("all");
  const [refreshing, setRefreshing] = useState(false);

  const [inspected, setInspected] = useState<InspectedEntity | null>(null);
  const [enrichedGeo, setEnrichedGeo] = useState<GeoRecord | null>(null);
  const [enrichingIp, setEnrichingIp] = useState(false);
  const [enrichError, setEnrichError] = useState<string | null>(null);

  const devices = topology?.devices ?? [];

  const filteredL2 = useMemo(() => {
    if (protocolFilter === "all") return l2Discoveries;
    return l2Discoveries.filter((ev) => ev.protocol === protocolFilter);
  }, [l2Discoveries, protocolFilter]);

  const reconciledAssets = useMemo(() => {
    return inventoryAssets.map((asset) => {
      const wireMatch = findDeviceMatch(
        devices,
        [asset.ip_address],
        [asset.mac_address],
        asset.hostname,
        false,
      );
      const anyMatch =
        wireMatch ??
        devices.find((d) => d.device_id === `cmdb:${asset.asset_id}`) ??
        deviceFromInventoryAsset(asset);
      return {
        asset,
        observedOnWire: Boolean(wireMatch),
        device: anyMatch,
      };
    });
  }, [inventoryAssets, devices]);

  const unobservedCount = useMemo(
    () => reconciledAssets.filter((r) => !r.observedOnWire).length,
    [reconciledAssets],
  );

  const inspectDevice = (device: Device) => {
    setEnrichedGeo(null);
    setEnrichError(null);
    setInspected({ kind: "device", device });
  };

  const handleSaveTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const trimmedHost = host.trim();
    const parsedPort = Number.parseInt(port, 10);
    const parsedTimeout = Number.parseInt(timeoutMs, 10);

    if (!trimmedHost) {
      setFormError("Target host or IP is required.");
      return;
    }
    if (!Number.isFinite(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setFormError("UDP port must be between 1 and 65535.");
      return;
    }
    if (!community) {
      setFormError("SNMPv2c community string is required.");
      return;
    }

    try {
      await onSaveSnmpTarget({
        target_id: "",
        host: trimmedHost,
        port: parsedPort,
        community,
        label: label.trim() || null,
        enabled,
        timeout_ms:
          Number.isFinite(parsedTimeout) && parsedTimeout >= 100
            ? Math.min(10_000, parsedTimeout)
            : 2000,
        last_polled_ns: null,
        last_status: null,
      });
      setHost("");
      setCommunity("");
      setLabel("");
    } catch (err) {
      setFormError(String(err));
    }
  };

  const handlePickInventoryFile = async () => {
    const selected = await open({
      multiple: false,
      title: "Import Local CMDB / Asset Manifest (CSV or JSON)",
      filters: [{ name: "Inventory Manifest", extensions: ["csv", "json"] }],
    });
    if (typeof selected === "string" && selected.trim()) {
      await onImportInventory(selected);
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

  return (
    <div className="flex h-full min-h-0 gap-3 overflow-hidden">
      <div className="flex min-w-0 flex-1 flex-col gap-3 overflow-y-auto pr-1">
        {/* Top Summary & Actions */}
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] px-3.5 py-2.5 text-xs">
          <div className="flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
              <Boxes className="h-4 w-4 text-teal-300" />
              Infrastructure Inventory
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-cyan-200">
              L2 Neighbors: {l2Discoveries.length}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-emerald-200">
              SNMP Targets: {snmpTargets.length}
            </span>
            <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 font-mono-tabular text-[11px] text-slate-200">
              CMDB Assets: {inventoryAssets.length}
            </span>
            {unobservedCount > 0 && (
              <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono-tabular text-[11px] text-amber-200">
                Inventory Only: {unobservedCount}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={importingInventory}
              onClick={() => void handlePickInventoryFile()}
              className="inline-flex items-center gap-1.5 rounded border border-teal-500/45 bg-teal-500/15 px-3 py-1.5 font-medium text-teal-200 hover:bg-teal-500/25 disabled:opacity-50"
            >
              <Upload className="h-3.5 w-3.5" />
              {importingInventory ? "Importing CMDB..." : "Import CMDB (CSV / JSON)"}
            </button>
            <button
              type="button"
              disabled={refreshing}
              onClick={() => {
                setRefreshing(true);
                void onRefresh().finally(() => setRefreshing(false));
              }}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1.5 text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        </div>

        {/* SNMPv2c Explicit Targets */}
        <section className="rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
                <Server className="h-4 w-4 text-emerald-300" />
                Managed SNMPv2c Targets
              </h2>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Explicit operator-configured UDP SNMPv2c targets only (no blind subnet scanning; communities masked in audit logs).
              </p>
            </div>
          </div>

          <form
            onSubmit={(e) => void handleSaveTarget(e)}
            className="grid grid-cols-1 gap-2 rounded-md border border-[#1E2B3A] bg-[#121923] p-2.5 md:grid-cols-12"
          >
            <div className="md:col-span-3">
              <label className="mb-1 block text-[10px] text-slate-400">Host / IP</label>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="192.168.1.2"
                className="w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="md:col-span-1">
              <label className="mb-1 block text-[10px] text-slate-400">Port</label>
              <input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 font-mono-tabular text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="md:col-span-3">
              <label className="mb-1 flex items-center gap-1 text-[10px] text-slate-400">
                <Lock className="h-3 w-3 text-amber-300" />
                Community String
              </label>
              <input
                type="password"
                autoComplete="off"
                value={community}
                onChange={(e) => setCommunity(e.target.value)}
                placeholder="Masked SNMPv2c read community"
                className="w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="md:col-span-2">
              <label className="mb-1 block text-[10px] text-slate-400">Label (Optional)</label>
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Core Switch"
                className="w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="md:col-span-1">
              <label className="mb-1 block text-[10px] text-slate-400">Timeout ms</label>
              <input
                type="number"
                min={100}
                max={10000}
                value={timeoutMs}
                onChange={(e) => setTimeoutMs(e.target.value)}
                className="w-full rounded border border-[#243447] bg-[#0B1016] px-2 py-1.5 font-mono-tabular text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div className="flex items-end justify-between gap-2 md:col-span-2">
              <label className="inline-flex items-center gap-1.5 pb-1.5 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={enabled}
                  onChange={(e) => setEnabled(e.target.checked)}
                  className="accent-cyan-500"
                />
                Enabled
              </label>
              <button
                type="submit"
                disabled={savingSnmpTarget}
                className="inline-flex items-center gap-1 rounded border border-emerald-500/45 bg-emerald-500/20 px-3 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/30 disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                Save
              </button>
            </div>
          </form>

          {formError && (
            <div className="mt-2 rounded border border-rose-500/40 bg-rose-500/15 px-2.5 py-1.5 text-[11px] text-rose-200">
              {formError}
            </div>
          )}

          {lastSnmpPoll && (
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-[11px]">
              <div className="flex items-center gap-2 text-emerald-200">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>
                  Polled{" "}
                  <strong className="text-slate-100">
                    {lastSnmpPoll.device.name ?? lastSnmpPoll.device.ips[0] ?? lastSnmpPoll.device.device_id}
                  </strong>
                  : {lastSnmpPoll.interfaces.length} interfaces, {lastSnmpPoll.lldp_neighbors.length} LLDP neighbors
                </span>
              </div>
              <button
                type="button"
                onClick={() => inspectDevice(lastSnmpPoll.device)}
                className="rounded border border-emerald-400/50 bg-emerald-500/20 px-2.5 py-1 font-medium text-emerald-100 hover:bg-emerald-500/30"
              >
                Inspect Polled Device
              </button>
            </div>
          )}

          <div className="mt-3 overflow-x-auto">
            {snmpTargets.length === 0 ? (
              <div className="rounded border border-[#1E2B3A] bg-[#0B1016] px-3 py-4 text-center text-slate-400">
                No SNMPv2c targets configured. Add a switch, AP, or router IP above to poll MIB-II / IF-MIB / LLDP-MIB.
              </div>
            ) : (
              <table className="w-full text-left font-mono-tabular text-[11px]">
                <thead className="border-b border-[#1E2B3A] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                  <tr>
                    <th className="px-2.5 py-2">Target</th>
                    <th className="px-2.5 py-2">Endpoint</th>
                    <th className="px-2.5 py-2">Community</th>
                    <th className="px-2.5 py-2">Last Poll</th>
                    <th className="px-2.5 py-2">Last Status</th>
                    <th className="px-2.5 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172230]">
                  {snmpTargets.map((t) => {
                    const isPolling = pollingTargetId === t.target_id;
                    const statusLower = (t.last_status ?? "").toLowerCase();
                    const statusOk =
                      statusLower === "ok" || statusLower.startsWith("polled");
                    return (
                      <tr key={t.target_id} className="hover:bg-[#141D29]">
                        <td className="px-2.5 py-2 font-sans font-medium text-slate-100">
                          <div className="flex items-center gap-2">
                            <span>{t.label ?? t.host}</span>
                            {!t.enabled && (
                              <span className="rounded border border-slate-600/50 bg-slate-700/25 px-1.5 py-0.5 text-[9px] text-slate-400">
                                Disabled
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-2.5 py-2 text-cyan-200">
                          {t.host}:{t.port}
                        </td>
                        <td className="px-2.5 py-2 text-slate-500">••••••••</td>
                        <td className="px-2.5 py-2 text-slate-400">
                          {formatNsTime(t.last_polled_ns)}
                        </td>
                        <td className="px-2.5 py-2 font-sans">
                          {t.last_status ? (
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[10px] ${
                                statusOk
                                  ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                                  : "border-amber-500/40 bg-amber-500/15 text-amber-200"
                              }`}
                            >
                              {t.last_status}
                            </span>
                          ) : (
                            <span className="text-slate-500">Not polled</span>
                          )}
                        </td>
                        <td className="px-2.5 py-2 text-right font-sans">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={!t.enabled || pollingTargetId !== null}
                              onClick={() => void onPollSnmpTarget(t.target_id)}
                              className="inline-flex items-center gap-1 rounded border border-cyan-500/45 bg-cyan-500/15 px-2 py-1 text-[11px] text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-45"
                            >
                              <Play className={`h-3 w-3 ${isPolling ? "animate-pulse" : ""}`} />
                              {isPolling ? "Polling..." : "Poll Now"}
                            </button>
                            <button
                              type="button"
                              onClick={() => void onDeleteSnmpTarget(t.target_id)}
                              title="Delete SNMP target"
                              className="rounded border border-rose-500/35 bg-rose-500/10 p-1 text-rose-300 hover:bg-rose-500/20"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </div>
        </section>

        {/* Passive L2 Wire Discovery (LLDP / CDP) */}
        <section className="rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
                <Network className="h-4 w-4 text-cyan-300" />
                Passive Wire L2 Neighbors (LLDP / CDP)
              </h2>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Observed from live Ethernet/PCAP frames and SNMP LLDP-MIB neighbor tables. Click a row to inspect device &amp; ports.
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              {(["all", "lldp", "cdp"] as const).map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`rounded px-2 py-1 text-[11px] uppercase ${
                    protocolFilter === proto
                      ? "border border-cyan-500/45 bg-cyan-500/20 text-cyan-200"
                      : "border border-[#243447] bg-[#0B1016] text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>
          </div>

          {filteredL2.length === 0 ? (
            <div className="rounded border border-[#1E2B3A] bg-[#0B1016] px-3 py-4 text-center text-slate-400">
              No LLDP or CDP frames recorded in the selected session yet. Import a switch LLDP/CDP PCAP or poll an SNMP target with LLDP-MIB.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono-tabular text-[11px]">
                <thead className="border-b border-[#1E2B3A] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                  <tr>
                    <th className="px-2.5 py-2">Protocol</th>
                    <th className="px-2.5 py-2">System / Chassis</th>
                    <th className="px-2.5 py-2">Mgmt IP</th>
                    <th className="px-2.5 py-2">Local NIC &rarr; Remote Port</th>
                    <th className="px-2.5 py-2">Native VLAN</th>
                    <th className="px-2.5 py-2">Capabilities</th>
                    <th className="px-2.5 py-2">Confidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172230]">
                  {filteredL2.map((ev) => {
                    const matched =
                      findDeviceMatch(
                        devices,
                        [ev.management_ip],
                        [ev.src_mac],
                        ev.system_name,
                        false,
                      ) ?? deviceFromL2Event(ev);
                    const isSelected =
                      inspected?.kind === "device" &&
                      inspected.device.device_id === matched.device_id;

                    return (
                      <tr
                        key={ev.event_id}
                        onClick={() => inspectDevice(matched)}
                        className={`cursor-pointer transition ${
                          isSelected ? "bg-cyan-500/15" : "hover:bg-[#141D29]"
                        }`}
                      >
                        <td className="px-2.5 py-2">
                          <span className="rounded border border-teal-500/40 bg-teal-500/15 px-1.5 py-0.5 text-[10px] uppercase text-teal-200">
                            {ev.protocol}
                          </span>
                        </td>
                        <td className="px-2.5 py-2 font-sans text-slate-100">
                          <div className="font-medium">
                            {ev.system_name ?? ev.chassis_id ?? ev.src_mac}
                          </div>
                          {ev.chassis_id && ev.system_name && (
                            <div className="font-mono-tabular text-[10px] text-slate-400">
                              {ev.chassis_id}
                            </div>
                          )}
                        </td>
                        <td className="px-2.5 py-2 text-cyan-200">
                          {ev.management_ip ?? "Unknown"}
                        </td>
                        <td className="px-2.5 py-2 text-slate-200">
                          {ev.interface_name} &rarr; {ev.port_id ?? "Unknown"}
                          {ev.port_description && (
                            <div className="font-sans text-[10px] text-slate-400">
                              {ev.port_description}
                            </div>
                          )}
                        </td>
                        <td className="px-2.5 py-2 text-slate-300">
                          {ev.native_vlan !== null && ev.native_vlan !== undefined
                            ? `VLAN ${ev.native_vlan}`
                            : "Unknown"}
                        </td>
                        <td className="px-2.5 py-2 font-sans text-slate-300">
                          {ev.capabilities.length > 0 ? ev.capabilities.join(", ") : "Unknown"}
                        </td>
                        <td className="px-2.5 py-2 font-sans">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(ev.confidence)}`}
                          >
                            {ev.confidence}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* CMDB / Local Asset Manifest */}
        <section className="rounded-lg border border-[#1E2B3A] bg-[#0F151E] p-3.5 text-xs">
          <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
                <Database className="h-4 w-4 text-amber-300" />
                CMDB / Asset Manifest Reconciliation
              </h2>
              <p className="mt-0.5 text-[11px] text-slate-400">
                Matches imported CSV/JSON hardware assets against wire/SNMP devices; unobserved records remain explicitly flagged.
              </p>
            </div>
            <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
              <FileSpreadsheet className="h-3.5 w-3.5 text-slate-400" />
              CSV (UTF-8 / BOM) &amp; JSON supported
            </span>
          </div>

          {reconciledAssets.length === 0 ? (
            <div className="rounded border border-[#1E2B3A] bg-[#0B1016] px-3 py-4 text-center text-slate-400">
              No CMDB asset manifest imported yet. Use &ldquo;Import CMDB (CSV / JSON)&rdquo; above to load physical rack &amp; serial inventory.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono-tabular text-[11px]">
                <thead className="border-b border-[#1E2B3A] font-sans text-[10px] uppercase tracking-wide text-slate-400">
                  <tr>
                    <th className="px-2.5 py-2">Hostname</th>
                    <th className="px-2.5 py-2">IP / MAC</th>
                    <th className="px-2.5 py-2">Role</th>
                    <th className="px-2.5 py-2">Vendor / Model / Serial</th>
                    <th className="px-2.5 py-2">Site / Rack</th>
                    <th className="px-2.5 py-2">Wire Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#172230]">
                  {reconciledAssets.map(({ asset, observedOnWire, device }) => {
                    const isSelected =
                      inspected?.kind === "device" &&
                      inspected.device.device_id === device.device_id;

                    return (
                      <tr
                        key={asset.asset_id}
                        onClick={() => inspectDevice(device)}
                        className={`cursor-pointer transition ${
                          isSelected ? "bg-cyan-500/15" : "hover:bg-[#141D29]"
                        }`}
                      >
                        <td className="px-2.5 py-2 font-sans font-medium text-slate-100">
                          {asset.hostname ?? asset.asset_id}
                        </td>
                        <td className="px-2.5 py-2 text-cyan-200">
                          <div>{asset.ip_address ?? "Unknown IP"}</div>
                          <div className="text-[10px] text-slate-400">
                            {asset.mac_address ?? "Unknown MAC"}
                          </div>
                        </td>
                        <td className="px-2.5 py-2 font-sans capitalize text-slate-300">
                          {asset.device_type ? asset.device_type.replaceAll("_", " ") : "Unknown"}
                        </td>
                        <td className="px-2.5 py-2 font-sans text-slate-300">
                          <div>
                            {[asset.vendor, asset.model].filter(Boolean).join(" ") || "Unknown"}
                          </div>
                          {asset.serial_number && (
                            <div className="font-mono-tabular text-[10px] text-slate-400">
                              S/N: {asset.serial_number}
                            </div>
                          )}
                        </td>
                        <td className="px-2.5 py-2 font-sans text-slate-300">
                          {asset.site || asset.rack
                            ? [asset.site, asset.rack].filter(Boolean).join(" / ")
                            : "Unknown"}
                        </td>
                        <td className="px-2.5 py-2 font-sans">
                          {observedOnWire ? (
                            <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] text-emerald-300">
                              Observed on Wire
                            </span>
                          ) : (
                            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-200">
                              Inventory Only (Unobserved on Wire)
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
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
