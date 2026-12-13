import { useMemo, useState } from "react";
import { Cpu, Layers, Route, Search } from "lucide-react";
import type { FlowFilter, FlowRecord, SocketSnapshot } from "../types/netpath";
import {
  confidenceBadgeClass,
  formatBytes,
  formatEndpoint,
  formatNullable,
  protocolBadgeClass,
} from "../utils/format";

interface ConnectionsViewProps {
  flows: FlowRecord[];
  sockets: SocketSnapshot[];
  filter: FlowFilter;
  onChangeFilter: (next: FlowFilter) => void;
  selectedFlowId: string | null;
  onSelectFlow: (flowId: string) => void;
  onTraceEndpoint?: (ip: string, port: number | null, flowId?: string | null) => void;
}

export function ConnectionsView({
  flows,
  sockets,
  filter,
  onChangeFilter,
  selectedFlowId,
  onSelectFlow,
  onTraceEndpoint,
}: ConnectionsViewProps) {
  const [subTab, setSubTab] = useState<"flows" | "sockets">(
    flows.length > 0 ? "flows" : "sockets",
  );

  const activeTab = flows.length === 0 && subTab === "flows" ? "sockets" : subTab;

  const filteredSockets = useMemo(() => {
    const q = (filter.search ?? "").trim().toLowerCase();
    const proto = (filter.protocol ?? "").trim().toUpperCase();
    return sockets.filter((s) => {
      if (proto && s.protocol.toUpperCase() !== proto) return false;
      if (filter.process_id !== undefined && filter.process_id !== null && s.pid !== filter.process_id) {
        return false;
      }
      if (
        filter.ip &&
        s.local_ip !== filter.ip &&
        s.remote_ip !== filter.ip
      ) {
        return false;
      }
      if (!q) return true;
      return (
        s.local_ip.toLowerCase().includes(q) ||
        (s.remote_ip ?? "").toLowerCase().includes(q) ||
        String(s.local_port).includes(q) ||
        String(s.remote_port ?? "").includes(q) ||
        (s.process_name ?? "").toLowerCase().includes(q) ||
        (s.exe_path ?? "").toLowerCase().includes(q) ||
        String(s.pid ?? "").includes(q)
      );
    });
  }, [sockets, filter]);

  const interfaces = useMemo(() => {
    const set = new Set<string>();
    flows.forEach((f) => set.add(f.interface_name));
    return Array.from(set);
  }, [flows]);

  return (
    <div className="space-y-3">
      {/* Sub-tabs & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1E2B3A] bg-[#121923] p-3">
        <div className="flex items-center gap-1.5 rounded-md border border-[#1E2B3A] bg-[#0B1016] p-1">
          <button
            type="button"
            onClick={() => setSubTab("flows")}
            className={`inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-medium transition ${
              activeTab === "flows"
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/35"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Layers className="h-3.5 w-3.5" />
            Captured / Imported Flows ({flows.length})
          </button>
          <button
            type="button"
            onClick={() => setSubTab("sockets")}
            className={`inline-flex items-center gap-1.5 rounded px-3 py-1 text-xs font-medium transition ${
              activeTab === "sockets"
                ? "bg-cyan-500/20 text-cyan-200 border border-cyan-500/35"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Cpu className="h-3.5 w-3.5" />
            Live OS Sockets ({sockets.length})
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={filter.search ?? ""}
              onChange={(e) =>
                onChangeFilter({ ...filter, search: e.target.value || null })
              }
              placeholder="Search IP, port, process, SNI..."
              className="w-60 rounded border border-[#243447] bg-[#0B1016] py-1 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
            />
          </div>

          <select
            value={filter.protocol ?? ""}
            onChange={(e) =>
              onChangeFilter({ ...filter, protocol: e.target.value || null })
            }
            className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
          >
            <option value="">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="ICMP">ICMP</option>
            <option value="ICMPv6">ICMPv6</option>
          </select>

          {interfaces.length > 0 && activeTab === "flows" && (
            <select
              value={filter.interface_name ?? ""}
              onChange={(e) =>
                onChangeFilter({
                  ...filter,
                  interface_name: e.target.value || null,
                })
              }
              className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
            >
              <option value="">All Interfaces</option>
              {interfaces.map((ifc) => (
                <option key={ifc} value={ifc}>
                  {ifc}
                </option>
              ))}
            </select>
          )}

          {(filter.ip || filter.process_id || filter.search || filter.protocol || filter.interface_name) && (
            <button
              type="button"
              onClick={() => onChangeFilter({ limit: 250 })}
              className="rounded border border-[#243447] bg-[#16202C] px-2 py-1 text-xs text-slate-300 hover:text-white"
            >
              Clear Filters
            </button>
          )}
        </div>
      </div>

      {/* Table */}
      {activeTab === "flows" ? (
        <div className="overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#121923]">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E2B3A] bg-[#0F151E] text-[11px] uppercase tracking-wide text-slate-400">
                  <th className="px-3 py-2">Interface</th>
                  <th className="px-3 py-2">Process / PID</th>
                  <th className="px-3 py-2">Proto</th>
                  <th className="px-3 py-2">Source → Destination</th>
                  <th className="px-3 py-2">State / SNI</th>
                  <th className="px-3 py-2 text-right">Tx / Rx</th>
                  <th className="px-3 py-2 text-right">Pkts / Retx</th>
                  <th className="px-3 py-2 text-right">RTT</th>
                  <th className="px-3 py-2">Confidence</th>
                  <th className="px-3 py-2 text-right">Path</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
                {flows.length === 0 ? (
                  <tr>
                    <td colSpan={10} className="px-4 py-8 text-center font-sans text-slate-400">
                      No captured or imported flows match the current filter. Switch to{" "}
                      <strong>Live OS Sockets</strong> or start Npcap capture / import a PCAP.
                    </td>
                  </tr>
                ) : (
                  flows.map((flow) => {
                    const selected = flow.flow_id === selectedFlowId;
                    return (
                      <tr
                        key={flow.flow_id}
                        onClick={() => onSelectFlow(flow.flow_id)}
                        className={`cursor-pointer transition ${
                          selected
                            ? "bg-cyan-500/15"
                            : "hover:bg-[#182230]"
                        }`}
                      >
                        <td className="px-3 py-2 font-sans text-slate-300">
                          {flow.interface_name}
                        </td>
                        <td className="px-3 py-2">
                          <div className="font-sans text-slate-100">
                            {flow.process_name ?? "Unknown"}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            PID: {flow.process_id ?? "Unknown"}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-sans ${protocolBadgeClass(
                              flow.protocol,
                            )}`}
                          >
                            {flow.protocol}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-slate-200">
                          {formatEndpoint(flow.src_ip, flow.src_port)} →{" "}
                          {formatEndpoint(flow.dst_ip, flow.dst_port)}
                        </td>
                        <td className="px-3 py-2">
                          <div className="text-slate-300">
                            {formatNullable(flow.tcp_state, "N/A")}
                          </div>
                          {flow.tls_sni && (
                            <div className="text-[10px] text-emerald-300">{flow.tls_sni}</div>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right text-slate-200">
                          <div>↑ {formatBytes(flow.bytes_tx)}</div>
                          <div className="text-cyan-300">↓ {formatBytes(flow.bytes_rx)}</div>
                        </td>
                        <td className="px-3 py-2 text-right text-slate-300">
                          {flow.packet_count} /{" "}
                          <span className={flow.retransmits > 0 ? "text-amber-300" : ""}>
                            {flow.retransmits}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right text-slate-300">
                          {flow.handshake_rtt_ms !== null
                            ? `${flow.handshake_rtt_ms.toFixed(1)} ms`
                            : "N/A"}
                        </td>
                        <td className="px-3 py-2 font-sans">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                              flow.attribution_confidence,
                            )}`}
                          >
                            {flow.attribution_confidence}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-right font-sans">
                          {onTraceEndpoint && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                onTraceEndpoint(
                                  flow.dst_ip,
                                  flow.protocol === "TCP" && flow.dst_port > 0
                                    ? flow.dst_port
                                    : null,
                                  flow.flow_id,
                                );
                              }}
                              className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-medium text-cyan-200 hover:bg-cyan-500/20"
                              title={`Trace route to ${flow.dst_ip}`}
                            >
                              <Route className="h-3 w-3" />
                              Trace
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="overflow-hidden rounded-lg border border-[#1E2B3A] bg-[#121923]">
          <div className="border-b border-[#1E2B3A] bg-[#0F151E] px-3 py-2 text-[11px] text-slate-400">
            Live OS endpoint enumeration via Windows IP Helper (GetExtendedTcpTable /
            GetExtendedUdpTable). Note: IP Helper exposes active socket ownership without per-socket
            byte counters.
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E2B3A] bg-[#0F151E] text-[11px] uppercase tracking-wide text-slate-400">
                  <th className="px-3 py-2">Proto</th>
                  <th className="px-3 py-2">Process / PID</th>
                  <th className="px-3 py-2">Local Endpoint</th>
                  <th className="px-3 py-2">Remote Endpoint</th>
                  <th className="px-3 py-2">State</th>
                  <th className="px-3 py-2">Executable Path</th>
                  <th className="px-3 py-2">Confidence</th>
                  <th className="px-3 py-2 text-right">Path</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
                {filteredSockets.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-8 text-center font-sans text-slate-400">
                      No active Windows sockets match the current filter.
                    </td>
                  </tr>
                ) : (
                  filteredSockets.slice(0, 300).map((sock, idx) => (
                    <tr
                      key={`${sock.protocol}-${sock.local_ip}-${sock.local_port}-${sock.remote_ip ?? "listen"}-${sock.pid ?? "none"}-${idx}`}
                      className="hover:bg-[#182230]"
                    >
                      <td className="px-3 py-2">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-sans ${protocolBadgeClass(
                            sock.protocol,
                          )}`}
                        >
                          {sock.protocol}
                        </span>
                      </td>
                      <td className="px-3 py-2">
                        <div className="font-sans text-slate-100">
                          {sock.process_name ?? "Unknown"}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          PID: {sock.pid ?? "Unknown"}
                        </div>
                      </td>
                      <td className="px-3 py-2 text-slate-200">
                        {formatEndpoint(sock.local_ip, sock.local_port)}
                      </td>
                      <td className="px-3 py-2 text-slate-300">
                        {sock.remote_ip
                          ? formatEndpoint(sock.remote_ip, sock.remote_port)
                          : "N/A (Listening / Unbound)"}
                      </td>
                      <td className="px-3 py-2 text-slate-300">
                        {formatNullable(sock.state, "N/A")}
                      </td>
                      <td className="max-w-xs truncate px-3 py-2 text-[11px] text-slate-400">
                        {formatNullable(sock.exe_path, "N/A (protected or exited)")}
                      </td>
                      <td className="px-3 py-2 font-sans">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                            sock.confidence,
                          )}`}
                        >
                          {sock.confidence}
                        </span>
                      </td>
                      <td className="px-3 py-2 text-right font-sans">
                        {onTraceEndpoint && sock.remote_ip && sock.remote_ip !== "0.0.0.0" && sock.remote_ip !== "::" ? (
                          <button
                            type="button"
                            onClick={() =>
                              onTraceEndpoint(
                                sock.remote_ip!,
                                sock.protocol === "TCP" && (sock.remote_port ?? 0) > 0
                                  ? sock.remote_port
                                  : null,
                                null,
                              )
                            }
                            className="inline-flex items-center gap-1 rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-medium text-cyan-200 hover:bg-cyan-500/20"
                          >
                            <Route className="h-3 w-3" />
                            Trace
                          </button>
                        ) : (
                          <span className="text-[10px] text-slate-600">—</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
