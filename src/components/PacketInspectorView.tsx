import { useEffect, useState } from "react";
import { AlertTriangle, ChevronDown, ChevronRight, Search, Terminal, X } from "lucide-react";
import { netpathApi } from "../api/tauri";
import type { PacketDetail, PacketFilter, PacketRecord } from "../types/netpath";
import {
  confidenceBadgeClass,
  directionLabel,
  formatEndpoint,
  formatTimestampNs,
  protocolBadgeClass,
} from "../utils/format";

interface PacketInspectorViewProps {
  packets: PacketRecord[];
  filter: PacketFilter;
  onChangeFilter: (next: PacketFilter) => void;
}

function HexDump({
  bytes,
  highlightRange,
}: {
  bytes: number[];
  highlightRange: [number, number] | null;
}) {
  const rows: { offset: number; slice: number[] }[] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push({ offset: i, slice: bytes.slice(i, i + 16) });
  }

  return (
    <div className="overflow-x-auto rounded border border-[#1E2B3A] bg-[#0B1016] p-3 font-mono-tabular text-[11px] leading-5">
      {rows.map((row) => (
        <div key={row.offset} className="flex gap-3 whitespace-pre">
          <span className="select-none text-slate-500">
            {row.offset.toString(16).padStart(4, "0")}
          </span>
          <div className="flex gap-1">
            {Array.from({ length: 16 }).map((_, col) => {
              const abs = row.offset + col;
              if (col >= row.slice.length) {
                return (
                  <span key={col} className="w-[18px] text-transparent">
                    00
                  </span>
                );
              }
              const val = row.slice[col];
              const inRange =
                highlightRange !== null &&
                abs >= highlightRange[0] &&
                abs < highlightRange[1];
              return (
                <span
                  key={col}
                  className={`w-[18px] text-center ${
                    col === 8 ? "ml-1.5" : ""
                  } ${
                    inRange
                      ? "rounded bg-cyan-500/30 text-cyan-200 font-semibold"
                      : "text-slate-300"
                  }`}
                >
                  {val.toString(16).padStart(2, "0")}
                </span>
              );
            })}
          </div>
          <div className="border-l border-[#1E2B3A] pl-2.5 text-slate-400">
            {row.slice.map((b, col) => {
              const abs = row.offset + col;
              const ch = b >= 32 && b <= 126 ? String.fromCharCode(b) : ".";
              const inRange =
                highlightRange !== null &&
                abs >= highlightRange[0] &&
                abs < highlightRange[1];
              return (
                <span
                  key={col}
                  className={inRange ? "bg-cyan-500/25 text-cyan-200" : undefined}
                >
                  {ch}
                </span>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}

export function PacketInspectorView({
  packets,
  filter,
  onChangeFilter,
}: PacketInspectorViewProps) {
  const [selectedPacketId, setSelectedPacketId] = useState<string | null>(null);
  const [detail, setDetail] = useState<PacketDetail | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [expandedLayers, setExpandedLayers] = useState<Record<number, boolean>>({
    0: true,
    1: true,
    2: true,
    3: true,
  });
  const [highlightRange, setHighlightRange] = useState<[number, number] | null>(null);
  const [tsharkJson, setTsharkJson] = useState<unknown | null>(null);
  const [tsharkError, setTsharkError] = useState<string | null>(null);
  const [tsharkLoading, setTsharkLoading] = useState(false);

  useEffect(() => {
    if (!selectedPacketId && packets.length > 0) {
      setSelectedPacketId(packets[0].packet_id);
    } else if (
      selectedPacketId &&
      packets.length > 0 &&
      !packets.some((p) => p.packet_id === selectedPacketId)
    ) {
      setSelectedPacketId(packets[0].packet_id);
    }
  }, [packets, selectedPacketId]);

  useEffect(() => {
    if (!selectedPacketId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setDetailError(null);
    setHighlightRange(null);
    setTsharkJson(null);
    setTsharkError(null);

    netpathApi
      .getPacketDetail(selectedPacketId)
      .then((res) => {
        if (!cancelled) setDetail(res);
      })
      .catch((err) => {
        if (!cancelled) setDetailError(String(err));
      });
    return () => {
      cancelled = true;
    };
  }, [selectedPacketId]);

  const handleDeepDecode = async () => {
    if (!selectedPacketId) return;
    setTsharkLoading(true);
    setTsharkError(null);
    try {
      const json = await netpathApi.deepDecodePacketTshark(selectedPacketId);
      setTsharkJson(json);
    } catch (err) {
      setTsharkError(String(err));
    } finally {
      setTsharkLoading(false);
    }
  };

  const toggleLayer = (idx: number) => {
    setExpandedLayers((prev) => ({ ...prev, [idx]: !prev[idx] }));
  };

  return (
    <div className="space-y-3">
      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#1E2B3A] bg-[#121923] p-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute top-1.5 left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              type="text"
              value={filter.search ?? ""}
              onChange={(e) =>
                onChangeFilter({ ...filter, search: e.target.value || null, offset: 0 })
              }
              placeholder="Filter summary, IP, port, protocol..."
              className="w-64 rounded border border-[#243447] bg-[#0B1016] py-1 pr-2.5 pl-8 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
            />
          </div>

          <select
            value={filter.protocol ?? ""}
            onChange={(e) =>
              onChangeFilter({ ...filter, protocol: e.target.value || null, offset: 0 })
            }
            className="rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
          >
            <option value="">All Protocols</option>
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="DNS">DNS</option>
            <option value="TLS">TLS</option>
            <option value="HTTP">HTTP</option>
            <option value="ICMP">ICMP</option>
            <option value="ARP">ARP</option>
          </select>

          {filter.flow_id && (
            <span className="inline-flex items-center gap-1 rounded border border-cyan-500/40 bg-cyan-500/15 px-2 py-0.5 text-cyan-200 font-mono-tabular">
              Flow: {filter.flow_id.slice(0, 8)}
              <button
                type="button"
                onClick={() => onChangeFilter({ ...filter, flow_id: null, offset: 0 })}
                className="hover:text-white"
              >
                <X className="h-3 w-3" />
              </button>
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 text-slate-400 font-mono-tabular">
          <span>Showing {packets.length} frames</span>
          {(filter.offset ?? 0) > 0 && (
            <button
              type="button"
              onClick={() =>
                onChangeFilter({
                  ...filter,
                  offset: Math.max(0, (filter.offset ?? 0) - (filter.limit ?? 200)),
                })
              }
              className="rounded border border-[#243447] bg-[#16202C] px-2 py-0.5 text-xs text-slate-200"
            >
              Prev
            </button>
          )}
          {packets.length >= (filter.limit ?? 200) && (
            <button
              type="button"
              onClick={() =>
                onChangeFilter({
                  ...filter,
                  offset: (filter.offset ?? 0) + (filter.limit ?? 200),
                })
              }
              className="rounded border border-[#243447] bg-[#16202C] px-2 py-0.5 text-xs text-slate-200"
            >
              Next
            </button>
          )}
        </div>
      </div>

      {/* Frame List Table */}
      <div className="max-h-[300px] overflow-auto rounded-lg border border-[#1E2B3A] bg-[#121923]">
        <table className="w-full border-collapse text-left text-xs">
          <thead className="sticky top-0 z-10 bg-[#0F151E]">
            <tr className="border-b border-[#1E2B3A] text-[11px] uppercase tracking-wide text-slate-400">
              <th className="px-2.5 py-2">#</th>
              <th className="px-2.5 py-2">Time</th>
              <th className="px-2.5 py-2">Interface</th>
              <th className="px-2.5 py-2">Dir</th>
              <th className="px-2.5 py-2">Source → Destination</th>
              <th className="px-2.5 py-2">Proto</th>
              <th className="px-2.5 py-2 text-right">Orig / Disk</th>
              <th className="px-2.5 py-2">Summary</th>
              <th className="px-2.5 py-2">Conf</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular">
            {packets.length === 0 ? (
              <tr>
                <td colSpan={9} className="px-4 py-8 text-center font-sans text-slate-400">
                  No captured or imported packets match the current filter.
                </td>
              </tr>
            ) : (
              packets.map((pkt) => {
                const selected = pkt.packet_id === selectedPacketId;
                const proto = pkt.app_protocol ?? pkt.l4_protocol;
                return (
                  <tr
                    key={pkt.packet_id}
                    onClick={() => setSelectedPacketId(pkt.packet_id)}
                    className={`cursor-pointer transition ${
                      selected ? "bg-cyan-500/15" : "hover:bg-[#182230]"
                    }`}
                  >
                    <td className="px-2.5 py-1.5 text-slate-400">{pkt.pcap_packet_index}</td>
                    <td className="px-2.5 py-1.5 text-slate-300">
                      {formatTimestampNs(pkt.timestamp_ns)}
                    </td>
                    <td className="px-2.5 py-1.5 font-sans text-slate-300">
                      {pkt.interface_name}
                    </td>
                    <td className="px-2.5 py-1.5 text-slate-400">
                      {directionLabel(pkt.direction)}
                    </td>
                    <td className="px-2.5 py-1.5 text-slate-200">
                      {pkt.src_ip
                        ? `${formatEndpoint(pkt.src_ip, pkt.src_port)} → ${formatEndpoint(
                            pkt.dst_ip,
                            pkt.dst_port,
                          )}`
                        : `${pkt.src_mac ?? "Unknown"} → ${pkt.dst_mac ?? "Unknown"}`}
                    </td>
                    <td className="px-2.5 py-1.5 font-sans">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] ${protocolBadgeClass(
                          proto,
                        )}`}
                      >
                        {proto}
                      </span>
                    </td>
                    <td className="px-2.5 py-1.5 text-right text-slate-300">
                      {pkt.orig_len} / {pkt.raw_evicted ? "evicted" : pkt.stored_len}
                    </td>
                    <td className="max-w-md truncate px-2.5 py-1.5 font-sans text-slate-300">
                      {pkt.summary}
                    </td>
                    <td className="px-2.5 py-1.5 font-sans">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                          pkt.confidence,
                        )}`}
                      >
                        {pkt.confidence}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      {/* Bottom Split: Dissection Tree + Hex Inspector */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {/* Layer Tree + TShark */}
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5 text-xs">
          <div className="mb-2.5 flex items-center justify-between gap-2">
            <h3 className="font-semibold text-slate-100">Decoded Protocol Layers</h3>
            <button
              type="button"
              onClick={handleDeepDecode}
              disabled={!selectedPacketId || tsharkLoading}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-40"
            >
              <Terminal className="h-3.5 w-3.5" />
              {tsharkLoading ? "Decoding..." : "Deep Decode (TShark)"}
            </button>
          </div>

          {detailError && (
            <div className="mb-2 rounded border border-rose-500/40 bg-rose-500/15 p-2 text-rose-200">
              {detailError}
            </div>
          )}

          {!detail ? (
            <div className="py-6 text-center text-slate-400">
              Select a packet frame above to inspect protocol layers.
            </div>
          ) : (
            <div className="space-y-1.5">
              {detail.layers.layers.map((layer, idx) => {
                const open = !!expandedLayers[idx];
                return (
                  <div
                    key={`${layer.layer_name}-${idx}`}
                    className="rounded border border-[#1E2B3A] bg-[#0B1016]"
                  >
                    <button
                      type="button"
                      onClick={() => {
                        toggleLayer(idx);
                        setHighlightRange(layer.byte_range);
                      }}
                      className="flex w-full items-center justify-between gap-2 px-2.5 py-1.5 text-left hover:bg-[#16202C]"
                    >
                      <div className="flex items-center gap-1.5">
                        {open ? (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                        )}
                        <span className="font-semibold text-cyan-300">{layer.layer_name}</span>
                        <span className="text-slate-400">— {layer.summary}</span>
                      </div>
                      {layer.byte_range && (
                        <span className="text-[10px] text-slate-500 font-mono-tabular">
                          [{layer.byte_range[0]}..{layer.byte_range[1]}]
                        </span>
                      )}
                    </button>
                    {open && layer.fields.length > 0 && (
                      <div className="border-t border-[#1E2B3A] px-6 py-1.5 font-mono-tabular text-[11px]">
                        {layer.fields.map((f, fIdx) => (
                          <div key={fIdx} className="flex justify-between gap-3 py-0.5">
                            <span className="text-slate-500">{f.name}</span>
                            <span className="break-all text-right text-slate-200">{f.value}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}

              {tsharkError && (
                <div className="mt-2 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-200">
                  TShark: {tsharkError}
                </div>
              )}

              {tsharkJson !== null && (
                <div className="mt-2 rounded border border-cyan-500/35 bg-[#0B1016] p-2.5">
                  <div className="mb-1 text-[11px] font-semibold text-cyan-300">
                    On-Demand TShark CLI Decode (source: tshark_cli)
                  </div>
                  <pre className="max-h-56 overflow-auto text-[11px] text-slate-300 font-mono-tabular">
                    {JSON.stringify(tsharkJson, null, 2)}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Raw Hex / ASCII Inspector */}
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5 text-xs">
          <div className="mb-2.5 flex items-center justify-between">
            <h3 className="font-semibold text-slate-100">Raw Bytes (Hex / ASCII)</h3>
            {detail && (
              <span className="text-[11px] text-slate-400 font-mono-tabular">
                Frame #{detail.packet.pcap_packet_index} • Source: {detail.packet.source}
              </span>
            )}
          </div>

          {!detail ? (
            <div className="py-6 text-center text-slate-400">
              Select a packet frame above to view stored bytes.
            </div>
          ) : detail.raw_bytes.status === "evicted" ? (
            <div className="flex items-center gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-3 text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-amber-300" />
              Raw bytes evicted by ring buffer retention
            </div>
          ) : detail.raw_bytes.status === "source_missing_or_modified" ? (
            <div className="flex items-center gap-2 rounded border border-rose-500/40 bg-rose-500/15 p-3 text-rose-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-rose-300" />
              Source PCAP missing or modified
            </div>
          ) : (
            <div className="space-y-2.5">
              {detail.raw_bytes.truncated_by_privacy && (
                <div className="flex items-center gap-2 rounded border border-cyan-500/35 bg-cyan-500/10 px-3 py-2 text-[11px] text-cyan-200">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-cyan-300" />
                  L7 payload omitted on disk by Strict Metadata-First privacy mode (stored{" "}
                  {detail.raw_bytes.stored_len} / {detail.raw_bytes.orig_len} bytes)
                </div>
              )}
              <HexDump bytes={detail.raw_bytes.bytes} highlightRange={highlightRange} />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
