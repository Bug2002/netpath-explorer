import { ArrowRight, Cpu, Globe, Lock, Route, ShieldQuestion, X } from "lucide-react";
import type { FlowEvidence } from "../types/netpath";
import {
  confidenceBadgeClass,
  formatBytes,
  formatDateTimeNs,
  formatEndpoint,
  formatNullable,
  protocolBadgeClass,
} from "../utils/format";

interface EvidenceMicroscopeDrawerProps {
  evidence: FlowEvidence | null;
  loading: boolean;
  error: string | null;
  onClose: () => void;
  onInspectPackets: (flowId: string) => void;
  onTraceTarget?: (ip: string, port: number | null, flowId: string) => void;
}

export function EvidenceMicroscopeDrawer({
  evidence,
  loading,
  error,
  onClose,
  onInspectPackets,
  onTraceTarget,
}: EvidenceMicroscopeDrawerProps) {
  if (!evidence && !loading && !error) return null;

  return (
    <aside className="fixed inset-y-0 right-0 z-40 flex w-full max-w-[540px] flex-col border-l border-[#243447] bg-[#0F151E] shadow-2xl">
      <div className="flex items-center justify-between border-b border-[#1E2B3A] px-4 py-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Evidence Microscope</h3>
          <p className="text-[11px] text-slate-400 font-mono-tabular">
            {evidence ? `Flow ${evidence.flow.flow_id}` : "Loading forensic lineage..."}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded border border-[#243447] p-1 text-slate-400 hover:text-slate-100"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 space-y-4 overflow-y-auto p-4 text-xs">
        {loading && <div className="text-slate-400">Querying SQLite lineage...</div>}
        {error && (
          <div className="rounded border border-rose-500/40 bg-rose-500/15 p-3 text-rose-200">
            {error}
          </div>
        )}

        {evidence && (
          <>
            {/* Flow Overview */}
            <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${protocolBadgeClass(
                      evidence.flow.protocol,
                    )}`}
                  >
                    {evidence.flow.protocol}
                  </span>
                  <span className="rounded border border-[#243447] bg-[#0B1016] px-2 py-0.5 text-[11px] text-slate-300">
                    {evidence.flow.interface_name}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {onTraceTarget && (
                    <button
                      type="button"
                      onClick={() =>
                        onTraceTarget(
                          evidence.flow.dst_ip,
                          evidence.flow.protocol === "TCP" && evidence.flow.dst_port > 0
                            ? evidence.flow.dst_port
                            : null,
                          evidence.flow.flow_id,
                        )
                      }
                      className="inline-flex items-center gap-1 rounded border border-emerald-500/45 bg-emerald-500/15 px-2.5 py-1 text-xs font-medium text-emerald-200 hover:bg-emerald-500/25"
                    >
                      <Route className="h-3.5 w-3.5" />
                      Trace Route
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onInspectPackets(evidence.flow.flow_id)}
                    className="inline-flex items-center gap-1 rounded border border-cyan-500/45 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-cyan-200 hover:bg-cyan-500/25"
                  >
                    Inspect Packets ({evidence.packet_count_stored})
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div className="mt-2.5 rounded bg-[#0B1016] p-2.5 font-mono-tabular text-slate-100">
                {formatEndpoint(evidence.flow.src_ip, evidence.flow.src_port)} →{" "}
                {formatEndpoint(evidence.flow.dst_ip, evidence.flow.dst_port)}
              </div>

              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 font-mono-tabular">
                <div>
                  <dt className="text-[10px] text-slate-500">Tx / Rx Bytes</dt>
                  <dd className="text-slate-200">
                    {formatBytes(evidence.flow.bytes_tx)} / {formatBytes(evidence.flow.bytes_rx)}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] text-slate-500">Packets / Retransmits</dt>
                  <dd className="text-slate-200">
                    {evidence.flow.packet_count} / {evidence.flow.retransmits}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] text-slate-500">Handshake RTT</dt>
                  <dd className="text-slate-200">
                    {evidence.flow.handshake_rtt_ms !== null
                      ? `${evidence.flow.handshake_rtt_ms.toFixed(2)} ms`
                      : "N/A (no data)"}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] text-slate-500">TCP State</dt>
                  <dd className="text-slate-200">
                    {formatNullable(evidence.flow.tcp_state, "N/A (no data)")}
                  </dd>
                </div>
                <div className="col-span-2">
                  <dt className="text-[10px] text-slate-500">Observed Window</dt>
                  <dd className="text-slate-300">
                    {formatDateTimeNs(evidence.flow.start_ns)} →{" "}
                    {formatDateTimeNs(evidence.flow.end_ns)}
                  </dd>
                </div>
              </dl>
            </section>

            {/* Process Attribution */}
            <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-semibold text-slate-100">
                  <Cpu className="h-3.5 w-3.5 text-cyan-300" />
                  Process Attribution &amp; Lineage
                </div>
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                    evidence.flow.attribution_confidence,
                  )}`}
                >
                  {evidence.flow.attribution_confidence}
                </span>
              </div>

              <dl className="space-y-1.5 font-mono-tabular">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Process / PID</dt>
                  <dd className="text-right text-slate-200">
                    {evidence.flow.process_name ?? "Unknown"} (PID:{" "}
                    {evidence.flow.process_id ?? "Unknown"})
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Attribution Source</dt>
                  <dd className="text-right text-slate-200">
                    {formatNullable(evidence.flow.attribution_source, "N/A (no data)")}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Executable Path</dt>
                  <dd className="break-all text-right text-slate-200">
                    {formatNullable(evidence.process?.exe_path, "N/A (no data)")}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">User</dt>
                  <dd className="text-right text-slate-200">
                    {formatNullable(evidence.process?.username, "N/A (no data)")}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Parent Process</dt>
                  <dd className="text-right text-slate-200">
                    {evidence.parent_process
                      ? `${evidence.parent_process.name ?? "Unknown"} (PID: ${evidence.parent_process.pid})`
                      : evidence.process?.parent_pid !== null &&
                          evidence.process?.parent_pid !== undefined
                        ? `PID ${evidence.process.parent_pid} (exe N/A)`
                        : "N/A (no data)"}
                  </dd>
                </div>
              </dl>
            </section>

            {/* DNS Lineage */}
            <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
              <div className="mb-2 flex items-center justify-between">
                <div className="flex items-center gap-1.5 font-semibold text-slate-100">
                  <Globe className="h-3.5 w-3.5 text-teal-300" />
                  DNS Resolution Lineage ({evidence.dns_events.length})
                </div>
                {evidence.flow.dns_confidence && (
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[10px] ${confidenceBadgeClass(
                      evidence.flow.dns_confidence,
                    )}`}
                  >
                    {evidence.flow.dns_confidence}
                  </span>
                )}
              </div>
              {evidence.dns_events.length === 0 ? (
                <div className="text-slate-400">
                  N/A (no data — no matching DNS resolution observed prior to this flow)
                </div>
              ) : (
                <div className="space-y-2">
                  {evidence.dns_events.map((dns) => (
                    <div
                      key={dns.dns_id}
                      className="rounded border border-[#1E2B3A] bg-[#0B1016] p-2 font-mono-tabular"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-teal-300">
                          {dns.query_type} {dns.query_name}
                        </span>
                        <span className="text-slate-400">
                          {dns.latency_ms !== null ? `${dns.latency_ms.toFixed(2)} ms` : "RTT N/A"}
                        </span>
                      </div>
                      <div className="mt-1 text-slate-300">
                        Answers: {dns.answers.length > 0 ? dns.answers.join(", ") : "None"} (rcode:{" "}
                        {dns.rcode ?? "N/A"})
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* TLS & HTTP */}
            <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-3.5">
              <div className="mb-2 flex items-center gap-1.5 font-semibold text-slate-100">
                <Lock className="h-3.5 w-3.5 text-emerald-300" />
                TLS Handshake &amp; HTTP Metadata
              </div>
              {evidence.tls_sessions.length === 0 && evidence.http_requests.length === 0 ? (
                <div className="text-slate-400">N/A (no TLS or HTTP metadata extracted)</div>
              ) : (
                <div className="space-y-2 font-mono-tabular">
                  {evidence.tls_sessions.map((tls) => (
                    <div
                      key={tls.tls_id}
                      className="rounded border border-[#1E2B3A] bg-[#0B1016] p-2"
                    >
                      <div className="text-emerald-300">
                        TLS SNI: {formatNullable(tls.sni, "N/A (no data)")}
                      </div>
                      <div className="mt-1 text-slate-300">
                        Version: {formatNullable(tls.tls_version, "Unknown")} | Cipher:{" "}
                        {formatNullable(tls.cipher_suite, "Unknown")} | ALPN:{" "}
                        {formatNullable(tls.alpn, "N/A")}
                      </div>
                      <div className="mt-0.5 text-slate-400">
                        Handshake RTT:{" "}
                        {tls.handshake_ms !== null
                          ? `${tls.handshake_ms.toFixed(2)} ms`
                          : "N/A (no data)"}
                      </div>
                    </div>
                  ))}
                  {evidence.http_requests.map((http) => (
                    <div
                      key={http.http_id}
                      className="rounded border border-[#1E2B3A] bg-[#0B1016] p-2"
                    >
                      <div className="text-amber-300">
                        {http.method} {http.host ?? "Host N/A"}{" "}
                        {http.status_code !== null ? `[${http.status_code}]` : ""}
                      </div>
                      <div className="mt-1 text-slate-400">
                        Path:{" "}
                        {http.path ?? "[Redacted by MetadataFirst privacy mode]"}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* Missing Evidence Transparency */}
            <section className="rounded-lg border border-amber-500/25 bg-amber-500/5 p-3.5">
              <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-amber-200">
                <ShieldQuestion className="h-3.5 w-3.5 text-amber-300" />
                Unobserved / Missing Evidence Notes
              </div>
              {evidence.missing_evidence_notes.length === 0 ? (
                <div className="text-emerald-300">All Stage 1 evidence fields observed.</div>
              ) : (
                <ul className="list-disc space-y-1 pl-4 text-amber-100/85">
                  {evidence.missing_evidence_notes.map((note, idx) => (
                    <li key={idx}>{note}</li>
                  ))}
                </ul>
              )}
            </section>
          </>
        )}
      </div>
    </aside>
  );
}
