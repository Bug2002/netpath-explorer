import { useEffect, useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { Database, FolderOpen, Globe, RefreshCw, Save, Shield, Trash2 } from "lucide-react";
import { netpathApi } from "../api/tauri";
import type {
  AdapterCaptureConfig,
  AdapterInfo,
  AppSettings,
  AuditLogEntry,
  PrivacyMode,
  StorageHealthReport,
} from "../types/netpath";
import { formatDateTimeNs, linkTypeLabel } from "../utils/format";

interface SettingsAuditViewProps {
  settings: AppSettings | null;
  adapters: AdapterInfo[];
  auditLogs: AuditLogEntry[];
  isCaptureActive: boolean;
  onRefreshAdapters: () => void;
  onSaveSettings: (next: AppSettings) => Promise<void>;
  onResetSessionData: () => Promise<void>;
}

export function SettingsAuditView({
  settings,
  adapters,
  auditLogs,
  isCaptureActive,
  onRefreshAdapters,
  onSaveSettings,
  onResetSessionData,
}: SettingsAuditViewProps) {
  const [draft, setDraft] = useState<AppSettings | null>(settings);
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [auditSearch, setAuditSearch] = useState("");
  const [dbHealth, setDbHealth] = useState<StorageHealthReport | null>(null);
  const [checkingDb, setCheckingDb] = useState(false);
  const [optimizingDb, setOptimizingDb] = useState(false);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const filteredAudits = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return auditLogs;
    return auditLogs.filter(
      (a) =>
        a.action.toLowerCase().includes(q) ||
        a.os_user.toLowerCase().includes(q) ||
        JSON.stringify(a.details_json).toLowerCase().includes(q),
    );
  }, [auditLogs, auditSearch]);

  if (!draft) {
    return <div className="text-xs text-slate-400">Loading settings...</div>;
  }

  const toggleAdapter = (adapter: AdapterInfo) => {
    if (!adapter.supported) return;
    const exists = draft.selected_adapters.some((a) => a.id === adapter.id);
    const selected_adapters: AdapterCaptureConfig[] = exists
      ? draft.selected_adapters.filter((a) => a.id !== adapter.id)
      : [
          ...draft.selected_adapters,
          {
            id: adapter.id,
            name: adapter.name,
            link_type: adapter.link_type,
            bpf_filter: null,
            promiscuous: !adapter.is_loopback,
          },
        ];
    setDraft({ ...draft, selected_adapters });
  };

  const updateAdapterConfig = (
    id: string,
    patch: Partial<Pick<AdapterCaptureConfig, "bpf_filter" | "promiscuous">>,
  ) => {
    setDraft({
      ...draft,
      selected_adapters: draft.selected_adapters.map((a) =>
        a.id === id ? { ...a, ...patch } : a,
      ),
    });
  };

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);
    setSaveMessage(null);
    try {
      await onSaveSettings(draft);
      setSaveMessage("Settings saved and recorded to audit log.");
    } catch (err) {
      setSaveError(String(err));
    } finally {
      setSaving(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    setSaveError(null);
    try {
      await onResetSessionData();
      setConfirmReset(false);
      setSaveMessage("Cleared SQLite session data and PCAPNG ring buffer.");
    } catch (err) {
      setSaveError(String(err));
    } finally {
      setResetting(false);
    }
  };

  const segmentMb = Math.max(1, Math.round(draft.pcap_segment_max_bytes / (1024 * 1024)));

  return (
    <div className="space-y-4">
      {saveMessage && (
        <div className="rounded border border-emerald-500/35 bg-emerald-500/15 px-3 py-2 text-xs text-emerald-200">
          {saveMessage}
        </div>
      )}
      {saveError && (
        <div className="rounded border border-rose-500/40 bg-rose-500/15 px-3 py-2 text-xs text-rose-200">
          {saveError}
        </div>
      )}

      {/* Multi-Adapter Selector */}
      <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Npcap Capture Adapters (Multi-Adapter Simultaneous)
            </h2>
            <p className="text-slate-400">
              Select physical, loopback, or virtual VPN adapters to monitor simultaneously via
              multi-IDB PCAPNG capture.
            </p>
          </div>
          <button
            type="button"
            onClick={onRefreshAdapters}
            className="inline-flex items-center gap-1.5 rounded border border-[#243447] bg-[#16202C] px-2.5 py-1 text-xs text-slate-200 hover:border-cyan-500/45"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Adapters
          </button>
        </div>

        <div className="space-y-1.5">
          {adapters.length === 0 ? (
            <div className="rounded border border-[#1E2B3A] bg-[#0B1016] p-3 text-slate-400">
              No Npcap adapters discovered. Verify Npcap service is running.
            </div>
          ) : (
            adapters.map((adapter) => {
              const cfg = draft.selected_adapters.find((a) => a.id === adapter.id);
              const checked = !!cfg;
              return (
                <div
                  key={adapter.id}
                  className={`flex flex-wrap items-center justify-between gap-3 rounded border px-3 py-2 ${
                    checked
                      ? "border-cyan-500/45 bg-cyan-500/10"
                      : "border-[#1E2B3A] bg-[#0B1016]"
                  }`}
                >
                  <label className="flex min-w-[260px] flex-1 cursor-pointer items-start gap-2.5">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!adapter.supported}
                      onChange={() => toggleAdapter(adapter)}
                      className="mt-0.5 accent-cyan-400"
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-100">{adapter.name}</span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] ${
                            adapter.is_up
                              ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                              : "border-slate-600/50 bg-slate-800 text-slate-400"
                          }`}
                        >
                          {adapter.is_up ? "Up" : "Down"}
                        </span>
                        <span className="rounded border border-[#243447] bg-[#121923] px-1.5 py-0.5 text-[10px] text-slate-300">
                          {linkTypeLabel(adapter.link_type)}
                        </span>
                      </div>
                      <div className="mt-0.5 truncate text-[11px] text-slate-500 font-mono-tabular">
                        {adapter.id}
                        {adapter.mac_address ? ` • MAC ${adapter.mac_address}` : ""}
                        {adapter.ip_addresses.length > 0
                          ? ` • ${adapter.ip_addresses.join(", ")}`
                          : ""}
                      </div>
                    </div>
                  </label>

                  {checked && cfg && (
                    <div className="flex items-center gap-3">
                      <label className="inline-flex items-center gap-1.5 text-slate-300">
                        <input
                          type="checkbox"
                          checked={cfg.promiscuous}
                          onChange={(e) =>
                            updateAdapterConfig(adapter.id, { promiscuous: e.target.checked })
                          }
                          className="accent-cyan-400"
                        />
                        Promiscuous
                      </label>
                      <input
                        type="text"
                        value={cfg.bpf_filter ?? ""}
                        onChange={(e) =>
                          updateAdapterConfig(adapter.id, {
                            bpf_filter: e.target.value || null,
                          })
                        }
                        placeholder="Adapter BPF (optional)"
                        className="w-44 rounded border border-[#243447] bg-[#0B1016] px-2 py-1 text-[11px] text-slate-200 font-mono-tabular placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                      />
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>

      {/* Privacy & Retention */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs space-y-3">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Shield className="h-4 w-4 text-cyan-300" />
            Privacy &amp; Capture Policy
          </div>

          <div className="space-y-2">
            {(
              [
                {
                  value: "metadata_first" as PrivacyMode,
                  title: "Strict Metadata-First (Default)",
                  desc: "Dissects DNS & TLS 1.3 ClientHello SNI in RAM; truncates PCAPNG disk bytes at L4 headers and redacts HTTP paths in SQLite.",
                },
                {
                  value: "full_payload" as PrivacyMode,
                  title: "Full Payload & URLs (Opt-In)",
                  desc: "Retains full captured frames in the bounded PCAPNG ring buffer and persists cleartext HTTP paths in SQLite.",
                },
              ] as const
            ).map((opt) => (
              <label
                key={opt.value}
                className={`block cursor-pointer rounded border p-2.5 ${
                  draft.privacy_mode === opt.value
                    ? "border-cyan-500/50 bg-cyan-500/10"
                    : "border-[#1E2B3A] bg-[#0B1016]"
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-slate-100">
                  <input
                    type="radio"
                    name="privacy_mode"
                    checked={draft.privacy_mode === opt.value}
                    onChange={() => setDraft({ ...draft, privacy_mode: opt.value })}
                    className="accent-cyan-400"
                  />
                  {opt.title}
                </div>
                <p className="mt-1 pl-5 text-slate-400">{opt.desc}</p>
              </label>
            ))}
          </div>

          <label className="block">
            <span className="text-slate-400">Global BPF Filter (fallback when adapter filter is empty)</span>
            <input
              type="text"
              value={draft.global_bpf_filter ?? ""}
              onChange={(e) =>
                setDraft({ ...draft, global_bpf_filter: e.target.value || null })
              }
              placeholder="e.g. tcp or udp port 53"
              className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
          </label>

          <label className="block">
            <span className="text-slate-400">TShark Path Override (optional)</span>
            <input
              type="text"
              value={draft.tshark_path_override ?? ""}
              onChange={(e) =>
                setDraft({ ...draft, tshark_path_override: e.target.value || null })
              }
              placeholder="Auto-detect C:\Program Files\Wireshark\tshark.exe or PATH"
              className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
          </label>

          <div className="border-t border-[#1E2B3A] pt-3 space-y-2.5">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <Globe className="h-3.5 w-3.5 text-teal-300" />
              Stage 2 Path &amp; GeoIP Enrichment Policy
            </div>

            <div>
              <span className="text-slate-400">
                Local MaxMind MMDB Directory (GeoLite2-City.mmdb / GeoLite2-ASN.mmdb)
              </span>
              <div className="mt-1 flex gap-2">
                <input
                  type="text"
                  value={draft.geoip_dir ?? ""}
                  onChange={(e) => setDraft({ ...draft, geoip_dir: e.target.value || null })}
                  placeholder="Optional local directory for offline IP geolocation/ASN"
                  className="flex-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={async () => {
                    const dir = await open({ directory: true, multiple: false });
                    if (typeof dir === "string" && dir.trim()) {
                      setDraft({ ...draft, geoip_dir: dir });
                    }
                  }}
                  className="inline-flex items-center gap-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-200 hover:bg-[#16202C]"
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  Browse
                </button>
              </div>
            </div>

            <label className="flex cursor-pointer items-start gap-2.5 rounded border border-[#1E2B3A] bg-[#0B1016] p-2.5">
              <input
                type="checkbox"
                checked={draft.online_enrichment_opt_in}
                onChange={(e) =>
                  setDraft({ ...draft, online_enrichment_opt_in: e.target.checked })
                }
                className="mt-0.5 accent-emerald-400"
              />
              <div>
                <div className="font-semibold text-slate-100">
                  Enable External Online Lookups (RDAP / RIPEstat / RIPE Atlas)
                </div>
                <p className="mt-0.5 text-slate-400">
                  Off by default. Executes strictly on explicit click for public routable IPs only
                  (private, loopback, link-local, and CGNAT IPs remain blocked).
                </p>
              </div>
            </label>

            <label className="block">
              <span className="text-slate-400">RIPE Atlas API Key (optional)</span>
              <input
                type="password"
                value={draft.ripe_atlas_api_key ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, ripe_atlas_api_key: e.target.value || null })
                }
                placeholder="Optional key for private/authenticated RIPE Atlas queries"
                className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
              />
            </label>

            <div className="grid grid-cols-2 gap-3">
              <label className="block">
                <span className="text-slate-400">Traceroute Max Hops (1–64)</span>
                <input
                  type="number"
                  min={1}
                  max={64}
                  value={draft.traceroute_max_hops}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      traceroute_max_hops: Math.max(
                        1,
                        Math.min(64, Number(e.target.value) || 30),
                      ),
                    })
                  }
                  className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
                />
              </label>
              <label className="block">
                <span className="text-slate-400">Probe Timeout (ms)</span>
                <input
                  type="number"
                  min={100}
                  max={10000}
                  step={100}
                  value={draft.traceroute_timeout_ms}
                  onChange={(e) =>
                    setDraft({
                      ...draft,
                      traceroute_timeout_ms: Math.max(
                        100,
                        Math.min(10000, Number(e.target.value) || 1500),
                      ),
                    })
                  }
                  className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
                />
              </label>
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs space-y-3">
          <h3 className="text-sm font-semibold text-slate-100">
            Ring Buffer &amp; SQLite Retention
          </h3>

          <div className="grid grid-cols-2 gap-3">
            <label className="block">
              <span className="text-slate-400">PCAPNG Segment Size (MB)</span>
              <input
                type="number"
                min={1}
                value={segmentMb}
                onChange={(e) => {
                  const mb = Math.max(1, Number(e.target.value) || 1);
                  setDraft({ ...draft, pcap_segment_max_bytes: mb * 1024 * 1024 });
                }}
                className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
              />
            </label>

            <label className="block">
              <span className="text-slate-400">Max Retained Segments</span>
              <input
                type="number"
                min={1}
                value={draft.pcap_max_segments}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    pcap_max_segments: Math.max(1, Number(e.target.value) || 1),
                  })
                }
                className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
              />
            </label>

            <label className="block">
              <span className="text-slate-400">Max SQLite Packet Rows</span>
              <input
                type="number"
                min={100}
                step={1000}
                value={draft.max_packet_rows}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    max_packet_rows: Math.max(1, Number(e.target.value) || 1),
                  })
                }
                className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
              />
            </label>

            <label className="block">
              <span className="text-slate-400">In-RAM Dissection Snaplen</span>
              <input
                type="number"
                min={128}
                step={512}
                value={draft.in_ram_snaplen}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    in_ram_snaplen: Math.max(128, Number(e.target.value) || 16384),
                  })
                }
                className="mt-1 w-full rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 text-slate-100 font-mono-tabular focus:border-cyan-500/60 focus:outline-none"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
            <button
              type="button"
              onClick={handleSave}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded border border-cyan-500/45 bg-cyan-500/20 px-3.5 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/30 disabled:opacity-50"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? "Saving..." : "Save Settings"}
            </button>

            {!confirmReset ? (
              <button
                type="button"
                onClick={() => setConfirmReset(true)}
                disabled={isCaptureActive}
                title={
                  isCaptureActive
                    ? "Stop active capture before resetting session data"
                    : "Delete captured flows, packets, and PCAPNG segments"
                }
                className="inline-flex items-center gap-1.5 rounded border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 font-medium text-rose-200 hover:bg-rose-500/25 disabled:opacity-40"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Reset Session Data
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleReset}
                  disabled={resetting}
                  className="rounded border border-rose-500 bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-500"
                >
                  {resetting ? "Clearing..." : "Confirm Wipe"}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmReset(false)}
                  className="rounded border border-[#243447] bg-[#16202C] px-2.5 py-1.5 text-slate-300"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Optional External IDS Binaries (Suricata / Zeek) */}
      <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs space-y-3">
        <div>
          <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
            <Shield className="h-4 w-4 text-amber-300" />
            Optional External IDS Paths (Suricata / Zeek)
          </h3>
          <p className="text-slate-400">
            Native Rust detectors run unprivileged without extra installs. Configure local Suricata or Zeek paths only if installed on this machine.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <label className="block">
            <span className="text-slate-400">Suricata Executable Override</span>
            <div className="mt-1 flex gap-1.5">
              <input
                type="text"
                value={draft.suricata_path_override ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, suricata_path_override: e.target.value || null })
                }
                placeholder="Auto-detect PATH / Program Files"
                className="min-w-0 flex-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  void open({ multiple: false, title: "Select suricata.exe" }).then((sel) => {
                    if (typeof sel === "string") {
                      setDraft({ ...draft, suricata_path_override: sel });
                    }
                  });
                }}
                className="rounded border border-[#243447] bg-[#0B1016] px-2 text-slate-300 hover:bg-[#16202C]"
                title="Browse suricata.exe"
              >
                <FolderOpen className="h-3.5 w-3.5" />
              </button>
            </div>
          </label>

          <label className="block">
            <span className="text-slate-400">Suricata Rules Path (Optional)</span>
            <div className="mt-1 flex gap-1.5">
              <input
                type="text"
                value={draft.suricata_rules_path ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, suricata_rules_path: e.target.value || null })
                }
                placeholder="e.g. C:\Suricata\rules\emerging-all.rules"
                className="min-w-0 flex-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  void open({ multiple: false, title: "Select Suricata rules file" }).then((sel) => {
                    if (typeof sel === "string") {
                      setDraft({ ...draft, suricata_rules_path: sel });
                    }
                  });
                }}
                className="rounded border border-[#243447] bg-[#0B1016] px-2 text-slate-300 hover:bg-[#16202C]"
                title="Browse rules file"
              >
                <FolderOpen className="h-3.5 w-3.5" />
              </button>
            </div>
          </label>

          <label className="block">
            <span className="text-slate-400">Zeek Executable Override</span>
            <div className="mt-1 flex gap-1.5">
              <input
                type="text"
                value={draft.zeek_path_override ?? ""}
                onChange={(e) =>
                  setDraft({ ...draft, zeek_path_override: e.target.value || null })
                }
                placeholder="Auto-detect PATH / Program Files"
                className="min-w-0 flex-1 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1.5 font-mono-tabular text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => {
                  void open({ multiple: false, title: "Select zeek.exe" }).then((sel) => {
                    if (typeof sel === "string") {
                      setDraft({ ...draft, zeek_path_override: sel });
                    }
                  });
                }}
                className="rounded border border-[#243447] bg-[#0B1016] px-2 text-slate-300 hover:bg-[#16202C]"
                title="Browse zeek.exe"
              >
                <FolderOpen className="h-3.5 w-3.5" />
              </button>
            </div>
          </label>
        </div>
      </section>

      {/* Database Health & Maintenance */}
      <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
              <Database className="h-4 w-4 text-cyan-300" />
              Database Health &amp; Maintenance
            </h3>
            <p className="text-slate-400">
              Run SQLite integrity checks or truncate WAL logs &amp; compact the database via VACUUM.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={checkingDb}
              onClick={() => {
                setCheckingDb(true);
                setSaveError(null);
                void netpathApi
                  .checkStorageHealth()
                  .then(setDbHealth)
                  .catch((err) => setSaveError(String(err)))
                  .finally(() => setCheckingDb(false));
              }}
              className="rounded border border-cyan-500/45 bg-cyan-500/15 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-500/25 disabled:opacity-50"
            >
              {checkingDb ? "Checking..." : "Run Integrity Check"}
            </button>
            <button
              type="button"
              disabled={optimizingDb || isCaptureActive}
              onClick={() => {
                setOptimizingDb(true);
                setSaveError(null);
                void netpathApi
                  .optimizeDatabase()
                  .then((rep) => {
                    setDbHealth(rep);
                    setSaveMessage("Database WAL checkpointed and compacted.");
                  })
                  .catch((err) => setSaveError(String(err)))
                  .finally(() => setOptimizingDb(false));
              }}
              className="rounded border border-emerald-500/45 bg-emerald-500/15 px-3 py-1.5 font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
            >
              {optimizingDb ? "Compacting..." : "Checkpoint & Compact DB"}
            </button>
          </div>
        </div>
        {dbHealth && (
          <div className="grid grid-cols-2 gap-2 rounded border border-[#1E2B3A] bg-[#0B1016] p-3 font-mono-tabular text-[11px] sm:grid-cols-4">
            <div>
              <div className="font-sans text-[10px] text-slate-500">Integrity / Schema</div>
              <div className={dbHealth.integrity_ok ? "text-emerald-300" : "text-rose-300"}>
                {dbHealth.integrity_ok ? "OK" : "ISSUE"} · v{dbHealth.schema_version}
              </div>
            </div>
            <div>
              <div className="font-sans text-[10px] text-slate-500">DB / WAL Size</div>
              <div className="text-slate-200">
                {(dbHealth.db_size_bytes / 1024).toFixed(0)} KiB / {(dbHealth.wal_size_bytes / 1024).toFixed(0)} KiB
              </div>
            </div>
            <div>
              <div className="font-sans text-[10px] text-slate-500">Sessions / Flows / Pkts</div>
              <div className="text-cyan-200">
                {dbHealth.session_count} / {dbHealth.flow_count} / {dbHealth.packet_count}
              </div>
            </div>
            <div>
              <div className="font-sans text-[10px] text-slate-500">Alerts / Inc / Assets</div>
              <div className="text-amber-200">
                {dbHealth.alert_count} / {dbHealth.incident_count} / {dbHealth.inventory_count}
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Audit Logs */}
      <section className="rounded-lg border border-[#1E2B3A] bg-[#121923] p-4 text-xs">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">Immutable Local Audit Log</h3>
            <p className="text-slate-400">
              Records start/stop capture, privacy toggles, retention evictions, imports, and resets.
            </p>
          </div>
          <input
            type="text"
            value={auditSearch}
            onChange={(e) => setAuditSearch(e.target.value)}
            placeholder="Filter audit actions or details..."
            className="w-64 rounded border border-[#243447] bg-[#0B1016] px-2.5 py-1 text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none"
          />
        </div>

        <div className="max-h-72 overflow-auto rounded border border-[#1E2B3A] bg-[#0B1016]">
          <table className="w-full border-collapse text-left">
            <thead className="sticky top-0 bg-[#0F151E]">
              <tr className="border-b border-[#1E2B3A] text-[11px] uppercase text-slate-400">
                <th className="px-3 py-2">Timestamp</th>
                <th className="px-3 py-2">OS User</th>
                <th className="px-3 py-2">Action</th>
                <th className="px-3 py-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2B3A]/70 font-mono-tabular text-[11px]">
              {filteredAudits.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center font-sans text-slate-400">
                    No audit log entries recorded yet.
                  </td>
                </tr>
              ) : (
                filteredAudits.map((entry) => (
                  <tr key={entry.audit_id} className="hover:bg-[#121923]">
                    <td className="whitespace-nowrap px-3 py-2 text-slate-400">
                      {formatDateTimeNs(entry.timestamp_ns)}
                    </td>
                    <td className="px-3 py-2 text-slate-300">{entry.os_user}</td>
                    <td className="px-3 py-2 text-cyan-300">{entry.action}</td>
                    <td className="max-w-xl truncate px-3 py-2 text-slate-400">
                      {JSON.stringify(entry.details_json)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
