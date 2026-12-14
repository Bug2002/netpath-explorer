# Stage 5: Data Leak & Anonymization (ANON TRACE) — Design Specification

## Goal
Implement **Stage 5** of **NETPATH EXPLORER**: offline-first, unprivileged **Data Leak Investigation** (outbound transfer correlation with process lineage and imported/observed file-access metadata) and **ANON TRACE** (VPN/proxy/Tor detection, virtual-vs-physical inner/outer flow linking, and honest multi-hop visibility reporting).

## Core Principles
- **No False Deanonymization:** Never claim to see inside encrypted VPN, IPsec, OpenVPN, WireGuard, or Tor tunnels beyond the last observed endpoint. Always list explicit `unknowns` when downstream relays or payload contents are opaque.
- **No Ambient Network Exfiltration or Whole-Disk Crawling:** Anonymizer/Tor exit lists and file-access/Sysmon-11 logs are imported explicitly by the operator (`.txt`, `.csv`, `.json`), reusing existing local `geo_cache` and embedded `catalogs::lookup_cdn_or_cloud` entries.
- **Unprivileged Default:** All classifiers, parsers, correlators, SQLite persistence, and UI workflows run without Administrator privileges.
- **Evidence-Linked:** Every incident and hop links directly to observed `flow_id`, `process_id`, `process_name`, `file_path`/`sha256`, `dns_query`, or `interface_name`.

## Domain Model (`crates/netpath-core/src/model.rs`)
- `AnonymizerKind`: `none | vpn | tor_exit | proxy | datacenter | cloud_storage | unknown`
- `AnonymizerEntry`: `{ ip_or_cidr, kind, label, source, imported_at_ns }`
- `AnonHopRole`: `local_endpoint | virtual_tunnel | outer_relay | inferred_relay | opaque_boundary | final_destination`
- `AnonTraceHop`: `{ role, label, ip, port, protocol, provider, asn, as_org, interface_name, confidence, evidence_note, is_opaque }`
- `AnonTraceReport`: `{ flow_id, session_id, detected_kind, tunnel_protocol, virtual_adapter, last_observed_host, inferred_relay, final_visible_destination, outer_flow_id, bytes_tx, bytes_rx, process_id, process_name, file_events, unknowns, confidence, hops, observed_at_ns }`
- `FileAccessEvent`: `{ event_id, timestamp_ns, pid, process_name, file_path, action, size_bytes, sha256, source }`
- `DataLeakIncident`: `{ incident_id, session_id, flow_id, title, risk_level, src_ip, dst_ip, dst_port, protocol, sni, provider, anonymizer_kind, bytes_tx, bytes_rx, duration_ms, baseline_ratio, process_id, process_name, parent_process_name, correlated_files, dns_query, unknowns, confidence, observed_at_ns }`
- `LeakReportFilter`: `{ session_id, min_bytes_tx, anonymizer_only, search, limit }`

## Engine (`crates/netpath-core/src/anon_trace.rs`)
- Adapter fingerprinting (`WireGuard`, `Wintun`, `TAP`/`TUN`, `OpenVPN`, `NordLynx`, `Tailscale`, `ZeroTier`, `ProtonVPN`, `Mullvad`, `AnyConnect`, `GlobalProtect`, `Fortinet`, `PPP`).
- Port/protocol classification (`51820/UDP`, `500/4500 UDP`, `1194`, `1701/UDP`, `1080/TCP`, `3128/TCP`, `9001/9030/9050/9150 TCP`).
- Importers: Tor Project `ExitAddress` / plain-text IP/CIDR lists, CSV/JSON anonymizer catalogs, and CSV/JSON file-access / Sysmon-11 logs.
- Inner vs. outer flow linking across concurrent virtual + physical adapters and cloud-storage domain tagging from observed `tls_sni` / DNS answers.
- Data leak correlation joining outbound flows with `HostBaseline` spikes, anonymizer endpoints, parent/child process lineage, and matching `FileAccessEvent` rows (`[-120s, +30s]` PID window or basename match when PID absent).

## Storage (`SQLite v5`)
- `anonymizer_lists` (preserved across `reset_session_data()`).
- `file_access_events` (indexed by `(pid, timestamp_ns DESC)`, cleared on `reset_session_data()`).

## UI (`src/components/DataLeakAnonView.tsx`)
- New **Data Leak & Anon** tab in `App.tsx` featuring native CSV/JSON/TXT import buttons, anti-fabrication disclaimer banner, **Data Leak Investigator** table + forensic drawer (with one-click Flow Evidence & Packet Inspector jumps), and **Anon Trace Explorer** visual hop chain showing opaque encrypted boundaries honestly.
