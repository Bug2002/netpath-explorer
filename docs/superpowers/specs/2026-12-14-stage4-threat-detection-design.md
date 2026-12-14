# Stage 4: Threat Detection Core — Design Specification

## Goal
Implement **Stage 4 (Threat Detection Core)** of **NETPATH EXPLORER**: a unified, evidence-backed threat detection pipeline that runs out of the box on unprivileged Windows hosts with zero mandatory third-party installs, while seamlessly ingesting optional external **Suricata (`eve.json`)** and **Zeek (`notice`, `dns`, `ssl` JSON/TSV)** outputs.

## Local Environment Constraints & Architectural Call
- `sysmon64` is running locally, and `crates/netpath-capture/src/sysmon.rs` already subscribes to Event IDs `1`, `3`, and `22` (gracefully reporting `"Unavailable — requires Administrator"` when unprivileged).
- **Suricata** and **Zeek** are not installed locally on this host; `tshark.exe` is available at `C:\Program Files\Wireshark\tshark.exe`.
- Therefore, Stage 4 adopts a **hybrid architecture**:
  1. **Native Pure-Rust Detection & Correlation Engine** runs immediately over live capture streams, imported PCAPs, `ArpConflict` entries, and `SysmonEvent` records without requiring elevation or external binaries.
  2. **Optional External IDS Adapters** detect installed `suricata.exe` / `zeek.exe` (or user-configured paths in Settings), import saved EVE JSON / Zeek logs offline, and invoke external CLI analysis on session PCAPs only when present (otherwise returning honest `ExternalToolUnavailable` statuses).

## Core Guarantees (Inherited from Stages 1–3)
- **Zero Fabrication:** Every `AlertRecord` cites real observed identifiers (`flow_ids`, `packet_ids`, `dns_ids`, `conflict_ids`, `process_id`, `process_name`) and an explicit `Confidence`. Missing fields remain `None` / `"Unknown"`.
- **Privacy Enforcement:** In `PrivacyMode::MetadataFirst`, `HttpRequest.path` is `None`; HTTP URI signature rules safely skip `None` paths without error or false alerts.
- **Unprivileged Default:** All native detectors, baselines, rule toggles, analyst feedback, and EVE/Zeek log imports run without Administrator privileges.
- **Auditability:** Alert feedback updates, rule enable/disable toggles, manual scans, and IDS log imports are written to `audit_logs`.

## Domain Model (`crates/netpath-core/src/model.rs`)
- `AlertSeverity`: `info | low | medium | high | critical`
- `AlertStatus`: `open | confirmed | benign | resolved`
- `AlertSource`: `native_rule | behavioral | sysmon | suricata | zeek`
- `MitreMapping`: `{ tactic, technique_id, technique_name }`
- `DetectionRule`: `{ rule_id, name, category, description, severity, enabled, mitre, source }`
- `AlertRecord`: `{ alert_id, session_id, fingerprint, title, description, severity, status, source, rule_id, mitre, confidence, src_ip, dst_ip, dst_port, protocol, process_id, process_name, flow_ids, packet_ids, dns_ids, conflict_ids, evidence_summary, analyst_note, observed_at_ns, updated_at_ns }`
- `AlertFilter`: `{ session_id, severity, status, source, search, limit }`
- `HostBaseline`: `{ baseline_key, host_ip, flow_count, avg_bytes_tx, max_bytes_tx, known_dst_ips, updated_at_ns }`
- `ExternalIdsAvailability`: `{ suricata_available, suricata_path, suricata_status, zeek_available, zeek_path, zeek_status }`
- `IdsImportResult`: `{ source, alerts_imported, skipped_lines, alerts }`
- `AppSettings` additions (`#[serde(default)]`): `suricata_path_override`, `zeek_path_override`, `suricata_rules_path`.

## Built-In Detection Rules (`crates/netpath-core/src/detection.rs`)
| Rule ID | Category | Severity | MITRE ATT&CK | Trigger |
| --- | --- | --- | --- | --- |
| `nx-arp-mac-flip` | Local Network | High | `T1557.002` | `ArpConflict` IP-to-MAC flip on LAN |
| `nx-dns-tunneling` | DNS / Exfil | High | `T1071.004` | High-entropy (`>= 3.6` Shannon bits/char) oversized subdomain (`>= 24` chars) or total name `>= 60` chars |
| `nx-dns-burst` | DNS Anomaly | Medium | `T1071.004` | `>= 15` `NXDOMAIN` or `>= 40` DNS queries in 15s window |
| `nx-port-scan` | Discovery | High | `T1046` | Single `src_ip` contacting `>= 10` distinct `(dst_ip, dst_port)` endpoints within 60s |
| `nx-lateral-movement` | Lateral Movement | Medium | `T1021` | Private-to-private non-loopback connection to SMB `445`, RDP `3389`, WinRM `5985`/`5986`, or SSH `22` |
| `nx-http-suspicious-uri` | Web Attack | High | `T1190` | Cleartext `HttpRequest.path` matching SQLi/XSS/traversal indicators (skipped when `MetadataFirst`) |
| `nx-c2-beaconing` | C2 | Medium | `T1071.001` | `>= 5` small flows (`<= 2048` bytes) to same `(dst_ip, dst_port)` with inter-arrival CV `<= 0.25` |
| `nx-outbound-spike` | Exfiltration | Medium | `T1041` | Outbound bytes `>= 1 MiB` and `>= 5x` learned host baseline average (`flow_count >= 3`) |
| `nx-tls-legacy-version` | MitM / Crypto | Medium | `T1557` | Observed TLS 1.0/1.1 negotiation or protocol downgrade indicator |
| `nx-sysmon-correlation` | Endpoint | Medium | `T1071` | Sysmon Event ID `3` (`NetworkConnect`) targeting sensitive lateral/non-standard ports or Event ID `22` (`DnsQuery`) with tunneling entropy, carrying exact PID/image lineage |

Deduplication uses a deterministic `fingerprint` per rule + key entity tuple so re-scanning never duplicates alerts and preserves existing analyst feedback (`benign` / `confirmed` / `resolved`).

## External IDS Adapters (`crates/netpath-core/src/ids_adapters.rs`)
- **Suricata `eve.json`:** Line-delimited JSON parser reading `event_type == "alert"`, preserving signature ID/text, severity mapping (`1 -> Critical/High`, `2 -> Medium`, `3 -> Low`), 5-tuple, timestamp, and optional MITRE metadata. Malformed lines increment `skipped_lines` cleanly.
- **Zeek Logs:** Supports both JSON-lines and TSV (`#separator`, `#fields`, `#unset_field`, `#empty_field`) for `notice.log`, `dns.log` (tunneling/NXDOMAIN), and `ssl.log` (weak TLS / validation errors).
- **Optional CLI Execution:** Bounded-timeout `suricata` / `zeek` invocations on session PCAPs returning `CoreError::ExternalToolUnavailable` honestly when binaries are missing.

## Persistence (`SQLite v4`)
- `alerts` table with unique `fingerprint`, JSON evidence ID arrays, `analyst_note`, `mitre_json`, and indexes on `(status, severity, observed_at_ns DESC)` and `(session_id)`.
- `detection_rules` table storing user `enabled` overrides (preserved across `reset_session_data()`).
- `host_baselines` table tracking per-host `flow_count`, `avg_bytes_tx`, `max_bytes_tx`, and `known_dst_ips_json`.
- `reset_session_data()` clears `alerts` and `host_baselines` while retaining `detection_rules`, `settings`, `audit_logs`, `snmp_targets`, and `inventory_assets`.

## Alert Center UI & Navigation
- New **Alerts** tab (`AlertCenterView.tsx`) with live open-alert count badge in `App.tsx`.
- Summary KPI strip, **Run Detection Scan**, **Import Suricata EVE / Zeek Log** dialog, external IDS availability pills, severity/status/source/search filters, rule toggle & baseline drawer, and full **Alert Evidence Drawer** with one-click jumps to **Evidence Microscope** (`flow_id`) and **Packet Inspector** (`flow_id`).
- Settings panel (`SettingsAuditView.tsx`) adds optional Suricata / Zeek binary & rules path overrides and shows live detection status.
