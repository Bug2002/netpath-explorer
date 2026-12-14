# NETPATH EXPLORER — Deployment, Security & Hardening Guide

## Architecture & Privilege Boundaries
- **Unprivileged Desktop Host (`netpath-explorer.exe`):** Runs as the standard signed-in Windows user. Performs SQLite reads/writes, IP Helper telemetry (`GetExtendedTcpTable`, `GetIfTable2`, `GetIpForwardTable2`, `GetIpNetTable2`), unprivileged ICMP/TCP probing, passive PCAP import, pure-Rust SNMPv2c polling, CMDB import, native/behavioral detection, ANON TRACE correlation, incident management, and Academy sandbox simulations without elevation.
- **Scoped Privileged Worker (`netpath-capture.exe`):** Spawned only when live Npcap capture or `Microsoft-Windows-Sysmon/Operational` Event Log subscription is requested. Communicates exclusively over a per-session Named Pipe (`\\.\pipe\netpath-capture-<pid>-<nonce>`) authenticated by a one-time 32-byte token deleted immediately after read and zeroized in RAM after mutual handshake.

## Privacy & Secret Hygiene Guarantees
- **Metadata-First Default (`PrivacyMode::MetadataFirst`):** Frames written to the PCAPNG ring buffer are truncated at the L4 header boundary, HTTP request paths are redacted to `None`, and payload-dependent URI rules skip `None` paths cleanly.
- **Explicit External Opt-In:** Online RDAP, RIPEstat, RIPE Atlas, GitHub, Jira, PagerDuty, and Slack/Teams webhook calls occur **only** on explicit operator action after opt-in/configuration. Private/loopback/reserved IPs are blocked from RDAP/RIPEstat/RIPE Atlas queries.
- **Credential Masking:** SNMPv2c community strings, integration API tokens, and webhook URLs use `type="password"` inputs, masked `••••••••` UI cells, `"***"` placeholders in `audit_logs`, and error-string sanitization.
- **Anti-Fabrication:** Unknown hops, ports, VLANs, duplex, coordinates, and opaque encrypted VPN/Tor segments remain explicitly labeled `Unknown` / `Inventory Only (Unobserved on Wire)` / `Opaque Encrypted Tunnel Segment`.

## Optional External Sensors & Tools
| Tool | Purpose | Behavior When Absent |
| --- | --- | --- |
| Npcap | Live Windows packet capture | App stays usable in Socket-Only & PCAP-import modes |
| Sysmon (`sysmon64`) | Event IDs 1 / 3 / 22 correlation | Honestly reports `"Unavailable — requires Administrator"` when unprivileged |
| TShark | Deep packet dissection cross-check | Native Rust dissector remains active; TShark tab reports unavailable |
| Suricata | Offline PCAP / `eve.json` alerts | Native Rust rules remain active; EVE import works offline; CLI reports `ExternalToolUnavailable` |
| Zeek | Offline PCAP / TSV & JSON logs | Native Rust rules remain active; log import works offline; CLI reports `ExternalToolUnavailable` |

## Release Build (Windows)
Ensure at least ~15 GB free disk space before compiling LTO release artifacts:
```powershell
pnpm install --frozen-lockfile
pnpm build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --bin netpath-capture
cargo tauri build
```
Place `netpath-capture.exe` beside `netpath-explorer.exe` in the installer bundle (or configure packaging under `src-tauri/tauri.conf.json`). Enable Windows BitLocker / full-disk encryption for at-rest protection of `netpath.db` and PCAPNG ring-buffer files under `%LOCALAPPDATA%\NetpathExplorer`.

## Scale & Cross-Platform Roadmap Notes
- **Database Maintenance:** Use **Settings & Audit → Database Health & Maintenance** to run `PRAGMA integrity_check` and `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` periodically after large PCAP imports or session wipes.
- **Retention Bounds:** Ring-buffer segment caps (`pcap_segment_max_bytes`, `pcap_max_segments`), `max_packet_rows`, and bounded IPC/correlator queues keep memory and disk bounded under sustained load.
- **Linux / Container Sensor Port:** `netpath-core` contains no mandatory Win32 calls outside `#[cfg(windows)]` telemetry modules; a Linux capture worker can implement the same length-prefixed JSON IPC protocol using `AF_PACKET` / `libpcap` or eBPF (e.g., Aya/Cilium-style socket maps) and feed an optional remote ClickHouse/TimescaleDB sink behind explicit opt-in configuration.
