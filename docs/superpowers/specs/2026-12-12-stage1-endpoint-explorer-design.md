# NETPATH EXPLORER — Stage 1 (Endpoint Explorer MVP) Design

**Date:** 2026-12-12  
**Status:** Ready for User Approval  
**Source Blueprint:** [deep-research-report.md](file:///c:/Users/Lab/Desktop/All%20Pro/Whole%20Network%20Chain/deep-research-report.md)

---

## 1. Intent & Why Stage 1 First

**NETPATH EXPLORER** aims to reconstruct local and global network activity with complete lineage so operators and learners can trace every observed connection down to packets, OS processes, and logs without fabricated claims.

Stage 1 (**Endpoint Explorer MVP**) establishes the trustworthy foundation on Windows 11 before adding external routing, SNMP topology, or IDS engines:
- Capture raw local frames simultaneously across selected adapters (when elevated) and enumerate live OS sockets/processes continuously.
- Correlate packets into bidirectional 5-tuple flows, DNS resolutions, TLS handshakes, and cleartext HTTP request metadata, attributed to owning Windows processes (`PID`, executable path, parent `PID`).
- Persist bounded PCAPNG slices to a disk ring buffer and structured metadata to SQLite.
- Expose an interactive Tauri + React desktop UI where every metric, connection, and packet opens an evidence-backed inspector and unobserved fields are explicitly displayed as `Unknown` / `N/A (no data)`.

---

## 2. Scope: Goals, Non-Goals, and Anti-Goals

### Goals (Stage 1)
1. **Unprivileged Desktop UI + Safe Socket/Offline Mode:** Launching NETPATH EXPLORER normally works immediately with zero UAC wall, showing live Windows NIC aggregate throughput + socket/process tables (IP Helper API), historical SQLite sessions, and batch-imported `.pcap`/`.pcapng` captures.
2. **Privileged Multi-Adapter Live Capture Mode:** Users can start simultaneous raw packet capture across one or more Npcap adapters (physical NICs, `\Device\NPF_Loopback`, and virtual VPN/WSL adapters) plus optional Sysmon log correlation (`Event ID 1, 3, 22`) via an elevated capture worker (`netpath-capture`) over an authenticated local Windows Named Pipe, or by running the app elevated.
3. **Evidence Lineage & Explicit Unknowns:** Every record carries `source` (`npcap`, `iphelper`, `iphelper_if_table`, `sysmon`, `pcap_import`, `tshark_cli`), `timestamp`, `confidence` (`Exact | Verified | Estimated | Unknown`), and ID references linking `PacketRecord` ↔ `FlowRecord` ↔ `ProcessRecord` ↔ `DnsEvent` / `TlsSession` / `HttpRequest`.
4. **Capture Drop Transparency:** Per-adapter Npcap drop counts (`ps_drop`, `ps_ifdrop`) and channel backpressure drops are sampled and surfaced prominently in the UI; no packet or flow drop is hidden.
5. **Strict Metadata-First Privacy & Audit Log:** By default, frames are dissected in RAM (capturing full headers/TLS 1.3 ClientHello in memory) while PCAPNG disk writes truncate at the L4 header boundary and SQLite omits HTTP request paths/bodies. Full-frame PCAPNG and URL logging require an explicit opt-in toggle in Settings. All control and retention actions append to `audit_logs`.
6. **4 Core Stage 1 UI Views:**
   - **Live Network Monitor** (throughput time-series, top talking processes/remotes, per-adapter & sensor health / drop indicators)
   - **Connection / Process View** (live sockets + correlated flows + process hierarchy, with click-to-open Evidence Microscope drawer)
   - **Packet Inspector** (protocol-colored frame list, layer dissection tree, raw hex/ASCII viewer, optional on-demand TShark deep decode button, and PCAP/PCAPNG import)
   - **Settings & Audit Logs** (multi-adapter checklist, BPF filter, privacy mode toggle, PCAPNG/SQLite retention settings, sensor diagnostics, audit log viewer)

### Non-Goals (Explicitly Deferred to Stages 2–8)
- Active traceroute, RIPE Atlas, MaxMind GeoIP, 2D topology map, and 3D Globe/undersea cables (Stages 2–3).
- LAN ARP/NDP active scanning, LLDP/CDP, SNMP/RESTCONF/NETCONF inventory (Stages 2–3).
- Suricata IDS, Zeek, Wazuh, MITRE ATT&CK alert rules, behavioral anomaly scoring (Stage 4).
- File-access exfiltration correlation, VPN/Tor Anon Trace chain inference (Stage 5).
- PagerDuty/Jira/GitHub/Cloud/K8s connectors, ClickHouse, Kafka/Redpanda, Security Academy labs (Stages 6–8).
- Windows kernel WFP callout driver development (Stage 1 uses user-mode IP Helper + optional Sysmon + Npcap; WFP kernel driver requires EV code-signing and belongs to later enterprise hardening).

### Anti-Goals (Failure Modes to Prevent)
- **No fabricated attribution:** Never guess a `PID`, executable path, hostname, or direction when the socket closed before correlation or Sysmon/Npcap is inactive—store and display `Unknown` / `N/A (no data)`.
- **No silent inner/outer tunnel merging:** Flows seen on a physical adapter and a virtual VPN/loopback adapter remain distinct per `interface_name` rather than silently collapsing them.
- **No GPL library linking:** Never link `libwireshark` directly into the Rust binary; invoke `tshark.exe` only as an optional external CLI subprocess on user demand.
- **No silent UI freezing:** High packet rates must never block the Tauri IPC thread or React render loop (batched UI snapshots + bounded queues with explicit drop counters).

---

## 3. Environment & Platform Constraints (Verified on Host)

- **OS:** Windows 11 Pro (`10.0.26200.0`, x64)
- **Toolchain:** `rustc 1.95.0`, `cargo 1.95.0`, `tauri-cli 2.13.0`, MSVC `14.44.35207` (`cl.exe` / `link.exe`), Windows 11 SDK `10.0.26100.0`, `node v24.14.0`, `pnpm 10.33.0`, WebView2 `158.0.4370.61`
- **Capture & Dissection:**
  - `npcap` service running (`C:\Windows\System32\Npcap\wpcap.dll`, `Packet.dll`), SDK `1.17` at `C:\Users\Lab\npcap-sdk` (`NPCAP_SDK` env var set)
  - `TShark (Wireshark) 4.6.10` at `C:\Program Files\Wireshark\tshark.exe` (17 capture interfaces visible)
  - `sysmon64` service v15.3 running with config at `%LOCALAPPDATA%\NetpathExplorer\sysmon-config.xml`; reading `Microsoft-Windows-Sysmon/Operational` requires Administrator or *Event Log Readers* privileges.

---

## 4. Architectural Approaches Considered

| Approach | Summary | Trade-Offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Modular Rust Core + Unprivileged Tauri UI + Elevated Capture Helper** | Pure-Rust `netpath-core` library (parsing, correlation, IP Helper, storage) + standalone `netpath-capture` elevated helper over Named Pipe + unprivileged Tauri v2/React UI. | Slight IPC & multi-crate setup upfront, but keeps WebView2 UI unprivileged, avoids GPL linking, enables headless PCAP fixture testing, and scales cleanly to Stages 2–8. | **Selected** |
| **B. Single Elevated Tauri Process + TShark Stream** | Run the entire Tauri/React app as Admin and stream `tshark -T ek` stdout JSON into SQLite. | Fastest raw protocol coverage, but runs the browser UI as Administrator, incurs subprocess/JSON overhead on live traffic, and breaks typed pure-Rust core contracts. | Rejected |
| **C. Always-On Windows Service + Protobuf Daemon** | Install a persistent Windows background service with protobuf/gRPC IPC from day one. | Matches Stage 8 clustering, but adds heavy service lifecycle/install/debug complexity before proving Stage 1 UX. | Deferred to Stage 6–8 |

---

## 5. System Architecture & Repository Layout

### Workspace Structure
```text
Whole Network Chain/
├── Cargo.toml                     # Rust workspace manifest
├── .cargo/config.toml             # Npcap SDK link search path (NPCAP_SDK / fallback)
├── package.json                   # pnpm scripts + frontend deps
├── docs/superpowers/specs/        # Design specs
├── fixtures/pcap/                 # Deterministic PCAP/PCAPNG test fixtures
├── crates/
│   ├── netpath-core/              # Pure-Rust models, decoders, flow correlator, SQLite, PCAPNG
│   └── netpath-capture/           # Privileged Windows capture worker (Npcap + Sysmon + Named Pipe IPC)
├── src-tauri/                     # Tauri v2 host, IP Helper poller, IPC client, commands/events
└── src/                           # React + TypeScript + Tailwind frontend
```

### Data Flow & Privilege Boundary
1. **Unprivileged Desktop Host (`src-tauri`):**
   - Owns the SQLite database (`%LOCALAPPDATA%\NetpathExplorer\netpath.db`, WAL mode) and PCAPNG ring-buffer directory (`%LOCALAPPDATA%\NetpathExplorer\captures\`).
   - Runs a periodic **IP Helper Poller** (every 500 ms) using:
     - `GetExtendedTcpTable` / `GetExtendedUdpTable` (IPv4/IPv6) + Win32 process metadata for live socket/process enumeration (kept in memory in `Idle / Socket-Only` mode unless user toggles socket-history recording).
     - `GetIfTable2` for unprivileged aggregate NIC ingress/egress byte rates on Screen 1 when live packet capture is inactive.
   - Accepts **PCAP/PCAPNG batch imports** (`import_pcap`) into SQLite (`mode = pcap_import`) anchored to the capture's original packet timestamps; original PCAP/PCAPNG files are referenced read-only by path with recorded `sha256` and byte length (never copied into the live ring buffer).
   - When the user clicks **Start Live Capture**:
     - If already running elevated, instantiates the capture reader in-process.
     - Otherwise, creates a single-client Windows Named Pipe (`\\.\pipe\netpath-capture-<pid>-<random_hex>`) with a per-session random 32-byte auth token and spawns `netpath-capture.exe` via `ShellExecuteW` (`runas`).
2. **Privileged Multi-Adapter Capture Worker (`netpath-capture`):**
   - Authenticates to the host pipe, opens one dedicated capture thread per selected Npcap adapter (each supporting its link type: `DLT_EN10MB`, `DLT_NULL`/`DLT_LOOP`, `DLT_RAW`, with per-adapter BPF compilation/validation and in-memory `snaplen = 16384` so full TLS 1.3 PQ `ClientHello`s can be dissected in RAM).
   - Optionally subscribes to `Microsoft-Windows-Sysmon/Operational` (Event IDs 1, 3, 22).
   - Streams raw frames (`timestamp_ns`, `adapter_id`, `link_type`, `orig_len`, `raw_bytes`), periodic per-adapter `AdapterCaptureStats` (`received`, `dropped`, `if_dropped`), and `SysmonEvent` records over the pipe to `src-tauri`.
   - Stops cleanly when the host sends `StopCapture`, closes the pipe, or exits.
3. **Core Pipeline (`netpath-core`):**
   - **Decoder:** Pure-Rust L2–L4 dissection (Ethernet, Npcap Loopback/Null, Raw IP, ARP, IPv4, IPv6, ICMP/v6, TCP, UDP) plus safe in-memory L7 extraction for **DNS**, **TLS ClientHello/ServerHello** (SNI, version, cipher, ALPN — parsing beyond byte 256 for post-quantum key shares), and **HTTP/1.x** request/response start line + `Host` header.
   - **Privacy Disk Sanitizer:**
     - In default **`metadata_first`** mode: truncates frames written to PCAPNG at the end of the L4 header (`l2_len + l3_len + l4_len`, clamping safely if malformed) so no L7 payload/URL/cookie bytes hit disk (`stored_len` recorded alongside `orig_len` and `captured_in_ram_len`), and stores `HttpRequest.path = null` in SQLite.
     - In opt-in **`full_payload`** mode: writes full captured frames to PCAPNG and persists HTTP request paths in SQLite (logged to `audit_logs`).
   - **Correlator:** Groups packets into bidirectional 5-tuple flows scoped per `interface_name` `(interface_name, proto, endpointA, endpointB)` so virtual VPN/loopback flows remain distinct from outer physical tunnel flows; tracks SYN/SYN-ACK handshake latency, out-of-order/retransmit counts, RSTs; links flows to `ProcessRecord`s (`Exact` match via IP Helper + Sysmon Event 3, `Unknown` when unavailable); links flows to prior `DnsEvent` answers (`Verified` when exact IP+process+window match, `Estimated` when IP+window match without PID).
   - **Storage Writer:** Batches decoded metadata into SQLite (transaction every 250 ms or 500 records) and writes packets to a **multi-IDB PCAPNG** ring buffer across `%LOCALAPPDATA%\NetpathExplorer\captures\` (global cap: default 10 × 50 MB = 500 MB across all sessions).
4. **Optional Deep Inspector (`tshark.exe` CLI):**
   - Triggered only when the user clicks **"Deep Decode (TShark)"** on a specific non-evicted packet in Packet Inspector.
   - Runs `tshark -r <pcap_path> -Y "frame.number == <n>" -T json` with a 5-second timeout (`C:\Program Files\Wireshark\tshark.exe` or `PATH`), attaches parsed JSON tree labeled `source: "tshark_cli"`, or reports `"TShark unavailable"` / `"Raw bytes evicted"` / `"Source PCAP missing or modified"`. Note: in `metadata_first` mode, TShark inspects the stored L2–L4 header slice on disk.

---

## 6. Unified Data & Storage Schema (Stage 1 Subset)

Every top-level entity aligns with [deep-research-report.md](file:///c:/Users/Lab/Desktop/All%20Pro/Whole%20Network%20Chain/deep-research-report.md) and includes `source`, `confidence`, and lineage IDs.

- **`Confidence` enum:** `Exact | Verified | Estimated | Unknown`
- **`Direction` enum:** `Ingress | Egress | Loopback | Unknown`
- **`PrivacyMode` enum:** `MetadataFirst | FullPayload`
- **`CaptureSession`:** `session_id`, `mode` (`live_npcap | pcap_import | socket_only`), `adapters_json` (list of `{id, name, link_type, bpf_filter, received, dropped, if_dropped}`), `privacy_mode`, `source_file_path` (nullable, for `pcap_import`), `source_file_sha256` (nullable), `source_file_len` (nullable), `started_at_ns`, `ended_at_ns`.
- **`PacketRecord`:** `packet_id`, `session_id`, `flow_id` (nullable), `pcap_file`, `pcap_packet_index`, `raw_evicted` (`bool`), `timestamp_ns`, `interface_name`, `direction`, `src_mac`, `dst_mac`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `l4_protocol`, `app_protocol` (nullable), `orig_len`, `captured_in_ram_len`, `stored_len`, `tcp_flags`, `seq_num`, `ack_num`, `payload_sha256` (nullable), `summary`, `source`, `confidence`.
- **`FlowRecord`:** `flow_id`, `session_id`, `interface_name`, `protocol`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `start_ns`, `end_ns`, `bytes_tx`, `bytes_rx`, `packet_count`, `retransmits`, `handshake_rtt_ms` (nullable), `tcp_state`, `process_id` (nullable), `process_name` (nullable), `attribution_source`, `attribution_confidence`, `dns_event_id` (nullable), `tls_sni` (nullable).
- **`DnsEvent`:** `dns_id`, `session_id`, `flow_id`, `timestamp_ns`, `query_name`, `query_type`, `rcode` (nullable), `answers_json`, `latency_ms` (nullable), `process_id` (nullable), `source`, `confidence`.
- **`TlsSession`:** `tls_id`, `flow_id`, `timestamp_ns`, `sni` (nullable), `tls_version` (nullable), `cipher_suite` (nullable), `alpn` (nullable), `handshake_ms` (nullable), `source`, `confidence`.
- **`HttpRequest`:** `http_id`, `flow_id`, `timestamp_ns`, `method`, `host` (nullable), `path` (nullable — `null` in `MetadataFirst` mode), `status_code` (nullable), `source`, `confidence`.
- **`ProcessRecord`:** `record_id`, `session_id`, `pid`, `parent_pid` (nullable), `exe_path` (nullable), `name` (nullable), `username` (nullable), `first_seen_ns`, `last_seen_ns`, `source`.
- **`AuditLogEntry`:** `audit_id`, `timestamp_ns`, `os_user`, `action`, `details_json`.

### Key Settled Decisions & Builder Calls
- **Multi-adapter capture (User decision):** Concurrent Npcap threads per selected adapter, multi-IDB PCAPNG output, per-adapter stats, and interface-scoped flow correlation (`interface_name` included in flow key).
- **Strict Metadata-First privacy default (User decision):** Full frame dissection in RAM (supporting TLS 1.3 PQ `ClientHello` SNI), HTTP `path` redacted in SQLite, and L4-truncated frames written to PCAPNG (`stored_len <= L4 header end`) unless the user opts into `FullPayload` mode.
- **Ring-buffer & SQLite retention lifecycle (`[Builder Call]`):** Global 500 MB PCAPNG cap (`10 × 50 MB`) across `captures/`. Evicting an expired segment marks its `PacketRecord.raw_evicted = true` and records an `AuditLogEntry`, while preserving `FlowRecord`/`DnsEvent`/`TlsSession`/`HttpRequest`/`CaptureSession` summaries; SQLite `PacketRecord` rows also enforce a configurable cap (default 250,000 rows, pruning oldest packet rows while keeping flow history).
- **Unprivileged `Idle / Socket-Only` behavior (`[Builder Call]`):** IP Helper live socket polling stays in memory by default (`500 ms` snapshots) to avoid background disk churn; Screen 1 plots aggregate NIC throughput from unprivileged `GetIfTable2` (`source: "iphelper_if_table"`) and explicitly shows `"N/A (no data — start Live Npcap Capture or import PCAP for per-process byte counters)"` for Top Talkers until packet capture or PCAP import runs.
- **Batch PCAP import & verification (`[Builder Call]`):** `import_pcap` ingests `.pcap`/`.pcapng` files in batch anchored to original timestamps and reads hex slices from the original path after validating `sha256` + length (`"Source PCAP missing or modified"` if changed).
- **Tauri IPC & SQLite:** Typed Tauri commands + throttled `capture://stats` events (<= 4 Hz); `rusqlite` (`bundled`) with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`.

---

## 7. UI Design & Acceptance Criteria (Stage 1)

The React + TypeScript UI uses a dense dark forensic theme (`#0B1016` canvas, `#121923` panels, monospace tabular numbers for IPs/ports/hex, crisp protocol badges, and explicit status chips for confidence & elevation):

1. **Top Status Rail:** Active session mode (`Idle / Socket-Only`, `Live Npcap [Admin]`, `PCAP Import`), privilege badge, live `pps` / `Mbps`, dropped-packet warning chip (red if `dropped > 0`), and **Start / Stop Capture** + **Import PCAP** controls.
2. **Screen 1 — Live Network Monitor:**
   - Dual-series ingress/egress throughput chart (from live Npcap packets, PCAP timestamps, or `GetIfTable2` aggregate NIC bytes when idle).
   - Sensor health cards: per-adapter Npcap drop status, IP Helper poller status, Sysmon access status (`Active` vs `Unavailable — non-admin`), ring-buffer disk usage.
   - Top talkers by process and remote endpoint (explicit `N/A (no data...)` in `Socket-Only` mode; clickable when capture/import data exists).
3. **Screen 2 — Connection & Process View:**
   - Unified table of live OS sockets (`GetExtendedTcpTable`/`UdpTable`) + captured flows: Interface, Process (`name`, `PID`), Protocol, Local Endpoint, Remote Endpoint, State, Tx/Rx Bytes, Packets, Retransmits, Handshake RTT, Attribution Confidence badge.
   - Clicking any row opens the **Evidence Microscope Drawer** showing: Process ancestry & exe path, Flow summary, Linked DNS resolution, TLS SNI/version/cipher, button to filter Packet Inspector to this flow, Confidence breakdown, and explicit `"N/A (no data)"` for missing fields.
4. **Screen 3 — Packet Inspector:**
   - Filter bar (search by flow ID, adapter, IP, port, protocol, or text).
   - Top pane: color-coded frame table (`#`, timestamp, interface, direction, src -> dst, proto, orig/stored len, info, confidence).
   - Bottom-left pane: expandable decoded protocol tree (Frame/Adapter metadata -> L2 -> L3 -> L4 -> DNS/TLS/HTTP) + **"Deep Decode (TShark)"** button.
   - Bottom-right pane: raw hex + ASCII byte inspector (shows `"L7 payload omitted on disk by Strict Metadata-First privacy mode"` when `stored_len < orig_len`, `"Raw bytes evicted by ring buffer retention"` when `raw_evicted = true`, or `"Source PCAP missing or modified"` if an imported file changed).
5. **Screen 4 — Settings & Audit Logs:**
   - Multi-adapter checklist (friendly name, `\Device\NPF_...`, link type, MAC/IPs), per-adapter/global BPF filter editor with syntax feedback, **Privacy Mode** toggle (`Metadata-First [Default]` vs `Full Payload & URLs`), PCAPNG ring-buffer & SQLite packet-row limits, Clear/Reset session data button, and searchable **Audit Log** table.

---

## 8. Verification & Testing Strategy

1. **Unit Tests (`crates/netpath-core`):**
   - Dissector tests: Ethernet, Npcap Loopback (`DLT_NULL`), Raw IP, IPv4, IPv6, ARP, TCP, UDP, DNS query/response, TLS 1.3 post-quantum `ClientHello` SNI (>256B), HTTP/1.x headers, truncated/malformed frames.
   - Privacy sanitizer tests: verify `MetadataFirst` truncates PCAPNG disk bytes strictly to `L2 + L3 + L4` header length and sets `HttpRequest.path = None`, while `FullPayload` retains full bytes and path.
   - Correlator & storage tests: interface-scoped bidirectional 5-tuple normalization, SYN/SYN-ACK RTT, retransmissions, DNS `Verified`/`Estimated` linking, `Unknown` PID fallback, multi-IDB PCAPNG ring-buffer eviction (`raw_evicted = true` + audit entry), and SQLite round-trips.
2. **Integration Tests (PCAP Fixtures):**
   - Synthetic `.pcapng` fixtures in `fixtures/pcap/` (multi-interface TCP/HTTP, DNS + TLS 1.3 PQ ClientHello, retransmissions, loopback) plus modified/missing-file tamper check for `import_pcap`.
3. **Live Windows Smoke Tests:**
   - Unprivileged `GetExtendedTcpTable`/`GetExtendedUdpTable` + `GetIfTable2` enumeration.
   - Elevated multi-adapter Npcap capture test (loopback + active NIC) verifying real packet capture, `AdapterCaptureStats` reporting, and multi-IDB PCAPNG output.
4. **Frontend Typecheck, Build & UI Verification:**
   - `pnpm tsc --noEmit`, `pnpm build`, `cargo test --workspace`, and `cargo tauri build --debug` verifying all 4 views, PCAP import, Evidence Microscope drawer, and explicit `"N/A (no data)"` states.
