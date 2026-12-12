# NETPATH EXPLORER Stage 1 (Endpoint Explorer MVP) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Stage 1 (Endpoint Explorer MVP) of NETPATH EXPLORER as a Windows 11 Tauri v2 + Rust + React/TypeScript desktop application with unprivileged IP Helper telemetry, batch PCAP/PCAPNG import, elevated multi-adapter Npcap + Sysmon capture over Named Pipe IPC, strict metadata-first privacy defaults, SQLite + PCAPNG ring-buffer storage, and 4 evidence-backed UI views.

**Architecture:** Core domain types, pure-Rust L2–L4/DNS/TLS/HTTP dissectors, privacy sanitizer, interface-scoped 5-tuple flow correlator, SQLite WAL store, PCAPNG ring-buffer writer, and Windows IP Helper / TShark CLI wrappers live in `crates/netpath-core` so all protocol/storage logic is headlessly testable without GUI dependencies. Elevated Npcap multi-adapter capture and Sysmon Event Log reading run in a small `netpath-capture` worker binary over an authenticated local Windows Named Pipe (`\\.\pipe\netpath-capture-<pid>-<nonce>`), while `src-tauri` exposes typed commands and throttled (`<= 4 Hz`) stats events to the React UI.

**Tech Stack:** Rust `1.95.0`, `tauri` `2.x` (`tauri-cli 2.13.0`), `etherparse 0.21`, `pcap 2.5` (Npcap SDK `1.17`), `pcap-file 3.0`, `rusqlite 0.44` (`bundled`), `windows 0.101`, `tokio 1.54`, `serde`/`serde_json 1.0`, `sha2 0.11`, `uuid 1.29`; React `19.3`, TypeScript, Vite `8.4`, Tailwind CSS `4.3`, `@tauri-apps/api 2.13`, `lucide-react`.

**Spec:** [2026-12-12-stage1-endpoint-explorer-design.md](file:///c:/Users/Lab/Desktop/All%20Pro/Whole%20Network%20Chain/docs/superpowers/specs/2026-12-12-stage1-endpoint-explorer-design.md)

## Global Constraints

- Target platform is Windows 11 Pro x64 (`10.0.26200.0`) using MSVC `14.44` and `NPCAP_SDK=C:\Users\Lab\npcap-sdk`.
- Unprivileged launch must work immediately with zero UAC wall (`Idle / Socket-Only` via IP Helper `GetExtendedTcpTable`/`GetExtendedUdpTable`/`GetIfTable2` + `import_pcap`); live raw Npcap capture elevates `netpath-capture.exe` over a single-client Named Pipe with a random 32-byte auth token.
- Nothing falsely claimed: unobserved fields (`PID`, exe path, hostname, direction, handshake RTT) must persist as `None` (`null`) and render as `"Unknown"` or `"N/A (no data)"`.
- Never silently merge flows across adapters: `FlowRecord` keys include `interface_name` so VPN/loopback flows remain distinct from outer physical tunnel flows.
- Never link GPL `libwireshark`; invoke `C:\Program Files\Wireshark\tshark.exe` (or `PATH`) only as an optional user-triggered CLI subprocess with a 5-second timeout labeled `source: "tshark_cli"`.
- Default privacy mode is `MetadataFirst`: dissect full frames in RAM (`snaplen = 16384`), redact `HttpRequest.path = None` in SQLite, and truncate frames written to PCAPNG at the L4 header end (`stored_len <= l4_end_offset`); full frames and HTTP paths persist only when user opts into `FullPayload` (logged in `audit_logs`).
- Bounded storage: global PCAPNG ring buffer defaults to `10 × 50 MB` (`500 MB`) across `%LOCALAPPDATA%\NetpathExplorer\captures\`; segment eviction marks `PacketRecord.raw_evicted = true`, keeps `FlowRecord`/DNS/TLS summaries, logs an `AuditLogEntry`, and SQLite `PacketRecord` rows cap at `250,000` (configurable).

## Review Focus

1. **TLS 1.3 Post-Quantum `ClientHello` (>256 B) SNI extraction:** Chrome/Edge PQ key shares (`X25519MLKEM768`) push SNI well past byte 256; pinned in Task 2 via a >600-byte ClientHello unit test plus short-buffer clamping.
2. **L4-header PCAPNG disk truncation on malformed/variable headers:** IPv4 `ihl < 5`, TCP `doff < 5`, IPv6 extension headers, ARP, and `DLT_NULL` loopback frames must never panic or slice out of bounds; pinned in Task 2.
3. **Multi-adapter overlapping 5-tuples:** Identical `(src, dst, sport, dport, proto)` seen on `Wi-Fi` and `Tailscale` or `Loopback` must remain separate `FlowRecord`s; pinned in Task 3.
4. **Ring-buffer eviction & imported PCAP tampering:** Evicted packets must report `raw_evicted = true` without dropping parent flows, and modified/deleted imported PCAPs must explicitly return `"Source PCAP missing or modified"`; pinned in Task 4.
5. **Unprivileged Windows execution & denied Sysmon ACLs:** Running `Socket-Only` without admin must report `GetIfTable2` throughput, explicit `"Unavailable — requires Administrator"` for Sysmon, and `"N/A (no data...)"` for per-process Top Talkers; pinned in Tasks 5, 6, and 8.

---

### Task 1: Workspace Scaffold, Git Init, and Domain Models (`netpath-core::model`)

**Files:**
- Create: `.gitignore`
- Create: `Cargo.toml`
- Create: `.cargo/config.toml`
- Create: `crates/netpath-core/Cargo.toml`
- Create: `crates/netpath-core/src/lib.rs`
- Create: `crates/netpath-core/src/model.rs`
- Test: `crates/netpath-core/src/model.rs` (`#[cfg(test)] mod tests`)

**Interfaces:**
- Produces: `Confidence`, `Direction`, `PrivacyMode`, `CaptureMode`, `LinkType`, `CaptureSession`, `AdapterCaptureConfig`, `AdapterCaptureStats`, `PacketRecord`, `DecodedLayers`, `FlowRecord`, `DnsEvent`, `TlsSession`, `HttpRequest`, `ProcessRecord`, `SocketSnapshot`, `InterfaceThroughput`, `AuditLogEntry`, `SensorHealth`, `AppSettings`, `PacketReadResult`.

- [ ] **Step 1: Initialize git repository and baseline `.gitignore`**

Run:
```powershell
git init
```
Create `.gitignore` ignoring `/target`, `node_modules/`, `dist/`, `*.db`, `*.db-wal`, `*.db-shm`, `captures/`, and `src-tauri/binaries/*.exe` (keep `fixtures/pcap/` tracked).

- [ ] **Step 2: Create workspace `Cargo.toml`, `.cargo/config.toml`, and `crates/netpath-core/Cargo.toml`**

In `.cargo/config.toml`, configure `[env]` / `[target.x86_64-pc-windows-msvc]` rustflags or `LIB` fallback pointing to `C:\Users\Lab\npcap-sdk\Lib\x64` (and reading `NPCAP_SDK` in build script later) so `pcap 2.5` links cleanly.
In root `Cargo.toml`: `members = ["crates/netpath-core", "crates/netpath-capture", "src-tauri"]` (initially add `crates/netpath-core`, adding the other two members in Tasks 6 and 7 so `cargo test --workspace` compiles cleanly at every commit).

- [ ] **Step 3: Write failing model unit tests in `crates/netpath-core/src/model.rs`**

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_settings_enforce_metadata_first_privacy() {
        let s = AppSettings::default();
        assert_eq!(s.privacy_mode, PrivacyMode::MetadataFirst);
        assert_eq!(s.pcap_segment_max_bytes, 50 * 1024 * 1024);
        assert_eq!(s.pcap_max_segments, 10);
        assert_eq!(s.max_packet_rows, 250_000);
        assert!(s.in_ram_snaplen >= 16_384);
    }

    #[test]
    fn flow_unknown_attribution_defaults_to_none_and_unknown() {
        let f = FlowRecord::new_unattributed("sess-1", "Wi-Fi", "TCP", "10.0.0.2", "1.1.1.1", 50000, 443, 1_000);
        assert_eq!(f.process_id, None);
        assert_eq!(f.process_name, None);
        assert_eq!(f.attribution_confidence, Confidence::Unknown);
    }
}
```

- [ ] **Step 4: Run test to verify it fails**

Run: `cargo test -p netpath-core model::tests`
Expected: FAIL with module/type not found.

- [ ] **Step 5: Implement unified Stage 1 structs and enums in `crates/netpath-core/src/model.rs`**

Implement all serde-annotated domain models matching Spec Section 6 (`#[serde(rename_all = "snake_case")]` for enums, nullable `Option<T>` for unknown fields, explicit `source` and `confidence` fields on every observed entity). Export submodules cleanly from `crates/netpath-core/src/lib.rs`.

- [ ] **Step 6: Run tests and commit**

Run: `cargo test -p netpath-core model::tests`
Expected: PASS (2 passed).
```powershell
git add .gitignore Cargo.toml .cargo/config.toml crates/netpath-core
git commit -m "feat: scaffold workspace and stage 1 evidence models"
```

---

### Task 2: Pure-Rust Packet Dissector & Privacy Sanitizer (`netpath-core::decoder`, `netpath-core::privacy`)

**Files:**
- Create: `crates/netpath-core/src/decoder.rs`
- Create: `crates/netpath-core/src/privacy.rs`
- Modify: `crates/netpath-core/src/lib.rs`
- Test: `crates/netpath-core/src/decoder.rs` & `crates/netpath-core/src/privacy.rs`

**Interfaces:**
- Consumes: `LinkType`, `Direction`, `Confidence`, `PrivacyMode`, `DecodedLayers`, `DnsEvent`, `TlsSession`, `HttpRequest`.
- Produces:
  - `pub struct DissectedFrame { pub l4_end_offset: usize, pub direction: Direction, pub src_mac: Option<String>, pub dst_mac: Option<String>, pub src_ip: Option<String>, pub dst_ip: Option<String>, pub src_port: Option<u16>, pub dst_port: Option<u16>, pub l4_protocol: String, pub app_protocol: Option<String>, pub tcp_flags: Option<u16>, pub seq_num: Option<u32>, pub ack_num: Option<u32>, pub payload_offset: usize, pub payload_sha256: Option<String>, pub summary: String, pub layers: DecodedLayers, pub dns: Option<ParsedDns>, pub tls: Option<ParsedTls>, pub http: Option<ParsedHttp> }`
  - `pub fn dissect_frame(link_type: LinkType, raw: &[u8], local_ips: &[std::net::IpAddr], local_macs: &[String]) -> DissectedFrame`
  - `pub fn sanitize_frame_for_disk(raw: &[u8], l4_end_offset: usize, mode: PrivacyMode) -> Vec<u8>`
  - `pub fn sanitize_http_path(path: Option<String>, mode: PrivacyMode) -> Option<String>`

- [ ] **Step 1: Write failing dissector and privacy sanitizer tests**

Write unit tests in `decoder.rs` and `privacy.rs`:
1. `dissect_ethernet_tcp_http_extracts_l2_to_l7_and_l4_end_offset` — verifies HTTP `GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n` sets `l4_end_offset == 54` (14 Eth + 20 IPv4 + 20 TCP) and extracts `method = "GET"`, `host = Some("example.com")`, `path = Some("/secret?token=abc")`.
2. `dissect_tls13_pq_client_hello_past_256_bytes_extracts_sni` — builds an Ethernet+IPv4+TCP packet containing a synthetic TLS 1.3 ClientHello with a 600-byte padding/key-share extension *before* the `server_name` (`0x0000`) extension (`"pq.example.org"`), asserting `tls.sni == Some("pq.example.org")` and `app_protocol == Some("TLS")`.
3. `dissect_dns_query_and_response_with_compressed_names` — parses DNS name pointers (`0xC0xx`), query name, qtype, rcode, and A/AAAA answer IPs.
4. `dissect_npcap_loopback_dlt_null_and_arp_and_malformed_ihl_doff_never_panics` — verifies 4-byte `DLT_NULL` host-endian AF_INET/AF_INET6 headers, ARP packets (`l4_protocol = "ARP"`), and malformed IPv4 (`ihl = 2`) / TCP (`doff = 1`) headers clamp `l4_end_offset` safely to `raw.len()` without panicking.
5. `metadata_first_truncates_disk_bytes_to_l4_and_redacts_http_path` — verifies `sanitize_frame_for_disk` slices to `54` bytes (zero L7 payload bytes on disk) and `sanitize_http_path` returns `None`, whereas `PrivacyMode::FullPayload` keeps full bytes and the path.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core decoder::tests privacy::tests`
Expected: FAIL with missing functions.

- [ ] **Step 3: Implement `decoder.rs` and `privacy.rs`**

Use `etherparse` (`SlicedPacket::from_ethernet` / `from_ip` after stripping `DLT_NULL` 4-byte family prefix) to decode L2–L4 safely and compute exact `l4_end_offset`. Implement zero-panic pure-Rust L7 scanners for DNS (RFC 1035 with loop-guarded pointer decompression), TLS handshake ClientHello/ServerHello (SNI extension `0x0000`, ALPN `0x0010`, supported_versions `0x002b`, cipher suite), and HTTP/1.x request/status line + `Host`. Compute `Direction` strictly from `local_ips` / `local_macs` (returning `Direction::Loopback` for loopback IPs/`127.0.0.0/8`/`::1` or `DLT_NULL`, `Ingress`/`Egress` when local IP/MAC matches dst/src, else `Direction::Unknown`). Implement `sanitize_frame_for_disk` and `sanitize_http_path` in `privacy.rs`.

- [ ] **Step 4: Run tests and commit**

Run: `cargo test -p netpath-core`
Expected: PASS (all model, decoder, and privacy tests pass).
```powershell
git add crates/netpath-core/src
git commit -m "feat(core): add pure-Rust L2-L7 dissector and metadata-first privacy sanitizer"
```

---

### Task 3: Interface-Scoped Flow Correlator & Attribution Engine (`netpath-core::correlator`)

**Files:**
- Create: `crates/netpath-core/src/correlator.rs`
- Modify: `crates/netpath-core/src/lib.rs`
- Test: `crates/netpath-core/src/correlator.rs`

**Interfaces:**
- Consumes: `DissectedFrame`, `SocketSnapshot`, `ProcessRecord`, `Confidence`, `FlowRecord`, `DnsEvent`.
- Produces:
  - `pub struct SysmonConnectInfo { pub pid: u32, pub image: Option<String>, pub timestamp_ns: i64, pub protocol: String, pub src_ip: String, pub src_port: u16, pub dst_ip: String, pub dst_port: u16 }`
  - `pub struct FlowCorrelator` with:
    - `pub fn new(session_id: String, privacy_mode: PrivacyMode) -> Self`
    - `pub fn update_sockets(&mut self, sockets: &[SocketSnapshot], processes: &[ProcessRecord])`
    - `pub fn ingest_sysmon_connect(&mut self, ev: SysmonConnectInfo)`
    - `pub fn ingest_packet(&mut self, interface_name: &str, timestamp_ns: i64, orig_len: u32, frame: &DissectedFrame, pcap_file: &str, pcap_packet_index: u32, stored_len: u32, source: &str) -> CorrelatedOutput`

- [ ] **Step 1: Write failing correlator tests**

Write tests in `crates/netpath-core/src/correlator.rs`:
1. `same_five_tuple_on_two_interfaces_produces_distinct_flows` — ingest packets for `10.0.0.2:50000 -> 198.51.100.1:443` on `"Wi-Fi"` and `"Tailscale"`; assert two distinct `FlowRecord`s exist with different `flow_id` and `interface_name`.
2. `syn_and_syn_ack_compute_handshake_rtt_and_retransmits` — ingest TCP SYN at `t=10_000_000 ns`, SYN-ACK at `t=35_000_000 ns` (`25.0 ms`), plus duplicate sequence data packet; assert `handshake_rtt_ms == Some(25.0)` and `retransmits == 1`.
3. `dns_answer_links_to_subsequent_flow_with_verified_or_estimated_confidence` — ingest DNS response for `api.example.com -> 93.184.216.34` and subsequent TCP flow to `93.184.216.34:443`; assert `dns_event_id` is populated with `Confidence::Verified` when PID matches and `Confidence::Estimated` when PID is `None`.
4. `missing_socket_leaves_pid_none_and_confidence_unknown` — ingest TCP packet without matching socket/Sysmon event; assert `process_id == None` and `attribution_confidence == Confidence::Unknown`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core correlator::tests`
Expected: FAIL with missing `FlowCorrelator`.

- [ ] **Step 3: Implement `crates/netpath-core/src/correlator.rs`**

Canonicalize bidirectional endpoints `(min_ep, max_ep)` alongside `interface_name` and `protocol` for the flow key while preserving initiator `(src_ip, src_port) -> (dst_ip, dst_port)` from the first observed SYN or packet. Track highest seen TCP sequence per direction for retransmit detection, SYN/SYN-ACK delta for `handshake_rtt_ms`, TCP state (`SYN_SENT`, `ESTABLISHED`, `FIN_WAIT`, `RESET`, `CLOSED`), bounded recent DNS answer cache (5-minute TTL), and exact 5-tuple / listener socket lookup + Sysmon fallback for process attribution.

- [ ] **Step 4: Run tests and commit**

Run: `cargo test -p netpath-core`
Expected: PASS.
```powershell
git add crates/netpath-core/src
git commit -m "feat(core): add interface-scoped flow correlator and attribution engine"
```

---

### Task 4: Multi-IDB PCAPNG Ring Buffer, SQLite WAL Store, and Batch PCAP Import (`netpath-core::storage`, `netpath-core::pcap_io`)

**Files:**
- Create: `crates/netpath-core/src/storage.rs`
- Create: `crates/netpath-core/src/pcap_io.rs`
- Create: `crates/netpath-core/tests/fixtures_integration.rs`
- Create: `fixtures/pcap/` (generated deterministically by a helper or checked-in binary `.pcapng` fixtures created via `pcap-file` test builder)
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Consumes: `model::*`, `DissectedFrame`, `FlowCorrelator`, `sanitize_frame_for_disk`.
- Produces:
  - `pub struct SqliteStore` (`open(path)`, `upsert_session`, `flush_batch`, `evict_pcap_file`, `enforce_packet_row_cap`, `append_audit`, `list_sessions`, `list_flows`, `get_flow_evidence`, `list_packets`, `get_packet_by_id`, `list_audit_logs`, `get_settings`, `save_settings`, `reset_session_data`, `get_dashboard_snapshot`)
  - `pub struct PcapngRingWriter` (`new(dir, max_segment_bytes, max_segments)`, `register_interface(name, link_type) -> u32`, `write_packet(iface_idx, ts_ns, raw_bytes) -> WriteOutcome { file_path, packet_index, evicted_files }`)
  - `pub fn import_pcap_file(path: &Path, store: &SqliteStore, privacy_mode: PrivacyMode) -> Result<CaptureSession, CoreError>`
  - `pub fn read_packet_bytes(packet: &PacketRecord, session: &CaptureSession) -> PacketReadResult`

- [ ] **Step 1: Write failing storage, ring-buffer eviction, and PCAP import/tamper tests**

Write tests in `crates/netpath-core/tests/fixtures_integration.rs` and module tests:
1. `ring_buffer_eviction_marks_raw_evicted_keeps_flows_and_audits` — configure `PcapngRingWriter` with `max_segment_bytes = 512`, `max_segments = 2`; write enough packets to trigger rotation and eviction; call `store.evict_pcap_file`; assert evicted packets have `raw_evicted == true`, `read_packet_bytes` returns `PacketReadResult::Evicted`, parent `FlowRecord` still exists in SQLite, and `audit_logs` contains an eviction entry.
2. `packet_row_cap_prunes_oldest_packets_preserving_flows` — set `max_packet_rows = 5`, insert 8 packets; assert `packets` table count is `5` (oldest 3 pruned) while `flows` count remains intact.
3. `import_pcap_multi_interface_and_detects_modified_source` — write a synthetic multi-IDB `.pcapng` fixture (`Wi-Fi` + `Loopback` + HTTP + DNS + TLS 1.3 PQ ClientHello + TCP retransmit), call `import_pcap_file`, assert `CaptureSession.mode == CaptureMode::PcapImport`, flows/DNS/TLS/HTTP rows exist with expected `Confidence`, and `read_packet_bytes` succeeds; then append 1 byte to a temp copy of the fixture and assert `read_packet_bytes` returns `PacketReadResult::SourceMissingOrModified`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core --test fixtures_integration`
Expected: FAIL with missing `storage` / `pcap_io`.

- [ ] **Step 3: Implement `storage.rs` and `pcap_io.rs`, plus generate checked-in sample `.pcapng` fixtures in `fixtures/pcap/`**

Implement SQLite schema with WAL mode (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`), foreign-key-safe updates, indexed queries (`session_id`, `flow_id`, `timestamp_ns`, `src_ip`, `dst_ip`, `l4_protocol`), `PcapngRingWriter` using `pcap-file` `PcapNgWriter` supporting multiple Interface Description Blocks (`InterfaceDescriptionBlock` per registered adapter), and batch `import_pcap_file` parsing both `.pcap` and `.pcapng` formats with `sha256` + file length verification. Also generate clean sample fixtures in `fixtures/pcap/sample_web_tls_retransmit.pcapng` so both automated tests and manual UI testing have ready fixtures.

- [ ] **Step 4: Run tests and commit**

Run: `cargo test -p netpath-core`
Expected: PASS.
```powershell
git add crates/netpath-core fixtures/pcap
git commit -m "feat(core): add SQLite WAL store, multi-IDB PCAPNG ring buffer, and PCAP import"
```

---

### Task 5: Windows Unprivileged Telemetry & Optional TShark CLI (`netpath-core::win_telemetry`, `netpath-core::tshark`)

**Files:**
- Create: `crates/netpath-core/src/win_telemetry.rs`
- Create: `crates/netpath-core/src/tshark.rs`
- Modify: `crates/netpath-core/Cargo.toml`
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Consumes: `SocketSnapshot`, `ProcessRecord`, `InterfaceThroughput`, `PacketRecord`, `CaptureSession`.
- Produces:
  - `pub fn poll_sockets_and_processes() -> Result<(Vec<SocketSnapshot>, Vec<ProcessRecord>), CoreError>`
  - `pub fn poll_interface_counters() -> Result<Vec<InterfaceThroughput>, CoreError>`
  - `pub fn inspect_packet_with_tshark(pcap_path: &Path, packet_index: u32, expected_sha256: Option<&str>, expected_len: Option<u64>) -> Result<serde_json::Value, CoreError>`

- [ ] **Step 1: Write failing Windows telemetry and TShark tests**

Write tests:
1. `unprivileged_ip_helper_returns_process_map_and_if_table` — calls `poll_sockets_and_processes()` and `poll_interface_counters()` on Windows; asserts `processes` is non-empty (includes current test PID) and `poll_interface_counters()` returns at least one active/loopback interface with valid counters.
2. `tshark_cli_decodes_fixture_frame_and_rejects_modified_file` — calls `inspect_packet_with_tshark` on `fixtures/pcap/sample_web_tls_retransmit.pcapng` frame `1` (`C:\Program Files\Wireshark\tshark.exe`); asserts JSON contains `"_source"` / `"layers"` and rejects tampered `expected_sha256` with `CoreError::SourceMissingOrModified`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core win_telemetry::tests tshark::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `win_telemetry.rs` and `tshark.rs`**

In `win_telemetry.rs`, use `windows` crate Win32 APIs:
- `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) & `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) for both `AF_INET` and `AF_INET6`.
- `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` for PID, parent PID, exe path, name (falling back to `None` cleanly if access denied on SYSTEM/PPL processes).
- `GetIfTable2` + `FreeMibTable` for interface `Alias`, `InOctets`, `OutOctets`, `OperStatus` (and local IP enumeration via `GetAdaptersAddresses` for `Direction` matching).
In `tshark.rs`, verify optional `expected_sha256`/`expected_len`, locate `C:\Program Files\Wireshark\tshark.exe` or `PATH`, run `tshark -r <file> -Y "frame.number == <idx>" -T json` with 5-second timeout, and return tagged JSON.

- [ ] **Step 4: Run tests and commit**

Run: `cargo test -p netpath-core`
Expected: PASS.
```powershell
git add crates/netpath-core
git commit -m "feat(core): add Windows IP Helper telemetry and on-demand TShark CLI decoder"
```

---

### Task 6: Privileged Multi-Adapter Capture Worker (`crates/netpath-capture`) & Named Pipe IPC

**Files:**
- Modify: `Cargo.toml` (add `crates/netpath-capture` to workspace)
- Create: `crates/netpath-core/src/ipc.rs`
- Create: `crates/netpath-capture/Cargo.toml`
- Create: `crates/netpath-capture/build.rs` (resolves `NPCAP_SDK` / `C:\Users\Lab\npcap-sdk\Lib\x64` for `pcap`)
- Create: `crates/netpath-capture/src/main.rs`
- Create: `crates/netpath-capture/src/npcap_worker.rs`
- Create: `crates/netpath-capture/src/sysmon.rs`

**Interfaces:**
- Consumes: `AdapterCaptureConfig`, `AdapterCaptureStats`, `LinkType`, `SysmonConnectInfo`.
- Produces:
  - `netpath_core::ipc::{PipeHandshake, PipeControl, PipeEvent, write_frame, read_frame}` (length-prefixed JSON frames over Windows Named Pipe).
  - `netpath_core::ipc::list_npcap_adapters() -> Result<Vec<AdapterInfo>, CoreError>` (or inside `netpath-capture` + `netpath-core` shared helper so Settings UI can enumerate adapters unprivileged!).
  - `netpath-capture.exe` CLI accepting `--pipe <name> --token-file <path>`, authenticating with 32-byte token, opening concurrent Npcap capture threads per adapter (`snaplen = 16384`), emitting `RawFrame`, `AdapterStats` (every 500 ms), and optional Sysmon events (`Event ID 1, 3, 22`).

- [ ] **Step 1: Write failing IPC & Sysmon XML parser tests**

Write unit tests:
1. `pipe_handshake_rejects_wrong_token_and_accepts_valid_token` — spins up an in-process Windows Named Pipe server & client in tokio test; verifies bad token closes/errors and valid token exchanges `PipeEvent::Ready` + `PipeControl::Stop`.
2. `parse_sysmon_xml_extracts_event_1_3_and_22` — parses realistic Windows Sysmon Event XML strings for Event ID 1 (`ProcessCreate`), Event ID 3 (`NetworkConnect`), and Event ID 22 (`DnsQuery`) into typed structs; verifies missing optional attributes become `None`.
3. `list_npcap_adapters_detects_installed_npcap_devices` — calls `pcap::Device::list()` on this host and asserts at least 1 adapter (`NPF_Loopback` or NIC) is discovered.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core ipc::tests; cargo test -p netpath-capture`
Expected: FAIL.

- [ ] **Step 3: Implement `ipc.rs` and `crates/netpath-capture`**

Implement length-prefixed framing (`u32` LE + JSON payload), `AdapterInfo` listing (`pcap::Device::list()` mapping `Linktype` to `LinkType` and flagging unsupported DLTs explicitly), multi-threaded Npcap capture (`pcap::Capture::from_device(dev).promisc(cfg.promisc).snaplen(16384).timeout(200).open()` + per-adapter `filter()` validation returning explicit BPF compile error to UI), periodic `cap.stats()` reporting `ps_recv`/`ps_drop`/`ps_ifdrop`, and non-fatal Sysmon Win32 `EvtSubscribe` listener (`Microsoft-Windows-Sysmon/Operational`, reporting `"Unavailable — requires Administrator"` to host if `ERROR_ACCESS_DENIED` rather than failing Npcap capture).

- [ ] **Step 4: Run tests and commit**

Run: `cargo test -p netpath-core -p netpath-capture`
Expected: PASS.
```powershell
git add Cargo.toml crates/netpath-core crates/netpath-capture
git commit -m "feat(capture): add elevated multi-adapter Npcap and Sysmon worker over Named Pipe IPC"
```

---

### Task 7: Tauri v2 Backend Host (`src-tauri`) & Typed Commands

**Files:**
- Modify: `Cargo.toml` (add `src-tauri` to workspace)
- Create: `src-tauri/Cargo.toml`
- Create: `src-tauri/build.rs`
- Create: `src-tauri/tauri.conf.json`
- Create: `src-tauri/capabilities/default.json`
- Create: `src-tauri/icons/` (generated minimal icon set via `cargo tauri icon` or valid RGBA PNG/ICO)
- Create: `src-tauri/src/lib.rs`
- Create: `src-tauri/src/main.rs`
- Create: `src-tauri/src/state.rs`
- Create: `src-tauri/src/commands.rs`

**Interfaces:**
- Consumes: `netpath_core::*`, `netpath-capture.exe` sibling binary path.
- Produces Tauri `#[tauri::command]` endpoints:
  - `get_dashboard_snapshot(session_id: Option<String>)`
  - `list_sessions()`
  - `list_flows(session_id: Option<String>, filter: FlowFilter)`
  - `get_flow_evidence(flow_id: String)`
  - `list_packets(session_id: Option<String>, filter: PacketFilter)`
  - `get_packet_detail(packet_id: String)`
  - `deep_decode_packet_tshark(packet_id: String)`
  - `import_pcap(path: String)`
  - `list_adapters()`
  - `start_capture(adapters: Vec<AdapterCaptureConfig>)`
  - `stop_capture()`
  - `list_audit_logs(limit: Option<u32>)`
  - `get_settings()` / `update_settings(settings: AppSettings)`
  - `reset_session_data()`

- [ ] **Step 1: Write failing `src-tauri` state/command integration test**

In `src-tauri/src/state.rs` (`#[cfg(test)] mod tests`), test `AppState::new_in_temp_dir`:
1. `import_pcap_populates_flows_packets_evidence_and_audit_log` — imports `fixtures/pcap/sample_web_tls_retransmit.pcapng`, verifies `list_flows`, `get_flow_evidence`, `get_packet_detail` (verifying `MetadataFirst` vs `FullPayload` state and hex bytes), and `list_audit_logs` records `"import_pcap"`.
2. `get_dashboard_snapshot_when_idle_reports_honest_sensor_health_and_if_table` — checks that without elevated capture running, `capture_mode == "socket_only"`, `sysmon_status` accurately reflects privilege status (`Active` or `Unavailable — requires Administrator`), and interface throughput comes from `iphelper_if_table`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p netpath-explorer-tauri`
Expected: FAIL.

- [ ] **Step 3: Implement `src-tauri` host, 500 ms IP Helper poller, Named Pipe server + UAC `ShellExecuteW("runas")` spawner, and throttled `<= 4 Hz` `capture://stats` emitter**

Ensure `tauri.conf.json` configures `productName: "NETPATH EXPLORER"`, dark window defaults (`1440x900`, min `1024x680`), `tauri-plugin-dialog` for native `.pcap`/`.pcapng` file picker, and builds `netpath-capture.exe` alongside `src-tauri` (or invokes sibling target/bundle binary). Ensure `stop_capture` cleanly tears down pipe + child process on window exit (`RunEvent::Exit`).

- [ ] **Step 4: Run tests and `cargo check` across workspace, then commit**

Run: `cargo test --workspace`
Expected: PASS.
```powershell
git add Cargo.toml src-tauri
git commit -m "feat(tauri): add Tauri v2 backend host, IPC orchestration, and commands"
```

---

### Task 8: React + TypeScript Forensic UI (`src/`) & End-to-End Verification

**Files:**
- Create: `package.json`
- Create: `tsconfig.json`
- Create: `vite.config.ts`
- Create: `index.html`
- Create: `src/main.tsx`
- Create: `src/index.css`
- Create: `src/types/netpath.ts`
- Create: `src/api/tauri.ts`
- Create: `src/App.tsx`
- Create: `src/components/TopStatusRail.tsx`
- Create: `src/components/LiveMonitorView.tsx`
- Create: `src/components/ConnectionsView.tsx`
- Create: `src/components/EvidenceMicroscopeDrawer.tsx`
- Create: `src/components/PacketInspectorView.tsx`
- Create: `src/components/SettingsAuditView.tsx`

**Interfaces:**
- Consumes: Tauri commands & `capture://stats` / `capture://error` events defined in Task 7 via `src/api/tauri.ts` and matching `src/types/netpath.ts`.
- Produces: Complete 4-screen dark forensic UI (`#0B1016` canvas, `#121923` cards, tabular monospace telemetry, explicit confidence badges and `"N/A (no data)"` states, privacy truncation & eviction notices).

- [ ] **Step 1: Initialize frontend config (`package.json`, `tsconfig.json`, `vite.config.ts`, `index.html`, `src/index.css`) and install npm dependencies**

Run `pnpm install` with `react`, `react-dom`, `@tauri-apps/api`, `@tauri-apps/plugin-dialog`, `lucide-react`, and devDeps `typescript`, `vite`, `@vitejs/plugin-react`, `@tailwindcss/vite`, `tailwindcss`, `@types/react`, `@types/react-dom`.

- [ ] **Step 2: Create typed API contract (`src/types/netpath.ts`, `src/api/tauri.ts`) and build the 4 screens + Evidence Microscope drawer**

Implement:
- `TopStatusRail`: session selector (`Live` / imported sessions), mode badge (`Idle / Socket-Only`, `Live Npcap [Admin]`, `PCAP Import`), privilege badge, live `pps` / `Mbps`, red dropped-packet alert chip whenever `packets_dropped + if_dropped > 0`, **Start / Stop Capture**, and **Import PCAP** file picker.
- `LiveMonitorView`: dual-series SVG ingress/egress chart (time-windowed for PCAP import vs rolling 60s live/NIC counters), 4 sensor health cards (Npcap, IP Helper, Sysmon, PCAPNG ring buffer), Top Talkers by process/remote (displaying explicit `"N/A (no data — start Live Npcap Capture or import PCAP for per-process byte counters)"` in `Socket-Only` mode).
- `ConnectionsView` + `EvidenceMicroscopeDrawer`: merged live sockets + flows table (`Interface`, `Process/PID`, `Proto`, `Local -> Remote`, `State`, `Tx/Rx`, `Packets`, `Retrans`, `RTT`, `Confidence`) and slide-over Evidence Microscope showing process lineage, DNS resolution, TLS SNI/version/cipher, HTTP metadata, confidence rationale, `"N/A (no data)"` for missing fields, and `"Inspect Packets ->"` cross-link.
- `PacketInspectorView`: filter bar (`flow_id`, `interface`, `ip`, `port`, `proto`, text), protocol-colored frame table, expandable layer dissection tree + **"Deep Decode (TShark)"** button, and 16-byte-per-row hex/ASCII viewer surfacing explicit privacy (`L7 payload omitted on disk by Strict Metadata-First privacy mode`), eviction, and source tamper banners.
- `SettingsAuditView`: multi-adapter checklist with link types & MAC/IPs, per-adapter/global BPF filter input, `MetadataFirst` vs `FullPayload` toggle, ring-buffer size & max packet-row inputs, Clear/Reset session data button, and searchable Audit Log table.

- [ ] **Step 3: Run frontend typecheck, frontend build, Rust workspace tests, and Tauri debug bundle build**

Run:
```powershell
pnpm tsc --noEmit
pnpm build
cargo test --workspace
cargo build --bin netpath-capture
cargo tauri build --debug --no-bundle
```
Expected: All commands exit 0 with zero TypeScript errors, zero Rust test failures, and built `netpath-capture.exe` + `netpath-explorer.exe` binaries.

- [ ] **Step 4: Live application verification & commit**

Run the debug desktop binary briefly or `cargo tauri dev` smoke check, verify unprivileged startup renders Monitor (`GetIfTable2`), live OS sockets (`GetExtendedTcpTable`), PCAP fixture import (`fixtures/pcap/sample_web_tls_retransmit.pcapng`), Evidence Microscope drawer, Packet Inspector hex/TShark decode, and Settings/Audit view, then commit:
```powershell
git add package.json pnpm-lock.yaml tsconfig.json vite.config.ts index.html src docs/superpowers/plans
git commit -m "feat(ui): implement stage 1 Endpoint Explorer React frontend and verify end-to-end build"
```
