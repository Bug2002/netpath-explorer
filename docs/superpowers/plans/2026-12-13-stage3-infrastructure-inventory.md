# Stage 3 (Infrastructure Inventory) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add passive wire-level LLDP/CDP dissection, pure-Rust SNMPv2c device/interface polling, local JSON/CSV CMDB asset inventory correlation, SQLite `v3` persistence, port-level topology synthesis, and the Stage 3 React Inventory & Interface UI to NETPATH EXPLORER.

**Architecture:** Extend `netpath-core` (`model`, `decoder`, `correlator`, new `snmp` + `inventory`, `storage`, `topology`) using zero C/OpenSSL dependencies and bounds-safe parsing, wire 8 new unprivileged Tauri IPC commands (`src-tauri`) with secret-masked audit logs, and expose an `Inventory` tab plus upgraded device profile/port tables in React.

**Tech Stack:** Rust 1.95 (`etherparse`, `csv`, `rusqlite`, `std::net::UdpSocket`), Tauri v2, React 19, TypeScript, Tailwind CSS, `@tauri-apps/plugin-dialog`.

**Spec:** [2026-12-13-stage3-infrastructure-inventory-design.md](file:///c:/Users/Lab/Desktop/All%20Pro/Whole%20Network%20Chain/docs/superpowers/specs/2026-12-13-stage3-infrastructure-inventory-design.md)

## Global Constraints

- **Unprivileged default execution:** Passive PCAP LLDP/CDP parsing, SNMPv2c UDP polling (`std::net::UdpSocket`), and JSON/CSV CMDB imports operate without Administrator privileges.
- **Zero external C/CLI SNMP dependencies:** Use pure-Rust `csv` (`1.3`) + ~220 LOC pure-Rust ASN.1/BER UDP SNMPv2c codec; never spawn `snmpwalk.exe`.
- **No blind subnet scanning:** Poll only `SnmpTargetConfig` targets explicitly added and triggered by the user.
- **Strict anti-fabrication:** Unknown switch ports, VLANs, duplex, and speeds remain `None`/`Unknown`; CMDB records unobserved on the wire show `"Inventory Only (Unobserved on Wire)"` with `Confidence::Estimated`.
- **Secret hygiene:** Mask SNMP `community` strings (`"***"`) in all `audit_logs` and never echo community credentials in error messages or UI text fields.
- **Quality gate:** `pnpm build`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, and `cargo tauri build --debug --no-bundle` must all pass with zero warnings.

## Review Focus

1. **Malformed or looping LLDP/CDP TLVs:** LLDP TLVs with zero length (`len == 0` non-End PDU) or CDP TLVs with `len < 4` or truncated beyond frame bounds must terminate cleanly without panicking or infinite looping (pinned in **Task 2**).
2. **Buggy SNMP agent non-advancing/looping OID or bad BER tag:** `GETNEXT`/`GETBULK` walks must reject non-increasing OIDs and cap table walks at `512` rows per OID prefix without hanging (pinned in **Task 3**).
3. **CSV BOM, quoted fields, and multi-format MAC normalization:** Windows/Excel UTF-8 BOM CSV headers, quoted commas, Cisco `aabb.ccdd.eeff` dot-hex MACs, and `aa-bb-cc-dd-ee-ff` dash MACs must parse cleanly to normalized lowercase `aa:bb:cc:dd:ee:ff` while rejecting empty files (`CoreError::InvalidConfig`) (pinned in **Task 4**).
4. **SQLite `v2 -> v3` migration & `reset_session_data` boundary:** Upgrading an existing `user_version = 2` DB preserves Stage 1 & 2 data intact; `reset_session_data` clears `l2_discoveries` and `device_interfaces` while keeping `snmp_targets`, `inventory_assets`, `settings`, and `audit_logs` (pinned in **Task 5**).
5. **SNMP community masking & topology deduplication:** Saving or polling an SNMP target stores `"community_masked": "***"` in `audit_logs` (never plaintext community), and CMDB/LLDP/SNMP enrichment merges cleanly onto matching MAC/IP devices without duplicate nodes (pinned in **Task 5**).

---

### Task 1: Stage 3 Models & CSV Workspace Dependency

**Files:**
- Modify: `Cargo.toml:10-25`
- Modify: `crates/netpath-core/Cargo.toml:8-22`
- Modify: `crates/netpath-core/src/model.rs` (around `DeviceType`, `Device`, `LinkRecord`, plus new Stage 3 structs & `normalize_mac_address` helper)
- Modify: `crates/netpath-core/src/storage.rs` / `topology.rs` only if struct literal updates need `..` / defaults

**Interfaces:**
- Produces:
  - `DeviceType::{Switch, AccessPoint, Firewall}`
  - Extended `Device` (`serial_number`, `firmware`, `site`, `rack`, `uptime_seconds` with `#[serde(default)]`)
  - Extended `LinkRecord` (`src_port`, `dst_port`, `vlan_id`, `speed_bps` with `#[serde(default)]`)
  - `L2DiscoveryProtocol`, `ParsedL2Discovery`, `L2DiscoveryEvent`, `DeviceInterface`, `SnmpTargetConfig`, `SnmpPollResult`, `InventoryAsset`
  - `pub fn normalize_mac_address(raw: &str) -> Option<String>` in `model.rs`

- [ ] **Step 1: Add `csv = "1.3"` to `Cargo.toml` and `crates/netpath-core/Cargo.toml`**
- [ ] **Step 2: Write failing unit tests in `crates/netpath-core/src/model.rs` (`stage3_models_round_trip_backwards_compat_and_mac_normalization`)**

```rust
#[test]
fn stage3_models_round_trip_backwards_compat_and_mac_normalization() {
    let old_dev_json = r#"{"device_id":"d1","device_type":"gateway","name":null,"vendor":null,"model":null,"mac_addresses":[],"ips":["192.168.1.1"],"rdns_hostname":null,"asn":null,"as_org":null,"country":null,"discovery_method":"iphelper","confidence":"verified","first_seen_ns":1,"last_seen_ns":2,"missing_notes":[]}"#;
    let dev: Device = serde_json::from_str(old_dev_json).unwrap();
    assert_eq!(dev.serial_number, None);
    assert_eq!(normalize_mac_address("AABB.CCDD.EEFF").as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(normalize_mac_address("00-15-5D-01-02-03").as_deref(), Some("00:15:5d:01:02:03"));
    assert_eq!(normalize_mac_address("not-a-mac"), None);
}
```

- [ ] **Step 3: Run test to verify RED** (`cargo test -p netpath-core --lib -- stage3_models_round_trip`)
- [ ] **Step 4: Add Stage 3 types/fields and `normalize_mac_address` in `crates/netpath-core/src/model.rs`, updating existing struct literals cleanly**
- [ ] **Step 5: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`** — verify GREEN & zero warnings.
- [ ] **Step 6: Commit** `feat(core): add Stage 3 infrastructure inventory models and csv dependency`

---

### Task 2: Passive LLDP & CDP Frame Dissection + Flow Correlation

**Files:**
- Modify: `crates/netpath-core/src/decoder.rs` (`DissectedFrame`, `DissectState`, LLDP `0x88cc` parser, `802.3` LLC/SNAP CDP `0x2000` parser)
- Modify: `crates/netpath-core/src/correlator.rs` (`CorrelatedOutput` gains `l2_discovery: Option<L2DiscoveryEvent>`, populated in `process_dissected`)
- Modify: `crates/netpath-core/src/storage.rs` / `src-tauri/src/state.rs` (if tests construct `CorrelatedOutput` literally)

**Interfaces:**
- Consumes: `L2DiscoveryProtocol`, `ParsedL2Discovery`, `L2DiscoveryEvent` from `model.rs`
- Produces:
  - `DissectedFrame.l2_discovery: Option<ParsedL2Discovery>`
  - `CorrelatedOutput.l2_discovery: Option<L2DiscoveryEvent>`

- [ ] **Step 1: Write failing tests in `decoder::tests` (`dissect_lldp_and_cdp_frames_and_reject_truncated_malformed_tlvs`) and `correlator::tests` (`correlator_emits_l2_discovery_event_for_lldp_packet`)**
  - Verify LLDP (`0x88cc`) extracts `chassis_id`, `port_id`, `system_name`, `management_ip`, `native_vlan` (`802.1` OUI `00:80:c2`), and pushes `"LLDP"` `ProtocolLayer`.
  - Verify CDP (`802.3` length + `AA AA 03 00 00 0C 20 00` to `01:00:0c:cc:cc:cc`) extracts `Device ID`, `Port ID`, `Platform`, `Native VLAN`, management IP, and pushes `"CDP"` `ProtocolLayer`.
  - **Review Focus test:** Feed zero-length looping LLDP TLV (`0x02 0x00`), CDP TLV with `len = 2` (`< 4`), and truncated 16-byte frames; assert zero panics and bounded termination.
- [ ] **Step 2: Run tests to verify RED** (`cargo test -p netpath-core --lib -- dissect_lldp`)
- [ ] **Step 3: Implement `decode_lldp_payload`, `decode_cdp_frame` (checked before `LaxSlicedPacket::from_ethernet` when `dst_mac == 01:00:0c:cc:cc:cc` and `raw[12..14] <= 1500`), and `CorrelatedOutput.l2_discovery` mapping**
- [ ] **Step 4: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`** — verify GREEN.
- [ ] **Step 5: Commit** `feat(decoder): dissect LLDP and CDP link-layer frames into discovery events`

---

### Task 3: Pure-Rust SNMPv2c ASN.1/BER Poller

**Files:**
- Create: `crates/netpath-core/src/snmp.rs`
- Modify: `crates/netpath-core/src/lib.rs` (export `pub mod snmp; pub use snmp::*;`)

**Interfaces:**
- Consumes: `SnmpTargetConfig`, `SnmpPollResult`, `Device`, `DeviceInterface`, `L2DiscoveryEvent`, `DeviceType`, `Confidence`, `CoreError`
- Produces:
  - `pub fn poll_snmp_target(target: &SnmpTargetConfig) -> Result<SnmpPollResult, CoreError>`
  - `pub const MAX_SNMP_WALK_ROWS: usize = 512;`

- [ ] **Step 1: Write failing tests in `snmp::tests`**
  - `loopback_snmpv2c_poller_reads_system_if_mib_and_high_speed_counters`: spins up a local `UdpSocket` mock SNMPv2c agent on `127.0.0.1:0` responding to `MIB-II` (`sysDescr`, `sysUpTime`, `sysName`), `IF-MIB` (`ifDescr`, `ifPhysAddress`, `ifSpeed`, `ifHighSpeed = 10000` Mbps -> `10_000_000_000` bps, `ifAdminStatus`, `ifOperStatus`, `ifInErrors`, `ifOutErrors`), and `LLDP-MIB` `lldpRemSysName`/`lldpRemPortId`. Verifies returned `Device` (`DeviceType::Switch`), `interfaces`, and `lldp_neighbors`.
  - `snmp_poller_rejects_looping_oid_and_sanitizes_errors_without_community`: **Review Focus test** — mock agent replies with identical non-advancing OID on `GetNext`, plus test timeout error string asserting plaintext community string is NEVER present in `Err(...)` message.
- [ ] **Step 2: Run tests to verify RED** (`cargo test -p netpath-core --lib -- snmp::tests`)
- [ ] **Step 3: Implement pure-Rust BER codec (`encode_oid`, `decode_tlv`, SNMPv2c `GetRequest` & `GetNextRequest` / `GetBulkRequest`) + `poll_snmp_target` (`std::net::UdpSocket`, strict `MAX_SNMP_WALK_ROWS = 512` + monotonic OID check, community excluded from error text)**
- [ ] **Step 4: Run `cargo test -p netpath-core --lib -- snmp::tests` & workspace clippy** — verify GREEN.
- [ ] **Step 5: Commit** `feat(core): add pure-Rust unprivileged SNMPv2c BER poller`

---

### Task 4: Local CMDB / Asset Inventory Importer

**Files:**
- Create: `crates/netpath-core/src/inventory.rs`
- Modify: `crates/netpath-core/src/lib.rs` (export `pub mod inventory; pub use inventory::*;`)

**Interfaces:**
- Consumes: `InventoryAsset`, `DeviceType`, `CoreError`, `normalize_mac_address` from `model.rs`; `csv` crate
- Produces:
  - `pub fn parse_inventory_file(path: &Path) -> Result<Vec<InventoryAsset>, CoreError>`

- [ ] **Step 1: Write failing tests in `inventory::tests`**
  - `parses_utf8_bom_csv_and_json_inventories_and_normalizes_macs`: **Review Focus test** — parses a UTF-8 BOM CSV with quoted descriptions (`"Core, Rack A"`), Cisco dot-hex MAC `aabb.ccdd.eeff`, `Switch` role, and valid IPv4/IPv6; parses a JSON array; asserts normalized MAC `"aa:bb:cc:dd:ee:ff"` and empty/bad file returns `Err(CoreError::InvalidConfig(_))`.
- [ ] **Step 2: Run test to verify RED** (`cargo test -p netpath-core --lib -- inventory::tests`)
- [ ] **Step 3: Implement `parse_inventory_file` (strip UTF-8 BOM, flexible header aliases e.g. `mac`/`mac_address`, `ip`/`ip_address`, `type`/`device_type`, `serial`/`serial_number`)**
- [ ] **Step 4: Run test & clippy** — verify GREEN.
- [ ] **Step 5: Commit** `feat(core): add local JSON and CSV CMDB asset inventory parser`

---

### Task 5: SQLite `v3` Migration, Port-Level Topology Builder & `src-tauri` Orchestration

**Files:**
- Modify: `crates/netpath-core/src/storage.rs` (`v3` migration, `l2_discoveries` inside `flush_batch_conn`, `snmp_targets`, `device_interfaces`, `inventory_assets`, `reset_session_data`)
- Modify: `crates/netpath-core/src/topology.rs` (`TopologyBuildInput` gains `l2_discoveries`, `device_interfaces`, `inventory_assets`; merges switches/APs/CMDB; emits `src_port`/`dst_port`/`vlan_id`/`speed_bps` links; marks CMDB-only assets `"Inventory Only (Unobserved on Wire)"`)
- Modify: `src-tauri/src/{state.rs,commands.rs,lib.rs}` (8 Stage 3 commands, masked community in `audit_logs`, semaphore guard on `poll_snmp_target`)

**Interfaces:**
- Consumes: Stage 1–3 models, `snmp::poll_snmp_target`, `inventory::parse_inventory_file`, `decoder::dissect_frame`
- Produces:
  - `SqliteStore`: `list_l2_discoveries`, `save_snmp_target`, `list_snmp_targets`, `delete_snmp_target`, `upsert_device_interfaces`, `list_device_interfaces`, `replace_inventory_assets`, `list_inventory_assets`
  - Tauri commands: `list_l2_discoveries`, `save_snmp_target`, `list_snmp_targets`, `delete_snmp_target`, `poll_snmp_target`, `import_inventory_file`, `list_inventory_assets`, `list_device_interfaces`

- [ ] **Step 1: Write failing tests (`storage::tests::sqlite_v3_migration_preserves_v2_data_and_persists_stage3_tables`, `topology::tests::topology_merges_lldp_snmp_and_cmdb_without_duplicating_switch`, `src-tauri::state::tests::stage3_pcap_lldp_loopback_snmp_masking_and_cmdb_import`)**
  - Pin all 5 **Review Focus** database, migration, reset boundary, deduplication, and masked audit requirements.
- [ ] **Step 2: Run tests to verify RED** (`cargo test --workspace`)
- [ ] **Step 3: Implement SQLite `v3` migration + CRUD in `storage.rs`, updated `build_topology_graph` in `topology.rs`, and `AppState` / `commands.rs` / `lib.rs` in `src-tauri`**
- [ ] **Step 4: Run `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`** — verify GREEN.
- [ ] **Step 5: Commit** `feat(backend): add SQLite v3 inventory persistence, port topology, and Stage 3 Tauri commands`

---

### Task 6: Stage 3 React UI (`InventoryView`, `ComponentIdentityPanel`, `TopologyDiagramView`) & Full Verification

**Files:**
- Modify: `src/types/netpath.ts`, `src/api/tauri.ts`, `src/utils/format.ts` (`formatSpeedBps`)
- Create: `src/components/InventoryView.tsx`
- Modify: `src/components/ComponentIdentityPanel.tsx` (render serial/firmware/site/rack/uptime + `list_device_interfaces` port table)
- Modify: `src/components/TopologyDiagramView.tsx` (render `Switch` / `AccessPoint` / `Firewall` tiers + `src_port ↔ dst_port · VLAN · speed` edge labels)
- Modify: `src/App.tsx` (add `Inventory` tab + load/refresh Stage 3 state + file dialog CMDB import)

**Interfaces:**
- Consumes: `netpathApi.{listL2Discoveries, saveSnmpTarget, listSnmpTargets, deleteSnmpTarget, pollSnmpTarget, importInventoryFile, listInventoryAssets, listDeviceInterfaces}`

- [ ] **Step 1: Update `src/types/netpath.ts`, `src/api/tauri.ts`, and `src/utils/format.ts`**
- [ ] **Step 2: Create `src/components/InventoryView.tsx` (`LLDP/CDP Neighbors`, `SNMPv2c Targets` with masked community + Poll button, `CMDB / Asset Inventory` with CSV/JSON import)**
- [ ] **Step 3: Upgrade `ComponentIdentityPanel.tsx`, `TopologyDiagramView.tsx`, and wire `Inventory` tab into `src/App.tsx`**
- [ ] **Step 4: Verify complete Stage 3 stack:**
  - `pnpm build` -> zero TS/Vite errors
  - `cargo test --workspace` -> all unit & integration tests pass
  - `cargo clippy --workspace --all-targets -- -D warnings` -> zero warnings
  - `cargo build --bin netpath-capture` -> exit 0
  - `cargo tauri build --debug --no-bundle` -> built `target\debug\netpath-explorer.exe`
  - Unprivileged live launch smoke test -> `Responding: True`, title `NETPATH EXPLORER`
- [ ] **Step 5: Commit** `feat(ui): add Stage 3 Inventory view, port profiles, and physical link topology annotations`
