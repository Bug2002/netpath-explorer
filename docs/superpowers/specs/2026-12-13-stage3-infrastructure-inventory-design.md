# NETPATH EXPLORER — Stage 3 (Infrastructure Inventory) Design

**Date:** 2026-12-13  
**Status:** Ready for User Approval  
**Depends On:** Stage 1 (`097398a`), Stage 2 (`1f32c2c`)  
**Source Blueprint:** [deep-research-report.md](file:///C:/Users/Lab/.gemini/antigravity/brain/3a7ad1f6-0ee0-47fa-a891-2b55f2e78922/.user_uploaded/media_1797091931639_f6d0bffc.md)

---

## 1. Intent & Why Stage 3 Now

Stages 1 and 2 capture local processes/flows/packets and trace L3 paths, gateways, ARP neighbors, and global routes, while treating L2 switching and managed device hardware between the workstation and gateway/Internet as opaque.

**Stage 3 (Infrastructure Inventory)** bridges that L2/hardware visibility gap:
- **Passive L2 Neighbor Discovery (Zero Scanning):** Dissect Ethernet **LLDP** (`0x88cc`) and Cisco **CDP** (`802.3` + LLC/SNAP `0x00000c` / `0x2000`) frames in live Npcap streams and imported PCAP/PCAPNG files, linking physical NICs directly to switch/AP chassis IDs, port names, management IPs, and native VLANs.
- **Opt-In SNMPv2c Device & Port Polling:** Poll explicitly user-configured routers, switches, firewalls, and access points over unprivileged UDP/161 (`MIB-II`, `IF-MIB`, `LLDP-MIB`) to populate interface speeds, operational/admin state, octet counters, input/output errors, hardware model/firmware description, and system uptime.
- **Local Asset / CMDB Inventory Import:** Import operator JSON/CSV asset manifests (hostname, IP, MAC, vendor, model, serial, site, rack, owner) and correlate them with wire-observed devices.
- **Port-Aware Physical Topology & Component Profiles:** Extend SQLite to schema `v3` and upgrade the Topology Graph and Component Identity Inspector with switch/AP/firewall roles, port-to-port link labels, VLAN tags, speeds, and error counters.

---

## 2. Scope: Goals, Non-Goals, and Anti-Goals

### Goals
1. **Unprivileged Default Execution:** Passive PCAP LLDP/CDP parsing, SNMPv2c UDP polling (`std::net::UdpSocket`), and JSON/CSV CMDB imports operate without Administrator privileges. (Live LLDP/CDP wire capture continues using the Stage 1 elevated `netpath-capture` helper when started.)
2. **Bounds-Safe Wire & ASN.1 Parsing:** LLDP/CDP TLV parsers and pure-Rust SNMPv2c ASN.1/BER decoders handle truncated, looped, or malformed packets cleanly without panicking.
3. **Secret Hygiene:** SNMP community strings are masked (`"***"`) in UI inputs (revealed only on edit focus if typed), diagnostic errors, and `audit_logs`.
4. **Strict Anti-Fabrication:** Switches, link speeds, duplex, VLANs, and ports render only when attested by LLDP/CDP, SNMP `IF-MIB`, `802.1Q` headers, or CMDB records. CMDB assets not observed on the wire display `"Inventory Only (Unobserved on Wire)"` with `Confidence::Estimated`.
5. **Reconciled Multi-Layer Topology:** Merge Stage 2 IP/ARP nodes with LLDP/CDP/SNMP/CMDB hardware identities cleanly (matched by chassis/adapter MAC or management IP) and expose port/VLAN/speed annotations on `TopologyLayer::Physical` edges.

### Non-Goals (Deferred to Stages 4–8)
- SNMPv3 (`USM` SHA/AES authPriv) and SSH/NETCONF/RESTCONF device CLI scraping (extensible later via `SnmpVersion` enum, deferred past Stage 3).
- Automatic subnet-wide community guessing/sweeping (`public` brute-forcing is explicitly out of scope).
- IDS/IPS signature rules (Suricata/Zeek — Stage 4) or exfiltration/anonymizer detection (Stage 5).

### Anti-Goals
- **No external Windows SNMP binaries:** Do not shell out to `snmpwalk.exe` (which exposes community strings in command-line process trees and fails without separate user installation).
- **No silent OID walk infinite loops:** SNMP `GETNEXT`/`GETBULK` table walks must strictly validate lexically advancing OIDs and enforce a per-table varbind cap.

---

## 3. Architectural Approaches Considered

| Approach | Summary | Trade-Offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Pure-Rust LLDP/CDP + Minimal Pure-Rust SNMPv2c BER Codec + Local CMDB Importer** | Implement bounds-checked LLDP/CDP TLV parsers in `decoder.rs`, a ~220-LOC zero-dependency SNMPv2c ASN.1/BER UDP client in `snmp.rs`, and a JSON/CSV importer in `inventory.rs`. | Zero C/OpenSSL build dependencies on Windows, full control over timeouts/OID loop guards/secret masking, completely testable via PCAP bytes + loopback UDP mock agents; defers SNMPv3 crypto to a future iteration. | **Selected** |
| **B. External SNMPv3 C/Rust Stack (`net-snmp` / OpenSSL bindings)** | Pull C-backed SNMPv3 or spawn `snmpwalk` subprocesses. | Adds Windows native OpenSSL/CMake build friction or requires shipping third-party tools and leaks credentials in CLI args. | Rejected |
| **C. RESTCONF / NETCONF + SSH Scraping Only** | Poll switches purely over HTTPS RESTCONF or SSH CLI. | Misses ubiquitous SNMP-only L2 switches and passive LLDP/CDP wire broadcasts available even without management API access. | Deferred |

---

## 4. Data Model & Schema Design (`SQLite v3`)

### 4.1 Core Model Additions (`crates/netpath-core/src/model.rs`)
- Expand `DeviceType`:
  - Add `Switch`, `AccessPoint`, `Firewall`.
- Extend `Device` (with `#[serde(default)]` for JSON/test compatibility):
  - `serial_number: Option<String>`
  - `firmware: Option<String>`
  - `site: Option<String>`
  - `rack: Option<String>`
  - `uptime_seconds: Option<u64>`
- Extend `LinkRecord` (with `#[serde(default)]`):
  - `src_port: Option<String>`
  - `dst_port: Option<String>`
  - `vlan_id: Option<u16>`
  - `speed_bps: Option<u64>`
- Add Stage 3 entities:
  - `L2DiscoveryProtocol`: `Lldp | Cdp`
  - `L2DiscoveryEvent`: `event_id`, `session_id`, `packet_id`, `interface_name`, `protocol: L2DiscoveryProtocol`, `src_mac`, `chassis_id: Option<String>`, `system_name: Option<String>`, `system_description: Option<String>`, `port_id: Option<String>`, `port_description: Option<String>`, `management_ip: Option<String>`, `native_vlan: Option<u16>`, `capabilities: Vec<String>`, `observed_at_ns: i64`, `confidence: Confidence`
  - `DeviceInterface`: `interface_key`, `device_id`, `if_index: u32`, `name`, `description: Option<String>`, `mac_address: Option<String>`, `speed_bps: Option<u64>`, `admin_status`, `oper_status`, `in_octets: Option<u64>`, `out_octets: Option<u64>`, `in_errors: Option<u64>`, `out_errors: Option<u64>`, `vlan_id: Option<u16>`, `duplex: Option<String>`, `source`, `confidence: Confidence`, `observed_at_ns: i64`
  - `SnmpTargetConfig`: `target_id`, `host`, `port: u16`, `community: String`, `label: Option<String>`, `enabled: bool`, `timeout_ms: u32`, `last_polled_ns: Option<i64>`, `last_status: Option<String>` (with sanitized view struct `SnmpTargetPublic` masking `community` when sent to logs/audits)
  - `SnmpPollResult`: `target_id`, `device: Device`, `interfaces: Vec<DeviceInterface>`, `lldp_neighbors: Vec<L2DiscoveryEvent>`, `polled_at_ns: i64`
  - `InventoryAsset`: `asset_id`, `hostname: Option<String>`, `ip_address: Option<String>`, `mac_address: Option<String>`, `device_type: Option<DeviceType>`, `vendor: Option<String>`, `model: Option<String>`, `serial_number: Option<String>`, `site: Option<String>`, `rack: Option<String>`, `owner: Option<String>`, `notes: Option<String>`, `imported_at_ns: i64`

### 4.2 SQLite `v3` Migration (`crates/netpath-core/src/storage.rs`)
Check `PRAGMA user_version`: when `< 3`, atomically migrate preserving Stage 1 + Stage 2 rows:
- Add nullable columns to `devices` (`serial_number`, `firmware`, `site`, `rack`, `uptime_seconds`) and `links` (`src_port`, `dst_port`, `vlan_id`, `speed_bps`).
- Create tables:
  - `l2_discoveries` (FK `session_id -> capture_sessions(session_id) ON DELETE CASCADE`, indexed on `(session_id, observed_at_ns DESC)` and `src_mac`)
  - `device_interfaces` (PK `interface_key`, indexed on `device_id`, `mac_address`)
  - `snmp_targets` (PK `target_id`, user-configured targets; preserved across `reset_session_data` like `settings`, while `last_polled_ns`/`last_status` reset cleanly if cleared)
  - `inventory_assets` (PK `asset_id`, local imported CMDB inventory; preserved across `reset_session_data` alongside explicit clear/replace support)
- **`reset_session_data` boundary (builder call):** Clears captured/polled runtime rows (`l2_discoveries`, `device_interfaces`, `links`, `devices`, plus Stage 1–2 session/trace tables) while preserving user configuration (`settings`, `snmp_targets`, `inventory_assets`) and `audit_logs`.
- Set `PRAGMA user_version = 3`.

---

## 5. Core Pipeline Extensions (`crates/netpath-core`)

### 5.1 Passive LLDP & CDP Dissection (`decoder.rs` & `correlator.rs`)
- In `decode_from_lax_sliced` (and Ethernet 802.3 pre-check in `dissect_frame` when frame length `>= 22`, destination MAC is CDP `01:00:0c:cc:cc:cc`, bytes `12..14` encode 802.3 length `<= 1500`, and LLC/SNAP matches `AA AA 03 00 00 0C 20 00`):
  - **LLDP (`0x88cc`):** Iterate `{type: 7 bits, len: 9 bits}` TLV chain until End-of-LLDPDU (`type == 0`) or bounds end; extract Chassis ID, Port ID, Port Desc, System Name, System Desc, Capabilities, Management IPv4/IPv6, IEEE 802.1 PVID (`native_vlan`), and push `"LLDP"` `ProtocolLayer` to `DecodedLayers`.
  - **CDP (`0x2000` SNAP):** Skip version (1B), TTL (1B), checksum (2B); iterate `{type: u16 BE, len: u16 BE}` TLVs (`len >= 4`); extract Device ID, Addresses, Port ID, Capabilities, Software Version, Platform, Native VLAN, and push `"CDP"` `ProtocolLayer` to `DecodedLayers`.
- In `FlowCorrelator::process_dissected`, map any `frame.l2_discovery` into `CorrelatedOutput.l2_discovery: Option<L2DiscoveryEvent>`, persisted in the same SQLite write batch as flows/packets/DNS/TLS/HTTP.

### 5.2 Pure-Rust SNMPv2c Poller (`crates/netpath-core/src/snmp.rs`)
- Encode/decode ASN.1 BER primitives (`INTEGER`, `OCTET STRING`, `NULL`, `OBJECT IDENTIFIER`, `SEQUENCE`, `IpAddress`, `Counter32`, `Gauge32`, `TimeTicks`, `Counter64`, SNMPv2c PDUs `GetRequest`, `GetBulkRequest`/`GetNextRequest`, `Response`) without external ASN.1 C crates.
- Poll explicitly configured `SnmpTargetConfig`:
  - Fetch `MIB-II` system scalars (`sysDescr`, `sysUpTime`, `sysName`).
  - Walk `IF-MIB` columns (`ifDescr`/`ifName`, `ifPhysAddress`, `ifSpeed` + `ifXTable::ifHighSpeed` in Mbps for 10G+ links, `ifAdminStatus`, `ifOperStatus`, `ifInOctets`, `ifOutOctets`, `ifInErrors`, `ifOutErrors`) with max 512 entries per table and monotonic OID enforcement.
  - Opportunistically walk `LLDP-MIB` `lldpRemTable` (`lldpRemSysName`, `lldpRemPortId`, `lldpRemPortDesc`) if supported by the agent; ignore unsupported MIB (`noSuchObject`/`noSuchInstance`) cleanly.
- Classify `DeviceType` conservatively (`Switch` when bridge/LLDP MIB or switch strings present, `Router` when routing/gateway signals match, otherwise `Unknown`).

### 5.3 CMDB / Asset Inventory Importer (`crates/netpath-core/src/inventory.rs`)
- `parse_inventory_file(path: &Path) -> Result<Vec<InventoryAsset>, CoreError>`:
  - Detects `.json` vs `.csv` (RFC-4180 CSV parser via pure-Rust `csv` crate stripping UTF-8 BOM from Excel exports cleanly).
  - Normalizes MAC formats (`aa-bb-cc-dd-ee-ff` / `aabb.ccdd.eeff` -> `aa:bb:cc:dd:ee:ff` lowercase) and validates IPs (`IpAddr` parse).
  - Rejects empty files or unreadable schemas cleanly with `CoreError::InvalidConfig`.

### 5.4 Multi-Layer Topology Reconciliation (`crates/netpath-core/src/topology.rs`)
- Update `TopologyBuildInput` to accept `l2_discoveries`, `device_interfaces`, and `inventory_assets`.
- Match priority: canonical MAC -> management/device IP -> hostname (CMDB-only assets rendered distinctly with `"Inventory Only (Unobserved on Wire)"` without fabricated links).
- Wire **Physical** links (`Adapter -> Switch/AP`, `Switch -> Downstream/Gateway`) carrying `src_port`, `dst_port`, `vlan_id`, and `speed_bps` when attested by LLDP/CDP/SNMP.

---

## 6. Tauri Backend & Frontend UI

### 6.1 New Tauri IPC Commands (`src-tauri`)
- `list_l2_discoveries(session_id: Option<String>) -> Vec<L2DiscoveryEvent>`
- `save_snmp_target(target: SnmpTargetConfig) -> SnmpTargetConfig` (audits `snmp_target_saved` with masked community)
- `list_snmp_targets() -> Vec<SnmpTargetConfig>` (UI masks community field by default)
- `delete_snmp_target(target_id: String)`
- `poll_snmp_target(target_id: String) -> SnmpPollResult` (bounded by existing semaphore; audits `snmp_poll`)
- `import_inventory_file(path: String) -> Vec<InventoryAsset>` (audits `inventory_import`)
- `list_inventory_assets() -> Vec<InventoryAsset>`
- `list_device_interfaces(device_id: String) -> Vec<DeviceInterface>`

### 6.2 React UI Updates (`src/`)
- **New `Inventory` Tab (`InventoryView.tsx`):**
  1. **Passive L2 Link-Layer Neighbors (LLDP / CDP):** table of switch/AP discoveries with local adapter, protocol badge (`LLDP`/`CDP`), chassis/port ID, management IP, native VLAN, capabilities, and click-to-inspect.
  2. **Managed SNMPv2c Devices:** add/edit/delete SNMP targets (host, UDP port, masked community input, timeout), `"Poll Now"` action button, status/last-polled timestamp, uptime, and total interface count.
  3. **CMDB / Asset Inventory:** `"Import CSV / JSON"` file dialog picker + searchable asset table flagging matched vs wire-unobserved records.
- **`ComponentIdentityPanel.tsx` Upgrade:** display `serial_number`, `firmware`, `site`, `rack`, `uptime_seconds`, and a compact **Interfaces & Ports** table (`Port`, `Speed`, `Status`, `VLAN`, `Errors`) fetched via `list_device_interfaces`.
- **`TopologyDiagramView.tsx` Upgrade:** position `Switch` / `AccessPoint` / `Firewall` tiers cleanly between `Adapter` and `Gateway`, and show `port · VLAN · speed` labels on physical edges when attested.
- **`PacketInspectorView.tsx` Compatibility:** automatically displays `"LLDP"` and `"CDP"` decoded layers in the existing layer tree because dissection populates `DecodedLayers`.

---

## 7. Verification Strategy (TDD First)

1. **Unit & Wire Fixture Tests (`netpath-core`):**
   - Synthetic Ethernet LLDP (`0x88cc`) + `802.3` SNAP CDP (`0x2000`) frames + malformed/truncated TLV fuzz inputs verified in `decoder::tests` and `correlator::tests`.
   - Loopback UDP mock SNMPv2c responder bound on `127.0.0.1:0` testing BER encode/decode, `MIB-II` + `IF-MIB` walks, counter overflow safety, `noSuchObject` tolerance, timeout error, and infinite OID loop guard in `snmp::tests`.
   - CSV (quoted fields, Cisco `aabb.ccdd.eeff` MACs) + JSON inventory import tests in `inventory::tests`.
   - SQLite `v2 -> v3` migration test preserving Stage 1 + Stage 2 records in `storage::tests`.
   - Physical port/VLAN/switch topology merge test in `topology::tests`.
2. **Tauri Orchestration Tests (`netpath-explorer-tauri`):**
   - End-to-end PCAP import containing LLDP + CDP frames -> verifies `list_l2_discoveries` + switch nodes in `get_topology`.
   - Mock UDP loopback SNMP poll via `AppState::poll_snmp_target` -> verifies persisted `Device`, `DeviceInterface`, and masked community in `audit_logs`.
3. **Full Build & Live Verification:** `pnpm build`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, `cargo tauri build --debug --no-bundle`, and unprivileged desktop launch check.
