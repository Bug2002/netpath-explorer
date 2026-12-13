# NETPATH EXPLORER Stage 2 (Network & Routing) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extend NETPATH EXPLORER with unprivileged Windows LAN/gateway/ARP conflict discovery, ICMP traceroute + TCP reachability probing, local-first + opt-in online enrichment (MMDB, rDNS, RDAP, RIPEstat, RIPE Atlas), multi-layer topology generation, and 3 interactive Stage 2 views (Infrastructure Explorer, Topology Diagram, Global Map / 3D Globe).

**Architecture:** `crates/netpath-core` gains `lan_discovery.rs`, `traceroute.rs`, `enrichment.rs`, `topology.rs`, embedded offline catalogs (`crates/netpath-core/data/`), and an idempotent SQLite `v2` migration (`PRAGMA user_version = 2`) keeping all Stage 1 captures intact. `src-tauri` exposes typed Stage 2 commands (`discover_lan`, `trace_route`, `enrich_ip_online`, `query_ripe_atlas`, `get_topology`, `list_route_traces`, `get_route_trace`, `get_submarine_cables`) bounded by a traceroute semaphore and audit logging, while React renders the 3 new forensic views offline using `d3-geo` + `topojson-client` + `world-atlas`.

**Tech Stack:** Rust `1.95.0`, `windows 0.101` (`GetIpForwardTable2`, `GetIpNetTable2`, `IcmpSendEcho`, `Icmp6SendEcho2`), `maxminddb 0.33`, `ureq 3.6`, `ipnet 2.12`, `rusqlite 0.44`, `tauri 2.x`; React `19.3`, TypeScript, Tailwind CSS `4.3`, `d3-geo 3.1`, `topojson-client 3.1`, `world-atlas 2.0`.

**Spec:** [2026-12-13-stage2-network-routing-design.md](file:///c:/Users/Lab/Desktop/All%20Pro/Whole%20Network%20Chain/docs/superpowers/specs/2026-12-13-stage2-network-routing-design.md)

## Global Constraints

- Unprivileged execution first: `GetIpForwardTable2`, `GetIpNetTable2`, `IcmpSendEcho` / `Icmp6SendEcho2`, TCP connect probing, and local MMDB reads must work without Administrator elevation.
- Nothing falsely claimed: non-responding traceroute TTLs persist as `is_unknown_hop = true` (`hop_ip = None`, `"Unknown network hop"`); missing MMDB/GeoIP keeps `lat = None, lon = None` (never `(0, 0)`); unverified rDNS labels `Confidence::Estimated`; submarine cables render only as `"Estimated Cable Path"`.
- Zero ambient IP leakage: RFC1918, CGNAT (`100.64/10`), loopback, link-local, multicast, and reserved IPs are strictly blocked from external queries (`CoreError::InvalidConfig`), and RDAP/RIPEstat/RIPE Atlas run only on explicit user action / opt-in (logged in `audit_logs`).
- SQLite `PRAGMA user_version = 2` migration must preserve all Stage 1 tables and existing rows safely.
- Maintain Stage 1 test & lint discipline (`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `pnpm build`, `cargo tauri build --debug --no-bundle`).

## Review Focus

1. **Private/reserved IP leakage guard:** Loopback, RFC1918, CGNAT `100.64/10`, link-local `169.254/16`/`fe80::/10`, and ULA `fc00::/7` must never hit RDAP/RIPEstat/RIPE Atlas; pinned in Task 3.
2. **ICMP handle leaks & trailing `*` hop explosion:** Windows `IcmpCreateFile`/`Icmp6CreateFile` handles must close via RAII on early error/drop, and `max_hops` must stop cleanly once target replies rather than writing trailing empty hops; pinned in Task 4.
3. **Zero-MAC / multicast false ARP conflict alerts:** `00:00:00:00:00:00`, broadcast `ff:ff:ff:ff:ff:ff`, and multicast `01:00:5e:...`/`33:33:...` transitions in `GetIpNetTable2` must not raise false `ArpConflict` alarms; pinned in Task 2.
4. **Missing GeoLite2 MMDBs & unlocated map hops:** Missing `GeoLite2-City.mmdb` must gracefully yield `lat: None, lon: None` and skip plotting those pins while reporting unlocated hop count in `GlobalMapView`; pinned in Tasks 3 and 6.
5. **SQLite v1 → v2 migration preserving Stage 1 captures:** Opening an existing Stage 1 `netpath.db` (`user_version = 0/1`) must cleanly create Stage 2 tables and preserve existing sessions, flows, packets, and settings; pinned in Task 5.

---

### Task 1: Stage 2 Models & Embedded Offline Catalogs (`netpath-core::model`, `crates/netpath-core/data/`)

**Files:**
- Create: `crates/netpath-core/data/oui_prefixes.json`
- Create: `crates/netpath-core/data/cdn_cloud_prefixes.json`
- Create: `crates/netpath-core/data/ixp_prefixes.json`
- Create: `crates/netpath-core/data/submarine_cables.json`
- Create: `crates/netpath-core/src/catalogs.rs`
- Modify: `crates/netpath-core/Cargo.toml` (add `ipnet = "2.12"`, `maxminddb = "0.33"`, `ureq = "3.6"`)
- Modify: `crates/netpath-core/src/model.rs`
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Produces in `model.rs`: `DeviceType`, `Device`, `LinkRecord`, `GeoRecord`, `ProbeProtocol`, `RouteHop`, `RouteTrace`, `ArpConflict`, `GatewayRoute`, `LanNeighbor`, `LanDiscoverySnapshot`, `TopologyLayer`, `TopologyGraph`, `SubmarineCable`, `AppSettings` Stage 2 fields (`geoip_dir`, `online_enrichment_opt_in`, `ripe_atlas_api_key`, `traceroute_max_hops`, `traceroute_timeout_ms` with `#[serde(default)]`).
- Produces in `catalogs.rs`: `lookup_oui_vendor(mac: &str) -> Option<String>`, `lookup_cdn_or_cloud(ip: IpAddr) -> Option<String>`, `lookup_ixp(ip: IpAddr) -> Option<&'static IxpEntry>`, `submarine_cables() -> &'static [SubmarineCable]`.

- [ ] **Step 1: Write failing tests in `model.rs` and `catalogs.rs`**

Test `stage1_app_settings_json_without_stage2_fields_deserializes_with_safe_defaults` (confirming `online_enrichment_opt_in == false`, `traceroute_max_hops == 30`, `traceroute_timeout_ms == 1500`), `stage2_route_hop_unknown_serializes_none`, and `embedded_catalogs_parse_valid_cidrs_ouis_and_cables` (`lookup_cdn_or_cloud("1.1.1.1".parse().unwrap()) == Some("Cloudflare")`, `lookup_oui_vendor` matches Intel/Microsoft/Unknown fallback, and `submarine_cables().len() >= 10`).

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p netpath-core catalogs::tests`
Expected: FAIL with missing module/types.

- [ ] **Step 3: Add Stage 2 types, embedded JSON catalogs, and `catalogs.rs`**

Populate `crates/netpath-core/data/*.json`, add `ipnet`, `maxminddb`, `ureq` to `crates/netpath-core/Cargo.toml`, add Stage 2 models + `AppSettings` Stage 2 fields (`#[serde(default)]`) in `model.rs`, and implement `OnceLock`-parsed catalog lookups in `catalogs.rs`.

- [ ] **Step 4: Run tests, clippy, and commit**

Run: `cargo test -p netpath-core && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, zero warnings.
```powershell
git add Cargo.lock crates/netpath-core
git commit -m "feat(core): add Stage 2 routing/topology models and offline catalogs"
```

---

### Task 2: Unprivileged LAN & Gateway Discovery + ARP Conflict Tracker (`netpath-core::lan_discovery`)

**Files:**
- Modify: `crates/netpath-core/Cargo.toml` (ensure `Win32_NetworkManagement_IpHelper`, `Win32_Networking_WinSock` features cover `GetIpForwardTable2`, `GetIpNetTable2`, `MIB_IPFORWARD_TABLE2`, `MIB_IPNET_TABLE2`)
- Create: `crates/netpath-core/src/lan_discovery.rs`
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Produces:
  - `pub fn discover_lan_state() -> Result<LanDiscoverySnapshot, CoreError>`
  - `pub struct ArpConflictTracker` with `pub fn new() -> Self`, `pub fn detect_conflicts(&mut self, neighbors: &[LanNeighbor], observed_at_ns: i64) -> Vec<ArpConflict>`

- [ ] **Step 1: Write failing tests in `lan_discovery.rs`**

Write tests:
1. `arp_conflict_tracker_detects_unicast_mac_flip_and_ignores_zero_broadcast_multicast` — feed `(luid=1, ip="192.168.1.1", mac="aa:bb:cc:dd:ee:01")`, then `00:00:00:00:00:00` (no conflict), `ff:ff:ff:ff:ff:ff` (no conflict), multicast `01:00:5e:00:00:fb` (no conflict), then `"aa:bb:cc:dd:ee:99"` -> asserts 1 `ArpConflict` emitted with `previous_mac` and `observed_mac`.
2. `unprivileged_lan_discovery_reads_routes_and_neighbors` — calls `discover_lan_state()` on Windows and asserts valid `observed_at_ns > 0`, `gateways` or `neighbors` parsed cleanly without elevation errors.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p netpath-core lan_discovery::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `lan_discovery.rs`**

Use RAII `MibTable2Guard` (`FreeMibTable`) around `GetIpForwardTable2(AF_UNSPEC)` and `GetIpNetTable2(AF_UNSPEC)`, projecting `NumEntries` and `Table` via `addr_of!` (zero OOB reference UB!), decoding `SOCKADDR_INET` IPv4/IPv6 + `PhysicalAddress` MACs, mapping `NL_NEIGHBOR_STATE`, enriching OUI vendor via `catalogs::lookup_oui_vendor`, and implementing `ArpConflictTracker`.

- [ ] **Step 4: Run tests, clippy, and commit**

Run: `cargo test -p netpath-core && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.
```powershell
git add crates/netpath-core
git commit -m "feat(core): add Windows LAN gateway/ARP discovery and conflict detector"
```

---

### Task 3: Offline + Opt-In Online Enrichment Engine (`netpath-core::enrichment`)

**Files:**
- Modify: `crates/netpath-core/Cargo.toml` (add `Win32_NetworkManagement_Dns` if using `DnsQuery_W`, or use `DnsQuery_W` / Windows resolver)
- Create: `crates/netpath-core/src/enrichment.rs`
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Produces:
  - `pub fn is_public_routable(ip: IpAddr) -> bool`
  - `pub struct EnrichmentEngine` (`new(geoip_dir: Option<PathBuf>)`)
  - `pub fn enrich_offline(&self, ip: IpAddr, resolve_rdns: bool) -> (GeoRecord, Option<String>)`
  - `pub fn enrich_online_rdap_ripestat(ip: IpAddr, rdap_base_url: Option<&str>, ripestat_base_url: Option<&str>) -> Result<(GeoRecord, Option<String>), CoreError>`
  - `pub fn query_ripe_atlas_for_target(target_ip: IpAddr, atlas_base_url: Option<&str>, api_key: Option<&str>) -> Result<Vec<RouteTrace>, CoreError>`

- [ ] **Step 1: Write failing tests in `enrichment.rs`**

Write tests:
1. `private_and_reserved_ips_are_blocked_from_online_enrichment` — tests `127.0.0.1`, `10.0.0.1`, `172.16.5.4`, `192.168.1.1`, `100.64.0.1`, `169.254.1.1`, `::1`, `fe80::1`, `fc00::1` return `is_public_routable == false` and `enrich_online_rdap_ripestat` / `query_ripe_atlas_for_target` return `Err(CoreError::InvalidConfig(_))` without network I/O.
2. `missing_mmdb_returns_none_coords_and_matches_offline_cdn` — queries `1.1.1.1` with nonexistent `geoip_dir`; asserts `lat == None`, `lon == None`, `cdn_provider == Some("Cloudflare")`, `is_anycast_or_cdn == true`.
3. `mock_http_parses_rdap_ripestat_and_ripe_atlas_measurements` — spins up an ephemeral `std::net::TcpListener` serving sample RDAP, RIPEstat prefix/geo, and RIPE Atlas measurement+results JSON payloads; asserts `GeoRecord` ASN/org/lat/lon/accuracy and external `RouteTrace` (`probe_protocol == ProbeProtocol::RipeAtlas`) hops parse accurately.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p netpath-core enrichment::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `enrichment.rs`**

Implement `is_public_routable`, optional `maxminddb::Reader` opening for `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb`, offline CDN/IXP matching, local PTR rDNS via `DnsQuery_W` (`DNS_TYPE_PTR`) or reverse lookup labeled `Confidence::Estimated`, and `ureq` (5-second timeout) parsers for RDAP, RIPEstat, and RIPE Atlas v2 traceroute measurements.

- [ ] **Step 4: Run tests, clippy, and commit**

Run: `cargo test -p netpath-core && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.
```powershell
git add crates/netpath-core
git commit -m "feat(core): add offline MMDB/CDN/IXP and opt-in RDAP/RIPEstat/Atlas enrichment"
```

---

### Task 4: Unprivileged Windows ICMP Traceroute & TCP Reachability (`netpath-core::traceroute`)

**Files:**
- Modify: `crates/netpath-core/Cargo.toml` (ensure `Win32_NetworkManagement_IpHelper` ICMP functions)
- Create: `crates/netpath-core/src/traceroute.rs`
- Modify: `crates/netpath-core/src/lib.rs`

**Interfaces:**
- Produces:
  - `pub struct TracerouteConfig { pub max_hops: u8, pub probes_per_hop: u8, pub timeout_ms: u32, pub tcp_probe_port: Option<u16>, pub resolve_rdns: bool }`
  - `pub fn probe_tcp_reachability(ip: IpAddr, port: u16, timeout_ms: u32) -> Option<f64>`
  - `pub fn trace_route_target(target_ip: IpAddr, target_host: Option<String>, session_id: Option<String>, flow_id: Option<String>, cfg: &TracerouteConfig, enrichment: &EnrichmentEngine, previous_trace: Option<&RouteTrace>) -> Result<RouteTrace, CoreError>`
  - `pub fn estimate_cable_crossing(prev_geo: Option<&GeoRecord>, curr_geo: Option<&GeoRecord>) -> Option<String>`
  - `pub fn detect_trace_divergence(local_trace: &RouteTrace, reference_trace: &RouteTrace) -> (bool, Option<String>)`

- [ ] **Step 1: Write failing tests in `traceroute.rs`**

Write tests:
1. `loopback_icmp_traceroute_reaches_127_0_0_1_and_tcp_probe_succeeds` — binds ephemeral `127.0.0.1:0` `TcpListener`, runs `probe_tcp_reachability` (`Some(ms)`), checks closed port (`None`), and runs `trace_route_target` to `127.0.0.1` asserting `reached_target == true`, `hops.len() >= 1`, `hops.last().unwrap().hop_ip.as_deref() == Some("127.0.0.1")`.
2. `timeout_hop_builds_unknown_network_hop_and_detects_asymmetric_divergence` — verifies timed-out TTL entries map to `is_unknown_hop == true, hop_ip == None, confidence == Confidence::Unknown`, `detect_trace_divergence` flags differing non-unknown hop IPs across two traces, and `estimate_cable_crossing` returns `None` for close terrestrial hops vs `"Estimated: ..."` for cross-ocean landings near cable endpoints.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p netpath-core traceroute::tests`
Expected: FAIL.

- [ ] **Step 3: Implement `traceroute.rs`**

Implement Windows `IcmpCreateFile` / `IcmpSendEcho` and `Icmp6CreateFile` / `Icmp6SendEcho2` with RAII `IcmpHandleGuard` (`IcmpCloseHandle`), `IP_OPTION_INFORMATION { Ttl }` TTL probing (`1..=max_hops`, bounded up to 6 worker threads, 3 probes per TTL), decoding `IP_SUCCESS` / `IP_TTL_EXPIRED_TRANSIT` / `IP_REQ_TIMED_OUT`, trimming trailing `*` hops after the lowest TTL that reached `target_ip`, enriching each responding hop via `enrichment.enrich_offline(...)`, estimating transoceanic cable segments, and running `detect_trace_divergence`.

- [ ] **Step 4: Run tests, clippy, and commit**

Run: `cargo test -p netpath-core && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.
```powershell
git add crates/netpath-core
git commit -m "feat(core): add Windows IcmpSendEcho traceroute, TCP reachability, and cable/divergence heuristics"
```

---

### Task 5: SQLite `v2` Migration, `TopologyGraph` Builder & `src-tauri` Commands (`storage.rs`, `topology.rs`, `src-tauri/`)

**Files:**
- Create: `crates/netpath-core/src/topology.rs`
- Modify: `crates/netpath-core/src/lib.rs`
- Modify: `crates/netpath-core/src/storage.rs`
- Modify: `src-tauri/src/state.rs`
- Modify: `src-tauri/src/commands.rs`
- Modify: `src-tauri/src/lib.rs`

**Interfaces:**
- Produces in `topology.rs`: `pub fn build_topology_graph(adapters: &[AdapterInfo], lan: &LanDiscoverySnapshot, arp_conflicts: &[ArpConflict], traces: &[RouteTrace], flows: &[FlowRecord]) -> TopologyGraph`
- Produces in `storage.rs`: SQLite `v2` migration (`devices`, `links`, `geo_cache`, `route_traces`, `route_hops`, `arp_conflicts`), `save_route_trace`, `get_route_trace`, `list_route_traces`, `get_latest_trace_for_ip`, `save_arp_conflicts`, `list_arp_conflicts`, `get_cached_geo`, `upsert_cached_geo`.
- Produces in `src-tauri` `commands.rs`: `discover_lan`, `trace_route`, `list_route_traces`, `get_route_trace`, `enrich_ip_online`, `query_ripe_atlas`, `get_topology`, `get_submarine_cables`.

- [ ] **Step 1: Write failing tests in `storage.rs`, `topology.rs`, and `src-tauri/src/state.rs`**

Write tests:
1. `sqlite_migrates_v1_database_to_v2_preserving_stage1_data` — opens an existing v1 schema SQLite file containing a Stage 1 `CaptureSession` + `FlowRecord`, re-opens with `SqliteStore::open`, asserts `PRAGMA user_version == 2`, Stage 1 session/flow intact, and `save_route_trace`/`get_route_trace` round-trips cleanly (including `is_unknown_hop == true` hops).
2. `topology_builder_preserves_layers_unknown_hops_and_arp_conflicts` — builds a `TopologyGraph` from adapters + LAN snapshot + ARP conflict + trace with an unknown hop + Stage 1 flow; asserts `Physical`, `Network`, and `Service` links exist, `Unknown` hop node is created, and `arp_conflicts` is preserved.
3. `tauri_state_runs_lan_discovery_loopback_trace_topology_and_rejects_private_online_lookup` — tests `AppState` `discover_lan`, `trace_route("127.0.0.1", ...)`, `get_topology(None)`, and asserts `enrich_ip_online("192.168.1.1")` returns `InvalidConfig` without external network access.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p netpath-core topology::tests; cargo test -p netpath-explorer-tauri`
Expected: FAIL.

- [ ] **Step 3: Implement SQLite `v2` migration, `topology.rs`, and `src-tauri` Stage 2 orchestration**

Implement idempotent `user_version` migration inside `SqliteStore::configure_and_migrate` (`0|1 -> 2` in a transaction), `TopologyGraph` layered node/edge deduplication (`LocalHost -> Adapter -> Gateway / LanNeighbor -> RouteHop (or Unknown) -> Destination`), bounded traceroute semaphore (`max 8` concurrent) in `AppState`, `ArpConflictTracker` wiring + `"arp_conflict_detected"` audit entries, `"trace_route"` / `"online_lookup"` audit logging, and the 8 new Tauri commands.

- [ ] **Step 4: Run workspace tests, clippy, and commit**

Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS.
```powershell
git add crates/netpath-core src-tauri
git commit -m "feat(backend): add SQLite v2 migration, layered topology builder, and Stage 2 Tauri commands"
```

---

### Task 6: Stage 2 Frontend Views (`InfrastructureExplorer`, `TopologyDiagram`, `GlobalMapView`, `ComponentIdentityPanel`) & E2E Build

**Files:**
- Modify: `package.json`, `pnpm-lock.yaml` (`d3-geo`, `topojson-client`, `world-atlas`, `@types/d3-geo`, `@types/topojson-client`)
- Modify: `src/types/netpath.ts`
- Modify: `src/api/tauri.ts`
- Create: `src/components/ComponentIdentityPanel.tsx`
- Create: `src/components/InfrastructureExplorerView.tsx`
- Create: `src/components/TopologyDiagramView.tsx`
- Create: `src/components/GlobalMapView.tsx`
- Modify: `src/components/ConnectionsView.tsx`
- Modify: `src/components/EvidenceMicroscopeDrawer.tsx`
- Modify: `src/components/SettingsAuditView.tsx`
- Modify: `src/App.tsx`

- [ ] **Step 1: Install frontend geo dependencies (`d3-geo`, `topojson-client`, `world-atlas`, `@types/d3-geo`, `@types/topojson-client`)**

Run: `pnpm add d3-geo topojson-client world-atlas && pnpm add -D @types/d3-geo @types/topojson-client`

- [ ] **Step 2: Add Stage 2 TypeScript models & API bindings (`src/types/netpath.ts`, `src/api/tauri.ts`)**

Mirror every Rust Stage 2 struct/enum (`Device`, `LinkRecord`, `GeoRecord`, `RouteTrace`, `RouteHop`, `ArpConflict`, `TopologyGraph`, `LanDiscoverySnapshot`, `SubmarineCable`, updated `AppSettings`) and all 8 new Tauri commands.

- [ ] **Step 3: Build `ComponentIdentityPanel`, `InfrastructureExplorerView`, `TopologyDiagramView`, `GlobalMapView`, and integrate navigation & flow Trace actions**

Ensure:
- **Component Identity Panel:** Displays `device_type`, MAC/OUI vendor, IPs, `rDNS (unverified)`, ASN/AS Org, GeoIP city/country + `±accuracy_radius_km`, discovery method, confidence badge, missing-field explanations, and explicit `"Enrich Online (RDAP / RIPEstat)"` / `"Query RIPE Atlas"` / `"Trace Route"` triggers.
- **Infrastructure Explorer:** Expandable tree (*This PC* → *Adapters* → *Gateways & ARP Neighbors* → *Route Traces (`Unknown hop` dashed for `*`)* → *Destinations*), ARP conflict warning banner, and Identity Panel.
- **Topology Diagram:** Pan/zoom layered SVG diagram with `All | Physical | Network | Service` toggles, distinct styling for estimated/unknown links and ARP conflicts, and click-to-inspect Identity drawer.
- **Global Map / Globe:** Offline `d3-geo` (`geoOrthographic` drag-rotate + zoom ↔ `geoEquirectangular` toggle) using `world-atlas/countries-110m.json`, great-circle hop arcs, translucent GeoIP accuracy radius circles, optional `"Estimated Cable Path"` overlays, multi-vantage RIPE Atlas comparison toggle, `"Run Traceroute"` target bar, and explicit count banner for unlocated hops.
- **Connections / Evidence Microscope / Settings / App.tsx:** Add `"Trace Route"` action on remote flows (jumping to Global Map / Infrastructure), add `Infrastructure`, `Topology`, and `Global Map` tabs in `App.tsx`, and add GeoIP MMDB dir + Online Enrichment opt-in + RIPE Atlas API key + Traceroute settings to `SettingsAuditView.tsx`.

- [ ] **Step 4: Run full frontend + backend + Tauri verification and commit**

Run:
```powershell
pnpm build
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --bin netpath-capture
cargo tauri build --debug --no-bundle
```
Smoke-launch `.\target\debug\netpath-explorer.exe` unprivileged, confirm window opens and stays responsive, close cleanly, and commit:
```powershell
git add package.json pnpm-lock.yaml src docs/superpowers
git commit -m "feat(stage2): implement Stage 2 network/routing UI, globe visualization, and E2E verification"
```
