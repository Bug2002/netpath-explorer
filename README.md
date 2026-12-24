# NETPATH EXPLORER

**Evidence-first Windows network telemetry, packet inspection, flow-to-process attribution, and topology analysis desktop application.**

Built with **Rust** (`netpath-core`, `netpath-capture`), **Tauri v2**, **React 19 + TypeScript**, **Tailwind CSS v4**, and **SQLite (WAL)**.

---

## Core Design Principles

- **Evidence-first & honest uncertainty:** Flows, traceroute hops, topology links, and security alerts carry explicit confidence tiers (`exact`, `verified`, `inferred`, `estimated`, `unknown`) and link back to observed entity IDs rather than guessing missing hops or unverified origins.
- **Unprivileged desktop UI + optional elevated worker:** The main Tauri UI (`netpath-explorer`) runs unprivileged for live Windows IP Helper socket/process attribution, adapter throughput telemetry, ICMP/TCP tracerouting, LAN ARP/NDP discovery, PCAP/PCAPNG import, detection scanning, and interactive sandbox training. An optional elevated sidecar (`netpath-capture`) adds multi-adapter Npcap packet capture and Sysmon telemetry.
- **Metadata-first privacy defaults & opt-in lookups:** Defaults to truncating Layer-7 payloads on disk (`metadata_first`), masks or limits data per user settings, and keeps external RDAP/WHOIS/RIPE Atlas enrichment strictly opt-in.
- **Honest opaque-tunnel boundaries:** VPN, proxy, and Tor traffic stops at the last visible network hop (`ANON TRACE`) without fabricated deanonymization claims.

---

## Visual Tour

### 1. Live Monitor & Interface Telemetry
Real-time KPI cards, ingress/egress NIC counter timeline (`GetIfTable2`), active OS socket/process attribution, and Npcap capture worker drop/buffer statistics.

![Live Monitor](docs/screenshots/01-live-monitor.png)

### 2. Connections & Process Attribution
Interface-scoped bidirectional flows mapped to owning Windows PIDs and executables, packet/retransmission counters, confidence badges, and direct route-trace triggers.

![Connections and Process Attribution](docs/screenshots/02-connections.png)

### 3. Layered Topology Graph
Multi-tier SVG topology spanning **Physical** (endpoint host, adapters, LAN neighbors), **Network** (gateways, traceroute/unknown hops), and **Service** (remote endpoints & TLS SNI) layers with active alert rings and layer filters.

![Layered Topology Graph](docs/screenshots/03-topology-graph.png)

### 4. Infrastructure Explorer & Active Path Traceroute
Live ICMP/TCP traceroute per-hop RTT metrics (`Min / Avg / Max`), explicit `* * * Unknown Network Hop` disclosure, Windows routing gateways, and ARP/NDP LAN neighbor discovery.

![Infrastructure Explorer](docs/screenshots/04-infrastructure.png)

### 5. Global Map & Submarine Cable Overlay
Interactive 3D Orthographic Globe and 2D Natural Earth projection (`d3-geo` + `world-atlas`) with estimated submarine cable routes and transparent reporting of unlocated hops.

![Global Map](docs/screenshots/05-global-map.png)

### 6. Alert Center & Detection Engine
Pure-Rust native detection engine (10 built-in rules with MITRE ATT&CK mappings and behavioral host baselines) alongside optional Suricata EVE JSON / Zeek TSV log import and Sysmon correlation.

![Alert Center](docs/screenshots/06-alerts-center.png)

### 7. Data Leak Investigator & ANON TRACE
Baseline-compared outbound transfer volume monitoring, anonymizer/VPN/cloud classification, optional file-access log correlation, and strict opaque-tunnel honesty notice.

![Data Leak and ANON TRACE](docs/screenshots/07-data-leak-anon.png)

### 8. Packet Inspector & Protocol Dissector
Paginated packet table, native Ethernet II / IPv4 / TCP protocol layer breakdown, interactive Hex/ASCII byte view, optional TShark deep decode integration, and metadata-first payload truncation guardrails.

![Packet Inspector](docs/screenshots/08-packet-inspector.png)

### 9. Academy & Sandbox Simulation Lab
Five in-memory training scenarios (`ARP Cache Poisoning`, `DNS Tunneling Exfiltration`, `Multi-Port Scan Burst`, `Legacy TLS & SMB Lateral Move`, `VPN + Cloud Data Exfiltration`) processed by the live Rust detection and ANON TRACE engines without touching the active SQLite database, complete with step-by-step walkthroughs and comprehension checks.

![Academy Simulation Lab](docs/screenshots/09-academy-lab.png)

---

## Architecture

```text
Whole Network Chain/
├── crates/
│   ├── netpath-core/          # Domain models, packet dissectors, flow/process correlator,
│   │                          # threat detection & baselines, Data Leak/ANON TRACE,
│   │                          # incident correlation, traceroute, LAN/SNMP, PCAP I/O,
│   │                          # SQLite WAL storage, and Academy sandbox engine
│   └── netpath-capture/       # Elevated multi-adapter Npcap + Sysmon capture worker
├── src-tauri/                 # Tauri v2 host application (`netpath-explorer`), state, IPC commands
├── src/                       # React 19 + TypeScript + Tailwind CSS v4 desktop UI (13 views)
├── fixtures/pcap/             # Deterministic sample PCAPNG fixtures for tests and offline import
└── docs/
    ├── deployment-and-hardening.md
    ├── screenshots/           # Application UI screenshots
    └── superpowers/           # Architecture specs and implementation plans
```

### Workspace Views

`Live Monitor` · `Connections` · `Alerts` · `Incidents` · `Data Leak & Anon` · `Infrastructure` · `Inventory` · `Topology Graph` · `Timeline` · `Global Map` · `Packet Inspector` · `Academy Lab` · `Settings & Audit`

---

## Prerequisites & Local Build (Windows)

### Required Tools
- **Rust** (stable toolchain with MSVC target)
- **Node.js** & **pnpm**
- **Tauri v2 Windows prerequisites** (Microsoft C++ Build Tools, WebView2)
- **Npcap + Npcap SDK** for compiling packet capture crates:
  - Set `NPCAP_SDK` (path to your Npcap SDK root) and `LIBPCAP_LIBDIR` (path to `<NPCAP_SDK>\Lib\x64`) if installed outside the fallback path in `.cargo/config.toml`.

### Optional Integrations (Auto-Detected when Installed)
- **TShark (Wireshark CLI)** — deep on-demand packet dissection
- **Suricata / Zeek** — external IDS alert execution & EVE/TSV log import
- **MaxMind GeoLite2-City `.mmdb`** — local offline IP geolocation

### Development & Verification Commands

```powershell
# Install frontend dependencies
pnpm install

# Build frontend TypeScript & Vite bundle
pnpm build

# Run full Rust workspace test suite (core, capture, fixture integration, Tauri backend)
cargo test --workspace

# Run strict linter checks across all Rust targets
cargo clippy --workspace --all-targets -- -D warnings

# Launch desktop app in dev mode
pnpm tauri dev

# Build standalone debug binaries without installer bundling
cargo build --bin netpath-capture
cargo tauri build --debug --no-bundle
```

---

## Security, Privacy & Hardening

Refer to [docs/deployment-and-hardening.md](docs/deployment-and-hardening.md) for deployment controls, unprivileged-vs-elevated process isolation, SQLite storage hygiene, and safe handling of packet captures and third-party enrichments.
