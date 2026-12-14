# Stage 7: Visual / Academy — Design Specification

## Goal
Implement **Stage 7** of **NETPATH EXPLORER**: tasteful evidence-anchored animations on the Global Map and Topology Graph, a zoomable **Packet Timeline** correlating real packets/alerts/traces, and an isolated **Academy & Sandbox Simulation Lab** powered by the real Rust detection and ANON TRACE engines.

## Core Guarantees
- **Sandbox Isolation:** Simulations run purely in memory (`sandbox_only: true`) and never insert rows into SQLite `capture_sessions`, `flows`, `packets`, or `alerts`.
- **Evidence-Anchored Motion:** Animated route arcs on the Global Map only trace real located `RouteHop` pairs; pulsing alert indicators on the Topology Graph only highlight nodes whose IPs match active `open` or `confirmed` alerts.
- **Zero Fabrication:** Empty timelines and unlocated hops stay explicitly empty rather than displaying placeholder animations.

## Components
1. **Core Engine (`crates/netpath-core/src/academy.rs`):** 5 interactive scenarios (`arp_spoof`, `dns_tunnel`, `port_scan`, `mitm_tls`, `vpn_exfil`) executed through real `evaluate_detection`, `build_anon_traces`, and `build_data_leak_incidents`, each paired with step-by-step Learning Mode notes and a multiple-choice quiz.
2. **Tauri IPC:** `list_simulation_scenarios`, `run_simulation_scenario`.
3. **Frontend UI:**
   - `GlobalMapView.tsx`: toggleable `Animate Flow` SVG dash overlay on real route arcs.
   - `TopologyDiagramView.tsx`: alert-linked pulsing node rings derived from active `AlertRecord` IPs.
   - `PacketTimelineView.tsx`: zoomable (`1x`–`8x`) multi-lane timeline for real `packets`, `alerts`, and `traces`.
   - `AcademyView.tsx`: sandbox runner, Learning Mode step guide, engine output breakdown, and interactive quiz tracker.
