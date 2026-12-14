# Stage 7: Visual / Academy — Implementation Plan

**Design Spec:** `docs/superpowers/specs/2026-12-14-stage7-visual-academy-design.md`

## Task 1 — Sandbox Academy Engine (`netpath-core`)
- **Files:** `crates/netpath-core/src/academy.rs`, `crates/netpath-core/src/lib.rs`
- **Tests:** `all_five_academy_scenarios_trigger_real_engine_outputs_without_persistence`

## Task 2 — Tauri IPC Commands (`src-tauri`)
- **Files:** `src-tauri/src/{state,commands,lib}.rs`
- **Commands:** `list_simulation_scenarios`, `run_simulation_scenario`
- **Tests:** `stage7_simulation_runs_without_polluting_live_sqlite_tables`

## Task 3 — Animations, Packet Timeline & Academy UI (`src/`)
- **Files:** `src/index.css`, `src/types/netpath.ts`, `src/api/tauri.ts`, `src/components/GlobalMapView.tsx`, `src/components/TopologyDiagramView.tsx`, `src/components/PacketTimelineView.tsx`, `src/components/AcademyView.tsx`, `src/App.tsx`
- **Verify:** `pnpm build`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, `cargo tauri build --debug --no-bundle`, live launch smoke check.
