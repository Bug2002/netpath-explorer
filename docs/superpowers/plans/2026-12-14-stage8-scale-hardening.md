# Stage 8: Scale & Hardening — Implementation Plan

**Design Spec:** `docs/superpowers/specs/2026-12-14-stage8-scale-hardening-design.md`

## Task 1 — Docs & Release Profile
- **Files:** `Cargo.toml`, `docs/deployment-and-hardening.md`

## Task 2 — SQLite Health/Compact & 10k Throughput Test (`netpath-core`)
- **Files:** `crates/netpath-core/src/storage.rs`, `crates/netpath-core/src/detection.rs`
- **Tests:** `sqlite_health_check_and_optimize_succeed`, `throughput_evaluates_10000_flows_without_panicking`

## Task 3 — Maintenance IPC (`src-tauri`)
- **Files:** `src-tauri/src/{state,commands,lib}.rs`
- **Commands:** `check_storage_health`, `optimize_database`

## Task 4 — Frontend Lazy Code-Splitting & DB Health UI (`src/`)
- **Files:** `src/types/netpath.ts`, `src/api/tauri.ts`, `src/components/SettingsAuditView.tsx`, `src/App.tsx`
- **Verify:** `pnpm build` (zero >500 kB chunk warnings), `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, `cargo tauri build --debug --no-bundle`, live launch smoke check.
