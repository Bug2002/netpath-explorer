# Stage 6: Incidents & Integrations — Implementation Plan

**Design Spec:** `docs/superpowers/specs/2026-12-14-stage6-incidents-integrations-design.md`

## Task 1 — Stage 6 Domain Models
- **Files:** `crates/netpath-core/src/model.rs`
- **Verify:** `cargo test -p netpath-core model::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`

## Task 2 — Incidents, Outage Dual-Check, Blast Radius & Integrations Engine
- **Files:** `crates/netpath-core/src/incidents.rs`, `crates/netpath-core/src/lib.rs`
- **Tests:** `dual_outage_check_distinguishes_icmp_filtered_from_true_outage`, `blast_radius_bfs_computes_downstream_devices_and_countries`, `loopback_github_sync_and_slack_webhook_never_leak_tokens_in_errors`

## Task 3 — SQLite `v6` Persistence
- **Files:** `crates/netpath-core/src/storage.rs`
- **Tests:** `sqlite_v6_migration_persists_incidents_timeline_and_integrations`

## Task 4 — `src-tauri` Orchestration & Stage 6 IPC Commands
- **Files:** `src-tauri/src/{state,commands,lib}.rs`
- **Commands:** `list_incidents`, `create_incident`, `update_incident_status`, `add_incident_note`, `save_incident_postmortem`, `check_target_outage`, `compute_blast_radius`, `save_integration`, `list_integrations`, `delete_integration`, `sync_integration`, `export_incident_webhook`
- **Tests:** `stage6_outage_check_incident_timeline_blast_radius_and_masked_integration_sync`

## Task 5 — Incident Center UI & Full Verification
- **Files:** `src/types/netpath.ts`, `src/api/tauri.ts`, `src/components/IncidentCenterView.tsx`, `src/App.tsx`
- **Verify:** `pnpm build`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, `cargo tauri build --debug --no-bundle`, live launch smoke check.
