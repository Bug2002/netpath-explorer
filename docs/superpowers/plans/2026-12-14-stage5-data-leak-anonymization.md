# Stage 5: Data Leak & Anonymization — Implementation Plan

**Design Spec:** `docs/superpowers/specs/2026-12-14-stage5-data-leak-anonymization-design.md`

## Task 1 — Stage 5 Domain Models
- **Files:** `crates/netpath-core/src/model.rs`
- **Verify:** `cargo test -p netpath-core model::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add Stage 5 anonymizer, anon trace, and data leak models`

## Task 2 — Anonymizer Intelligence & Data Leak Correlator
- **Files:** `crates/netpath-core/src/anon_trace.rs`, `crates/netpath-core/src/lib.rs`
- **Tests:** `classifies_vpn_adapters_ports_tor_exit_list_and_builds_inner_outer_chain_honestly`, `correlates_file_access_events_with_outbound_cloud_transfer_without_deanonymizing`, `parses_anonymizer_txt_tor_exit_and_csv_file_access_logs`
- **Verify:** `cargo test -p netpath-core anon_trace::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add Stage 5 ANON TRACE engine and file-flow leak correlator`

## Task 3 — SQLite `v5` Persistence
- **Files:** `crates/netpath-core/src/storage.rs`
- **Tests:** `sqlite_v5_migration_persists_anonymizer_lists_and_file_access_events`
- **Verify:** `cargo test -p netpath-core storage::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add SQLite v5 anonymizer list and file-access persistence`

## Task 4 — `src-tauri` Orchestration & Stage 5 IPC Commands
- **Files:** `src-tauri/src/{state,commands,lib}.rs`
- **Commands:** `import_anonymizer_list`, `list_anonymizer_entries`, `import_file_access_log`, `list_file_access_events`, `list_anon_traces`, `list_data_leak_incidents`
- **Tests:** `stage5_anon_trace_tor_list_and_file_correlation_workflow`
- **Verify:** `cargo test -p netpath-explorer-tauri --lib` && `cargo clippy --workspace --lib --tests -- -D warnings`
- **Commit:** `feat(backend): add Stage 5 anon trace and data leak Tauri IPC`

## Task 5 — Data Leak & Anon Trace UI & Full Verification
- **Files:** `src/types/netpath.ts`, `src/api/tauri.ts`, `src/components/DataLeakAnonView.tsx`, `src/App.tsx`
- **Verify:** `pnpm build`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --bin netpath-capture`, `cargo tauri build --debug --no-bundle`, live launch smoke check.
- **Commit:** `feat(ui): add Stage 5 Data Leak Investigator and ANON TRACE explorer`
