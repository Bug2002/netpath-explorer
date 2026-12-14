# Stage 4: Threat Detection Core — Implementation Plan

**Design Spec:** `docs/superpowers/specs/2026-12-14-stage4-threat-detection-design.md`

## Task 1 — Stage 4 Models & `AppSettings` Extension
- **Files:** `crates/netpath-core/src/model.rs`
- **Tests First:** `stage4_models_round_trip_and_app_settings_backwards_compat`
- **Implement:** Add `AlertSeverity`, `AlertStatus`, `AlertSource`, `MitreMapping`, `DetectionRule`, `AlertRecord`, `AlertFilter`, `HostBaseline`, `ExternalIdsAvailability`, `IdsImportResult`; extend `AppSettings` with `#[serde(default)]` `suricata_path_override`, `zeek_path_override`, `suricata_rules_path`.
- **Verify:** `cargo test -p netpath-core model::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add Stage 4 threat detection alert, rule, and IDS models`

## Task 2 — Pure-Rust Detection Engine & Behavioral Correlation
- **Files:** `crates/netpath-core/src/detection.rs`, `crates/netpath-core/src/lib.rs`
- **Tests First:**
  - `detects_arp_flip_dns_tunnel_port_scan_lateral_http_beacon_tls_and_spike`
  - `metadata_first_none_http_path_skips_uri_rule_without_false_positive`
  - `sysmon_event_3_and_22_correlate_with_pid_and_image_and_respect_disabled_rules`
- **Implement:** `default_detection_rules()`, `evaluate_detection(&DetectionInput) -> DetectionOutput` (computing updated `HostBaseline`s and deterministic `fingerprint`-deduplicated `AlertRecord`s), `evaluate_sysmon_event(&SysmonEvent, ...)`, `evaluate_arp_conflict(&ArpConflict)`.
- **Verify:** `cargo test -p netpath-core detection::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add pure-Rust threat detection and behavioral correlation engine`

## Task 3 — Optional Suricata EVE JSON & Zeek Log Adapters
- **Files:** `crates/netpath-core/src/ids_adapters.rs`, `crates/netpath-core/src/lib.rs`
- **Tests First:**
  - `parses_suricata_eve_alerts_and_counts_malformed_lines`
  - `parses_zeek_tsv_notice_and_json_dns_ssl_logs`
  - `detect_ids_availability_and_missing_binary_error_are_honest`
- **Implement:** `detect_external_ids_availability`, `parse_suricata_eve_file`, `parse_zeek_log_file`, `run_suricata_on_pcap`, `run_zeek_on_pcap`.
- **Verify:** `cargo test -p netpath-core ids_adapters::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add optional Suricata EVE JSON and Zeek log adapters`

## Task 4 — SQLite `v4` Schema & Alert/Rule/Baseline Persistence
- **Files:** `crates/netpath-core/src/storage.rs`
- **Tests First:** `sqlite_v4_migration_preserves_v3_data_and_persists_alerts_rules_baselines`
- **Implement:** Migrate `user_version = 4` (`alerts`, `detection_rules`, `host_baselines`), upsert preserving existing analyst feedback status/note, rule toggle CRUD, baseline upsert/list, alert filtering, `reset_session_data()` clearing `alerts`/`host_baselines` while keeping `detection_rules`.
- **Verify:** `cargo test -p netpath-core storage::tests` && `cargo clippy -p netpath-core --all-targets -- -D warnings`
- **Commit:** `feat(core): add SQLite v4 alerts, detection rules, and host baseline storage`

## Task 5 — `src-tauri` Orchestration & Stage 4 IPC Commands
- **Files:** `src-tauri/src/state.rs`, `src-tauri/src/commands.rs`, `src-tauri/src/lib.rs`
- **Tests First:** `stage4_pcap_scan_sysmon_correlation_feedback_and_ids_import`
- **Implement:** Wire 9 Stage 4 IPC commands (`list_alerts`, `update_alert_status`, `run_detection_scan`, `list_detection_rules`, `set_detection_rule_enabled`, `get_ids_availability`, `import_ids_log_file`, `run_external_ids_on_session`, `list_host_baselines`), auto-scan on `import_pcap()` & `discover_lan()` conflicts & live `PipeEvent::Sysmon`, and audit every feedback/rule/scan/import action.
- **Verify:** `cargo test -p netpath-explorer-tauri --lib` && `cargo clippy --workspace --lib --tests -- -D warnings`
- **Commit:** `feat(backend): orchestrate Stage 4 detection scans, Sysmon alerts, and IDS IPC`

## Task 6 — Alert Center UI, Settings Overrides & Full Verification
- **Files:** `src/types/netpath.ts`, `src/api/tauri.ts`, `src/components/AlertCenterView.tsx`, `src/components/SettingsAuditView.tsx`, `src/App.tsx`
- **Implement:** Alert Center workspace with severity/status/source filters, analyst feedback (`Confirm Threat` / `Mark Benign` / `Resolve` / `Reopen` + note), MITRE badges, rule enable/disable drawer, baseline view, EVE/Zeek log importer, one-click flow/packet jump into Evidence Microscope / Packet Inspector, Settings IDS path overrides, and live open-alert badge on `Alerts` tab.
- **Verify:**
  1. `pnpm build`
  2. `cargo test --workspace`
  3. `cargo clippy --workspace --all-targets -- -D warnings`
  4. `cargo build --bin netpath-capture`
  5. `cargo tauri build --debug --no-bundle`
  6. Live unprivileged launch smoke test (`target\debug\netpath-explorer.exe`, check `Responding` + `MainWindowTitle`, stop cleanly).
- **Commit:** `feat(ui): add Stage 4 Alert Center, analyst feedback, and IDS settings`
