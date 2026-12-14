# Stage 8: Scale & Hardening — Design Specification

## Goal
Complete **Stage 8** of **NETPATH EXPLORER**: release compiler profile tuning, frontend lazy code-splitting to eliminate the >500 kB initial bundle warning, SQLite WAL integrity/compaction diagnostics, a repeatable core pipeline throughput test, and comprehensive Windows/Linux/Docker deployment and security-hardening documentation.

## Deliverables
1. **Release Profile (`Cargo.toml`):** `[profile.release]` configured with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`.
2. **SQLite Diagnostics & Compaction (`crates/netpath-core/src/storage.rs`):**
   - `StorageHealthReport` (`schema_version`, `integrity_ok`, `integrity_message`, `db_size_bytes`, `wal_size_bytes`, `session_count`, `flow_count`, `packet_count`, `alert_count`, `incident_count`, `inventory_count`).
   - `check_health()` running `PRAGMA integrity_check`, `PRAGMA user_version`, file/WAL size probes, and table counts.
   - `optimize_database()` running `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` and returning refreshed health stats.
3. **Throughput Regression Test (`crates/netpath-core/src/detection.rs`):** Synthetic 10,000-flow benchmark test asserting bounded latency, zero panics, and clean deduplicated outputs.
4. **Frontend Code-Splitting (`src/App.tsx`):** `React.lazy` + `<Suspense>` loading heavy secondary views (`GlobalMapView`, `TopologyDiagramView`, `AcademyView`, `IncidentCenterView`, `DataLeakAnonView`, `AlertCenterView`, `InventoryView`, `PacketTimelineView`) on demand so initial boot stays lean and clears the Vite >500 kB chunk warning.
5. **Maintenance IPC & UI:** `check_storage_health` and `optimize_database` Tauri commands + **Database Health & Maintenance** section inside `SettingsAuditView.tsx`.
6. **Hardening & Deployment Guide:** `docs/deployment-and-hardening.md`.
