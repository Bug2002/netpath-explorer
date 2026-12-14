//! SQLite WAL-backed persistence store for sessions, flows, packets, DNS/TLS/HTTP evidence,
//! processes, audit logs, and validated application settings.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::Value;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::correlator::CorrelatedOutput;
use crate::detection::default_detection_rules;
use crate::model::{
    AdapterCaptureStats, AlertFilter, AlertRecord, AlertSeverity, AlertSource, AlertStatus,
    AnonymizerEntry, AnonymizerKind, AppSettings, ArpConflict, AuditLogEntry, BlastRadiusSummary,
    CaptureMode, CaptureSession, Confidence, CoreError, DetectionRule, Device, DeviceInterface,
    DeviceType, Direction, DnsEvent, ExternalCommitRef, FileAccessEvent, FlowEvidence, FlowRecord,
    GeoRecord, HostBaseline, HttpRequest, IncidentEventKind, IncidentRecord, IncidentStatus,
    IncidentTimelineEvent, IntegrationConfig, IntegrationKind, InventoryAsset, L2DiscoveryEvent,
    L2DiscoveryProtocol, LinkRecord, LinkStatus, MitreMapping, PacketRecord, PrivacyMode,
    ProbeProtocol, ProcessRecord, RouteHop, RouteTrace, SensorHealth, SnmpPollResult,
    SnmpTargetConfig, TlsSession, TopologyLayer,
};

const MIN_SEGMENT_BYTES: u64 = 512;
const MIN_MAX_SEGMENTS: u32 = 1;
const MIN_MAX_PACKET_ROWS: u64 = 1;
const MIN_IN_RAM_SNAPLEN: u32 = 128;

/// Filter criteria for querying persisted [`FlowRecord`] rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FlowFilter {
    /// Exact interface label match (e.g., `"Wi-Fi"`, `"Loopback"`).
    pub interface_name: Option<String>,
    /// Case-insensitive L4 protocol match (e.g., `"TCP"`, `"UDP"`).
    pub protocol: Option<String>,
    /// Match either `src_ip` or `dst_ip`.
    pub ip: Option<String>,
    /// Match either `src_port` or `dst_port`.
    pub port: Option<u16>,
    /// Exact owning Windows process ID match.
    pub process_id: Option<u32>,
    /// Case-insensitive substring search across endpoints, process name, TLS SNI, protocol, and flow ID.
    pub search: Option<String>,
    /// Optional row limit.
    pub limit: Option<u32>,
    /// Optional pagination offset.
    pub offset: Option<u32>,
}

/// Filter criteria for querying persisted [`PacketRecord`] rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PacketFilter {
    /// Exact parent flow ID match.
    pub flow_id: Option<String>,
    /// Exact interface label match.
    pub interface_name: Option<String>,
    /// Match either `src_ip` or `dst_ip`.
    pub ip: Option<String>,
    /// Match either `src_port` or `dst_port`.
    pub port: Option<u16>,
    /// Case-insensitive match against `l4_protocol` or `app_protocol`.
    pub protocol: Option<String>,
    /// Case-insensitive substring search across summary, endpoints, protocol, and IDs.
    pub search: Option<String>,
    /// Optional row limit.
    pub limit: Option<u32>,
    /// Optional pagination offset.
    pub offset: Option<u32>,
}

/// Time-windowed throughput bucket computed from persisted packets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThroughputBucket {
    /// Inclusive window start timestamp in nanoseconds since Unix epoch.
    pub bucket_start_ns: i64,
    /// Exclusive window end timestamp in nanoseconds since Unix epoch.
    pub bucket_end_ns: i64,
    /// Total original bytes of ingress packets in this window.
    pub ingress_bytes: u64,
    /// Total original bytes of egress packets in this window.
    pub egress_bytes: u64,
    /// Total original bytes of loopback or unknown-direction packets in this window.
    pub other_bytes: u64,
    /// Packet count observed in this window.
    pub packet_count: u64,
}

/// Aggregate traffic volume attributed to a single OS process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTalker {
    /// Owning Windows process ID, if known.
    pub process_id: Option<u32>,
    /// Process executable basename, if known.
    pub process_name: Option<String>,
    /// Combined transmitted + received bytes across flows for this process.
    pub bytes_total: u64,
    /// Transmitted bytes across flows for this process.
    pub bytes_tx: u64,
    /// Received bytes across flows for this process.
    pub bytes_rx: u64,
    /// Number of flows attributed to this process.
    pub flow_count: u64,
    /// Highest attribution confidence observed for this process.
    pub confidence: Confidence,
}

/// Aggregate traffic volume associated with a remote IP endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTalker {
    /// Remote endpoint IP address.
    pub remote_ip: String,
    /// Observed TLS SNI hostname associated with this remote IP, if any.
    pub tls_sni: Option<String>,
    /// Combined transmitted + received bytes across flows to this remote IP.
    pub bytes_total: u64,
    /// Transmitted bytes across flows to this remote IP.
    pub bytes_tx: u64,
    /// Received bytes across flows to this remote IP.
    pub bytes_rx: u64,
    /// Number of flows involving this remote IP.
    pub flow_count: u64,
    /// Total packets involving this remote IP.
    pub packet_count: u64,
}

/// Aggregated Live Monitor dashboard snapshot returned from SQLite telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    /// Active or queried capture session, if any exists.
    pub session: Option<CaptureSession>,
    /// Total persisted flows for the session.
    pub total_flows: u64,
    /// Total persisted packet rows currently stored for the session.
    pub total_packets: u64,
    /// Count of persisted packet rows whose raw PCAPNG bytes were evicted.
    pub evicted_packets: u64,
    /// Total bytes observed across flows (or packets when no flows exist).
    pub total_bytes: u64,
    /// Time-bucketed ingress/egress/other byte series.
    pub throughput_series: Vec<ThroughputBucket>,
    /// Top talking attributed processes sorted by total bytes descending.
    pub top_processes: Vec<ProcessTalker>,
    /// Top remote destination endpoints sorted by total bytes descending.
    pub top_remotes: Vec<RemoteTalker>,
    /// Baseline sensor health and adapter counters derived from persisted state.
    pub sensor_stats: SensorHealth,
}

/// Scoped single-connection SQLite write transaction for atomic multi-step mutations.
pub struct SqliteWriteTx<'a> {
    tx: Transaction<'a>,
}

impl SqliteWriteTx<'_> {
    /// Inserts or updates a [`CaptureSession`] header record inside this transaction.
    pub fn upsert_session(&mut self, session: &CaptureSession) -> Result<(), CoreError> {
        upsert_session_conn(&self.tx, session)
    }

    /// Persists a batch of [`CorrelatedOutput`]s and [`ProcessRecord`]s inside this transaction.
    pub fn flush_batch(
        &mut self,
        outputs: &[CorrelatedOutput],
        processes: &[ProcessRecord],
    ) -> Result<(), CoreError> {
        flush_batch_conn(&self.tx, outputs, processes)
    }

    /// Appends an immutable entry to `audit_logs` inside this transaction.
    pub fn append_audit(&mut self, entry: &AuditLogEntry) -> Result<(), CoreError> {
        insert_audit_conn(&self.tx, entry)
    }
}

/// Diagnostic health summary and compaction report for the local SQLite database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageHealthReport {
    pub schema_version: i64,
    pub integrity_ok: bool,
    pub integrity_message: String,
    pub db_size_bytes: u64,
    pub wal_size_bytes: u64,
    pub session_count: u64,
    pub flow_count: u64,
    pub packet_count: u64,
    pub alert_count: u64,
    pub incident_count: u64,
    pub inventory_count: u64,
}

/// Thread-safe SQLite WAL persistence store for all Stage 1 endpoint network evidence.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
    db_path: Option<PathBuf>,
}

impl SqliteStore {
    /// Opens or creates a file-backed SQLite database at `path` in WAL mode and runs schema migrations.
    pub fn open(path: &Path) -> Result<Self, CoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: Some(path.to_path_buf()),
        })
    }

    /// Opens an isolated in-memory SQLite database for headless unit/integration tests.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: None,
        })
    }

    /// Runs `PRAGMA integrity_check`, reports schema version, file/WAL sizes, and core row counts.
    pub fn check_health(&self) -> Result<StorageHealthReport, CoreError> {
        let conn = self.lock_conn()?;
        let schema_version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(db_err)?;
        let integrity_message: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(db_err)?;
        let integrity_ok = integrity_message.eq_ignore_ascii_case("ok");

        let count = |table: &str| -> Result<u64, CoreError> {
            let v: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                .map_err(db_err)?;
            i64_to_u64(v)
        };

        let (db_size_bytes, wal_size_bytes) = if let Some(ref p) = self.db_path {
            let db_len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let mut wal_os = p.as_os_str().to_os_string();
            wal_os.push("-wal");
            let wal_len = std::fs::metadata(PathBuf::from(wal_os))
                .map(|m| m.len())
                .unwrap_or(0);
            (db_len, wal_len)
        } else {
            (0, 0)
        };

        Ok(StorageHealthReport {
            schema_version,
            integrity_ok,
            integrity_message,
            db_size_bytes,
            wal_size_bytes,
            session_count: count("capture_sessions")?,
            flow_count: count("flows")?,
            packet_count: count("packets")?,
            alert_count: count("alerts")?,
            incident_count: count("incidents")?,
            inventory_count: count("inventory_assets")?,
        })
    }

    /// Truncates the WAL log and compacts the database via `VACUUM`, returning refreshed health stats.
    pub fn optimize_database(&self) -> Result<StorageHealthReport, CoreError> {
        {
            let conn = self.lock_conn()?;
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
                .map_err(db_err)?;
        }
        self.check_health()
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CoreError> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Database("SQLite connection mutex poisoned".to_string()))
    }

    /// Executes `f` inside a single `IMMEDIATE` SQLite write transaction, rolling back on error.
    pub fn with_write_tx<T, F>(&self, f: F) -> Result<T, CoreError>
    where
        F: FnOnce(&mut SqliteWriteTx<'_>) -> Result<T, CoreError>,
    {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let mut write_tx = SqliteWriteTx { tx };
        let res = f(&mut write_tx)?;
        write_tx.tx.commit().map_err(db_err)?;
        Ok(res)
    }

    /// Inserts or updates a [`CaptureSession`] header record.
    pub fn upsert_session(&self, session: &CaptureSession) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        upsert_session_conn(&conn, session)
    }

    /// Fetches a single [`CaptureSession`] by `session_id`, if present.
    pub fn get_session(&self, session_id: &str) -> Result<Option<CaptureSession>, CoreError> {
        let conn = self.lock_conn()?;
        get_session_conn(&conn, session_id)
    }

    /// Lists all persisted capture sessions ordered newest first.
    pub fn list_sessions(&self) -> Result<Vec<CaptureSession>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT session_id, mode, adapters_json, privacy_mode,
                        source_file_path, source_file_sha256, source_file_len,
                        started_at_ns, ended_at_ns
                 FROM capture_sessions
                 ORDER BY started_at_ns DESC, rowid DESC",
            )
            .map_err(db_err)?;

        let rows = stmt.query_map([], row_to_session).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Persists a batch of [`CorrelatedOutput`]s and [`ProcessRecord`]s atomically in one transaction.
    ///
    /// Callers must ensure each referenced `session_id` has already been inserted via [`Self::upsert_session`].
    pub fn flush_batch(
        &self,
        outputs: &[CorrelatedOutput],
        processes: &[ProcessRecord],
    ) -> Result<(), CoreError> {
        if outputs.is_empty() && processes.is_empty() {
            return Ok(());
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        flush_batch_conn(&tx, outputs, processes)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Marks all packets backed by `pcap_file` as `raw_evicted = 1`, keeping parent flows intact,
    /// and appends an `"ring_buffer_evict"` entry to `audit_logs`.
    pub fn evict_pcap_file(&self, pcap_file: &str, os_user: &str) -> Result<u64, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let affected = tx
            .execute(
                "UPDATE packets SET raw_evicted = 1 WHERE pcap_file = ?1 AND raw_evicted = 0",
                params![pcap_file],
            )
            .map_err(db_err)? as u64;

        let audit = AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: os_user.to_string(),
            action: "ring_buffer_evict".to_string(),
            details_json: serde_json::json!({
                "pcap_file": pcap_file,
                "packets_marked_evicted": affected,
            }),
        };
        insert_audit_conn(&tx, &audit)?;

        tx.commit().map_err(db_err)?;
        Ok(affected)
    }

    /// Prunes the oldest packet rows when the `packets` table exceeds `max_packet_rows`,
    /// preserving all parent `flows` and L7 metadata summaries.
    pub fn enforce_packet_row_cap(&self, max_packet_rows: u64) -> Result<u64, CoreError> {
        if max_packet_rows < MIN_MAX_PACKET_ROWS {
            return Err(CoreError::InvalidConfig(format!(
                "max_packet_rows must be >= {MIN_MAX_PACKET_ROWS}"
            )));
        }

        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let total: i64 = tx
            .query_row("SELECT COUNT(*) FROM packets", [], |row| row.get(0))
            .map_err(db_err)?;
        let total_u64 = i64_to_u64(total)?;

        if total_u64 <= max_packet_rows {
            tx.commit().map_err(db_err)?;
            return Ok(0);
        }

        let to_prune = u64_to_i64(total_u64 - max_packet_rows)?;
        let deleted = tx
            .execute(
                "DELETE FROM packets
                 WHERE packet_id IN (
                     SELECT packet_id
                     FROM packets
                     ORDER BY timestamp_ns ASC, rowid ASC
                     LIMIT ?1
                 )",
                params![to_prune],
            )
            .map_err(db_err)? as u64;

        if deleted > 0 {
            let audit = AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user: "system".to_string(),
                action: "packet_row_cap_prune".to_string(),
                details_json: serde_json::json!({
                    "pruned_rows": deleted,
                    "max_packet_rows": max_packet_rows,
                }),
            };
            insert_audit_conn(&tx, &audit)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(deleted)
    }

    /// Appends an immutable entry to `audit_logs`.
    pub fn append_audit(&self, entry: &AuditLogEntry) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        insert_audit_conn(&tx, entry)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists entries from `audit_logs` ordered newest first.
    pub fn list_audit_logs(&self, limit: Option<u32>) -> Result<Vec<AuditLogEntry>, CoreError> {
        let conn = self.lock_conn()?;
        let mut sql = String::from(
            "SELECT audit_id, timestamp_ns, os_user, action, details_json
             FROM audit_logs
             ORDER BY timestamp_ns DESC, rowid DESC",
        );
        let mut params_vec: Vec<Value> = Vec::new();
        if let Some(lim) = limit {
            sql.push_str(" LIMIT ?1");
            params_vec.push(Value::Integer(i64::from(lim)));
        }

        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params_vec), row_to_audit)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists flows matching optional `session_id` and [`FlowFilter`], ordered by latest activity descending.
    pub fn list_flows(
        &self,
        session_id: Option<&str>,
        filter: &FlowFilter,
    ) -> Result<Vec<FlowRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut conditions: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(sid) = session_id {
            values.push(Value::Text(sid.to_string()));
            conditions.push(format!("session_id = ?{}", values.len()));
        }
        if let Some(iface) = filter
            .interface_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            values.push(Value::Text(iface.to_string()));
            conditions.push(format!("interface_name = ?{}", values.len()));
        }
        if let Some(proto) = filter.protocol.as_deref().filter(|s| !s.trim().is_empty()) {
            values.push(Value::Text(proto.trim().to_ascii_lowercase()));
            conditions.push(format!("LOWER(protocol) = ?{}", values.len()));
        }
        if let Some(ip) = filter.ip.as_deref().filter(|s| !s.trim().is_empty()) {
            values.push(Value::Text(ip.trim().to_string()));
            let p = values.len();
            conditions.push(format!("(src_ip = ?{p} OR dst_ip = ?{p})"));
        }
        if let Some(port) = filter.port {
            values.push(Value::Integer(i64::from(port)));
            let p = values.len();
            conditions.push(format!("(src_port = ?{p} OR dst_port = ?{p})"));
        }
        if let Some(pid) = filter.process_id {
            values.push(Value::Integer(i64::from(pid)));
            conditions.push(format!("process_id = ?{}", values.len()));
        }
        if let Some(search) = filter.search.as_deref().filter(|s| !s.trim().is_empty()) {
            let pattern = format!("%{}%", escape_like(&search.trim().to_ascii_lowercase()));
            values.push(Value::Text(pattern));
            let p = values.len();
            conditions.push(format!(
                "(LOWER(src_ip) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(dst_ip) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(process_name, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(tls_sni, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(protocol) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(interface_name) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(flow_id) LIKE ?{p} ESCAPE '\\')"
            ));
        }

        let mut sql = String::from(
            "SELECT flow_id, session_id, interface_name, protocol,
                    src_ip, dst_ip, src_port, dst_port,
                    start_ns, end_ns, bytes_tx, bytes_rx, packet_count, retransmits,
                    handshake_rtt_ms, tcp_state, process_id, process_name,
                    attribution_source, attribution_confidence,
                    dns_event_id, dns_confidence, tls_sni
             FROM flows",
        );
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(" ORDER BY end_ns DESC, start_ns DESC, rowid DESC");
        append_limit_offset(&mut sql, &mut values, filter.limit, filter.offset);

        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values), row_to_flow)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Collects complete forensic evidence for a flow (process lineage, DNS, TLS, HTTP, packet count).
    pub fn get_flow_evidence(&self, flow_id: &str) -> Result<Option<FlowEvidence>, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(db_err)?;

        let flow = tx
            .query_row(
                "SELECT flow_id, session_id, interface_name, protocol,
                        src_ip, dst_ip, src_port, dst_port,
                        start_ns, end_ns, bytes_tx, bytes_rx, packet_count, retransmits,
                        handshake_rtt_ms, tcp_state, process_id, process_name,
                        attribution_source, attribution_confidence,
                        dns_event_id, dns_confidence, tls_sni
                 FROM flows
                 WHERE flow_id = ?1",
                params![flow_id],
                row_to_flow,
            )
            .optional()
            .map_err(db_err)?;

        let Some(flow) = flow else {
            tx.commit().map_err(db_err)?;
            return Ok(None);
        };

        let process = if let Some(pid) = flow.process_id {
            tx.query_row(
                "SELECT record_id, session_id, pid, parent_pid, exe_path, name, username,
                        first_seen_ns, last_seen_ns, source, confidence
                 FROM processes
                 WHERE session_id = ?1 AND pid = ?2",
                params![flow.session_id, pid],
                row_to_process,
            )
            .optional()
            .map_err(db_err)?
        } else {
            None
        };

        let parent_process = if let Some(ppid) = process.as_ref().and_then(|p| p.parent_pid) {
            tx.query_row(
                "SELECT record_id, session_id, pid, parent_pid, exe_path, name, username,
                        first_seen_ns, last_seen_ns, source, confidence
                 FROM processes
                 WHERE session_id = ?1 AND pid = ?2",
                params![flow.session_id, ppid],
                row_to_process,
            )
            .optional()
            .map_err(db_err)?
        } else {
            None
        };

        let dns_events = {
            let mut dns_stmt = tx
                .prepare(
                    "SELECT dns_id, session_id, flow_id, timestamp_ns,
                            query_name, query_type, rcode, answers_json,
                            latency_ms, process_id, source, confidence
                     FROM dns_events
                     WHERE flow_id = ?1 OR (?2 IS NOT NULL AND dns_id = ?2)
                     ORDER BY timestamp_ns ASC, rowid ASC",
                )
                .map_err(db_err)?;
            let dns_rows = dns_stmt
                .query_map(params![flow.flow_id, flow.dns_event_id], row_to_dns)
                .map_err(db_err)?;
            collect_rows(dns_rows)?
        };

        let tls_sessions = {
            let mut tls_stmt = tx
                .prepare(
                    "SELECT tls_id, flow_id, timestamp_ns, sni, tls_version, cipher_suite,
                            alpn, handshake_ms, source, confidence
                     FROM tls_sessions
                     WHERE flow_id = ?1
                     ORDER BY timestamp_ns ASC, rowid ASC",
                )
                .map_err(db_err)?;
            let tls_rows = tls_stmt
                .query_map(params![flow.flow_id], row_to_tls)
                .map_err(db_err)?;
            collect_rows(tls_rows)?
        };

        let http_requests = {
            let mut http_stmt = tx
                .prepare(
                    "SELECT http_id, flow_id, timestamp_ns, method, host, path,
                            status_code, source, confidence
                     FROM http_requests
                     WHERE flow_id = ?1
                     ORDER BY timestamp_ns ASC, rowid ASC",
                )
                .map_err(db_err)?;
            let http_rows = http_stmt
                .query_map(params![flow.flow_id], row_to_http)
                .map_err(db_err)?;
            collect_rows(http_rows)?
        };

        let packet_count_stored: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM packets WHERE flow_id = ?1",
                params![flow.flow_id],
                |row| row.get(0),
            )
            .map_err(db_err)?;
        let packet_count_stored = i64_to_u64(packet_count_stored)?;

        tx.commit().map_err(db_err)?;

        let mut missing_evidence_notes = Vec::new();
        if flow.process_id.is_none() {
            missing_evidence_notes.push(
                "Process attribution unavailable (socket closed before correlation or capture lacked elevated Sysmon/IP Helper match)".to_string(),
            );
        }
        if flow.dns_event_id.is_none() && dns_events.is_empty() {
            missing_evidence_notes
                .push("No prior DNS resolution matched for destination IP".to_string());
        }
        if flow.protocol.eq_ignore_ascii_case("TCP") && flow.handshake_rtt_ms.is_none() {
            missing_evidence_notes.push(
                "TCP handshake RTT unavailable (SYN and SYN-ACK not both observed)".to_string(),
            );
        }
        if packet_count_stored < flow.packet_count {
            missing_evidence_notes.push(
                "Some packets for this flow were pruned by the SQLite packet row cap".to_string(),
            );
        }

        Ok(Some(FlowEvidence {
            flow,
            process,
            parent_process,
            dns_events,
            tls_sessions,
            http_requests,
            packet_count_stored,
            missing_evidence_notes,
        }))
    }

    /// Lists packets matching optional `session_id` and [`PacketFilter`], ordered chronologically.
    pub fn list_packets(
        &self,
        session_id: Option<&str>,
        filter: &PacketFilter,
    ) -> Result<Vec<PacketRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut conditions: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(sid) = session_id {
            values.push(Value::Text(sid.to_string()));
            conditions.push(format!("session_id = ?{}", values.len()));
        }
        if let Some(fid) = filter.flow_id.as_deref().filter(|s| !s.trim().is_empty()) {
            values.push(Value::Text(fid.to_string()));
            conditions.push(format!("flow_id = ?{}", values.len()));
        }
        if let Some(iface) = filter
            .interface_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            values.push(Value::Text(iface.to_string()));
            conditions.push(format!("interface_name = ?{}", values.len()));
        }
        if let Some(ip) = filter.ip.as_deref().filter(|s| !s.trim().is_empty()) {
            values.push(Value::Text(ip.trim().to_string()));
            let p = values.len();
            conditions.push(format!("(src_ip = ?{p} OR dst_ip = ?{p})"));
        }
        if let Some(port) = filter.port {
            values.push(Value::Integer(i64::from(port)));
            let p = values.len();
            conditions.push(format!("(src_port = ?{p} OR dst_port = ?{p})"));
        }
        if let Some(proto) = filter.protocol.as_deref().filter(|s| !s.trim().is_empty()) {
            values.push(Value::Text(proto.trim().to_ascii_lowercase()));
            let p = values.len();
            conditions.push(format!(
                "(LOWER(l4_protocol) = ?{p} OR LOWER(COALESCE(app_protocol, '')) = ?{p})"
            ));
        }
        if let Some(search) = filter.search.as_deref().filter(|s| !s.trim().is_empty()) {
            let pattern = format!("%{}%", escape_like(&search.trim().to_ascii_lowercase()));
            values.push(Value::Text(pattern));
            let p = values.len();
            conditions.push(format!(
                "(LOWER(summary) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(src_ip, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(dst_ip, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(interface_name) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(l4_protocol) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(app_protocol, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(COALESCE(flow_id, '')) LIKE ?{p} ESCAPE '\\'
                  OR LOWER(packet_id) LIKE ?{p} ESCAPE '\\')"
            ));
        }

        let mut sql = String::from(
            "SELECT packet_id, session_id, flow_id, pcap_file, pcap_packet_index,
                    raw_evicted, timestamp_ns, interface_name, direction,
                    src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                    l4_protocol, app_protocol, orig_len, captured_in_ram_len, stored_len,
                    tcp_flags, seq_num, ack_num, payload_sha256,
                    summary, source, confidence
             FROM packets",
        );
        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }
        sql.push_str(" ORDER BY timestamp_ns ASC, rowid ASC");
        append_limit_offset(&mut sql, &mut values, filter.limit, filter.offset);

        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values), row_to_packet)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Fetches a single [`PacketRecord`] strictly by its `packet_id`.
    pub fn get_packet_by_id(&self, packet_id: &str) -> Result<Option<PacketRecord>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT packet_id, session_id, flow_id, pcap_file, pcap_packet_index,
                    raw_evicted, timestamp_ns, interface_name, direction,
                    src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                    l4_protocol, app_protocol, orig_len, captured_in_ram_len, stored_len,
                    tcp_flags, seq_num, ack_num, payload_sha256,
                    summary, source, confidence
             FROM packets
             WHERE packet_id = ?1",
            params![packet_id],
            row_to_packet,
        )
        .optional()
        .map_err(db_err)
    }

    /// Reads persisted [`AppSettings`], returning [`AppSettings::default()`] if none were saved yet.
    pub fn get_settings(&self) -> Result<AppSettings, CoreError> {
        let conn = self.lock_conn()?;
        get_settings_conn(&conn)
    }

    /// Validates retention/snaplen bounds and persists [`AppSettings`].
    pub fn save_settings(&self, settings: &AppSettings) -> Result<(), CoreError> {
        validate_settings(settings)?;
        let json = serde_json::to_string(settings)?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO settings (id, settings_json, updated_at_ns)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET
                 settings_json = excluded.settings_json,
                 updated_at_ns = excluded.updated_at_ns",
            params![json, now_ns()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Persists or updates cached geographic/ASN/CDN/IXP metadata for an IP address.
    pub fn upsert_geo_record(&self, geo: &GeoRecord) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        upsert_geo_record_conn(&conn, geo)
    }

    /// Reads cached geographic/ASN/CDN/IXP metadata for `ip`, if present.
    pub fn get_geo_record(&self, ip: &str) -> Result<Option<GeoRecord>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT ip, lat, lon, accuracy_radius_km, country, city, asn, as_org,
                    cdn_provider, ixp_name, is_anycast_or_cdn, is_private_or_reserved,
                    source, confidence, observed_at_ns
             FROM geo_cache
             WHERE ip = ?1",
            params![ip],
            row_to_geo_record,
        )
        .optional()
        .map_err(db_err)
    }

    /// Lists all cached [`GeoRecord`] entries in SQLite.
    pub fn list_geo_records(&self) -> Result<Vec<GeoRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT ip, lat, lon, accuracy_radius_km, country, city, asn, as_org,
                        cdn_provider, ixp_name, is_anycast_or_cdn, is_private_or_reserved,
                        source, confidence, observed_at_ns
                 FROM geo_cache
                 ORDER BY observed_at_ns DESC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_geo_record).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Persists a completed [`RouteTrace`] and its [`RouteHop`] rows in a single write transaction.
    pub fn save_route_trace(&self, trace: &RouteTrace) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        tx.execute(
            "INSERT INTO route_traces (
                trace_id, session_id, flow_id, target_ip, target_host, probe_protocol,
                tcp_reachable, tcp_probe_port, tcp_connect_ms, max_hops, reached_target,
                asymmetric_divergence, divergence_note, started_at_ns, ended_at_ns, source
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16
            )
            ON CONFLICT(trace_id) DO UPDATE SET
                session_id = excluded.session_id,
                flow_id = excluded.flow_id,
                target_ip = excluded.target_ip,
                target_host = excluded.target_host,
                probe_protocol = excluded.probe_protocol,
                tcp_reachable = excluded.tcp_reachable,
                tcp_probe_port = excluded.tcp_probe_port,
                tcp_connect_ms = excluded.tcp_connect_ms,
                max_hops = excluded.max_hops,
                reached_target = excluded.reached_target,
                asymmetric_divergence = excluded.asymmetric_divergence,
                divergence_note = excluded.divergence_note,
                started_at_ns = excluded.started_at_ns,
                ended_at_ns = excluded.ended_at_ns,
                source = excluded.source",
            params![
                trace.trace_id,
                trace.session_id,
                trace.flow_id,
                trace.target_ip,
                trace.target_host,
                probe_protocol_to_str(trace.probe_protocol),
                trace.tcp_reachable.map(i64::from),
                trace.tcp_probe_port.map(i64::from),
                trace.tcp_connect_ms,
                i64::from(trace.max_hops),
                i64::from(trace.reached_target),
                i64::from(trace.asymmetric_divergence),
                trace.divergence_note,
                trace.started_at_ns,
                trace.ended_at_ns,
                trace.source,
            ],
        )
        .map_err(db_err)?;

        tx.execute(
            "DELETE FROM route_hops WHERE trace_id = ?1",
            params![trace.trace_id],
        )
        .map_err(db_err)?;

        for hop in &trace.hops {
            let geo_json = hop
                .geo
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            tx.execute(
                "INSERT INTO route_hops (
                    hop_id, trace_id, ttl, hop_ip, rdns_hostname,
                    rtt_min_ms, rtt_avg_ms, rtt_max_ms, probes_sent, probes_received,
                    is_unknown_hop, asn, as_org, geo_json, estimated_cable,
                    ixp_name, confidence
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17
                )",
                params![
                    hop.hop_id,
                    trace.trace_id,
                    i64::from(hop.ttl),
                    hop.hop_ip,
                    hop.rdns_hostname,
                    hop.rtt_min_ms,
                    hop.rtt_avg_ms,
                    hop.rtt_max_ms,
                    i64::from(hop.probes_sent),
                    i64::from(hop.probes_received),
                    i64::from(hop.is_unknown_hop),
                    hop.asn.map(i64::from),
                    hop.as_org,
                    geo_json,
                    hop.estimated_cable,
                    hop.ixp_name,
                    confidence_to_str(hop.confidence),
                ],
            )
            .map_err(db_err)?;

            if let Some(geo) = &hop.geo {
                upsert_geo_record_conn(&tx, geo)?;
            }
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Reads a [`RouteTrace`] with all ordered hops by `trace_id`.
    pub fn get_route_trace(&self, trace_id: &str) -> Result<Option<RouteTrace>, CoreError> {
        let conn = self.lock_conn()?;
        let Some(mut trace) = conn
            .query_row(
                "SELECT trace_id, session_id, flow_id, target_ip, target_host, probe_protocol,
                        tcp_reachable, tcp_probe_port, tcp_connect_ms, max_hops, reached_target,
                        asymmetric_divergence, divergence_note, started_at_ns, ended_at_ns, source
                 FROM route_traces
                 WHERE trace_id = ?1",
                params![trace_id],
                row_to_route_trace,
            )
            .optional()
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        trace.hops = load_hops_for_trace_conn(&conn, &trace.trace_id)?;
        Ok(Some(trace))
    }

    /// Lists recent [`RouteTrace`] runs ordered newest-first.
    pub fn list_route_traces(&self, limit: Option<u32>) -> Result<Vec<RouteTrace>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(50).min(500));
        let mut stmt = conn
            .prepare_cached(
                "SELECT trace_id, session_id, flow_id, target_ip, target_host, probe_protocol,
                        tcp_reachable, tcp_probe_port, tcp_connect_ms, max_hops, reached_target,
                        asymmetric_divergence, divergence_note, started_at_ns, ended_at_ns, source
                 FROM route_traces
                 ORDER BY started_at_ns DESC, rowid DESC
                 LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![row_limit], row_to_route_trace)
            .map_err(db_err)?;
        let mut traces = collect_rows(rows)?;
        for trace in &mut traces {
            trace.hops = load_hops_for_trace_conn(&conn, &trace.trace_id)?;
        }
        Ok(traces)
    }

    /// Appends a newly detected LAN ARP/NDP IP-to-MAC conflict record.
    pub fn append_arp_conflict(&self, conflict: &ArpConflict) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO arp_conflicts (
                conflict_id, interface_luid, interface_alias, ip_address,
                previous_mac, observed_mac, detected_at_ns, source, confidence
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                conflict.conflict_id,
                u64_to_i64(conflict.interface_luid)?,
                conflict.interface_alias,
                conflict.ip_address,
                conflict.previous_mac,
                conflict.observed_mac,
                conflict.detected_at_ns,
                conflict.source,
                confidence_to_str(conflict.confidence),
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Lists recorded LAN ARP/NDP conflicts ordered newest-first.
    pub fn list_arp_conflicts(&self, limit: Option<u32>) -> Result<Vec<ArpConflict>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(100).min(1000));
        let mut stmt = conn
            .prepare_cached(
                "SELECT conflict_id, interface_luid, interface_alias, ip_address,
                        previous_mac, observed_mac, detected_at_ns, source, confidence
                 FROM arp_conflicts
                 ORDER BY detected_at_ns DESC, rowid DESC
                 LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![row_limit], row_to_arp_conflict)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Replaces persisted topology snapshot [`Device`] and [`LinkRecord`] rows atomically.
    pub fn replace_topology_snapshot(
        &self,
        devices: &[Device],
        links: &[LinkRecord],
    ) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute_batch("DELETE FROM links; DELETE FROM devices;")
            .map_err(db_err)?;

        for dev in devices {
            tx.execute(
                "INSERT INTO devices (
                    device_id, device_type, name, vendor, model,
                    mac_addresses_json, ips_json, rdns_hostname, asn, as_org,
                    country, discovery_method, confidence, first_seen_ns, last_seen_ns,
                    missing_notes_json, serial_number, firmware, site, rack, uptime_seconds
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9, ?10,
                    ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20, ?21
                )",
                params![
                    dev.device_id,
                    device_type_to_str(dev.device_type),
                    dev.name,
                    dev.vendor,
                    dev.model,
                    serde_json::to_string(&dev.mac_addresses)?,
                    serde_json::to_string(&dev.ips)?,
                    dev.rdns_hostname,
                    dev.asn.map(i64::from),
                    dev.as_org,
                    dev.country,
                    dev.discovery_method,
                    confidence_to_str(dev.confidence),
                    dev.first_seen_ns,
                    dev.last_seen_ns,
                    serde_json::to_string(&dev.missing_notes)?,
                    dev.serial_number,
                    dev.firmware,
                    dev.site,
                    dev.rack,
                    dev.uptime_seconds.map(u64_to_i64).transpose()?,
                ],
            )
            .map_err(db_err)?;
        }

        for link in links {
            tx.execute(
                "INSERT INTO links (
                    link_id, layer, src_device_id, dst_device_id, medium,
                    status, rtt_ms, estimated, cable_name, confidence, source,
                    src_port, dst_port, vlan_id, speed_bps
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    link.link_id,
                    topology_layer_to_str(link.layer),
                    link.src_device_id,
                    link.dst_device_id,
                    link.medium,
                    link_status_to_str(link.status),
                    link.rtt_ms,
                    i64::from(link.estimated),
                    link.cable_name,
                    confidence_to_str(link.confidence),
                    link.source,
                    link.src_port,
                    link.dst_port,
                    link.vlan_id.map(i64::from),
                    link.speed_bps.map(u64_to_i64).transpose()?,
                ],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists persisted topology [`Device`] rows.
    pub fn list_devices(&self) -> Result<Vec<Device>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT device_id, device_type, name, vendor, model,
                        mac_addresses_json, ips_json, rdns_hostname, asn, as_org,
                        country, discovery_method, confidence, first_seen_ns, last_seen_ns,
                        missing_notes_json, serial_number, firmware, site, rack, uptime_seconds
                 FROM devices
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_device).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists persisted topology [`LinkRecord`] rows.
    pub fn list_links(&self) -> Result<Vec<LinkRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT link_id, layer, src_device_id, dst_device_id, medium,
                        status, rtt_ms, estimated, cable_name, confidence, source,
                        src_port, dst_port, vlan_id, speed_bps
                 FROM links
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_link).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists passive LLDP/CDP discovery events optionally filtered by `session_id`.
    pub fn list_l2_discoveries(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<L2DiscoveryEvent>, CoreError> {
        let conn = self.lock_conn()?;
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT event_id, session_id, packet_id, interface_name, protocol,
                            src_mac, chassis_id, system_name, system_description,
                            port_id, port_description, management_ip, native_vlan,
                            capabilities_json, observed_at_ns, confidence
                     FROM l2_discoveries
                     WHERE session_id = ?1
                     ORDER BY observed_at_ns DESC, rowid DESC
                     LIMIT 250",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![sid], row_to_l2_discovery)
                .map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT event_id, session_id, packet_id, interface_name, protocol,
                            src_mac, chassis_id, system_name, system_description,
                            port_id, port_description, management_ip, native_vlan,
                            capabilities_json, observed_at_ns, confidence
                     FROM l2_discoveries
                     ORDER BY observed_at_ns DESC, rowid DESC
                     LIMIT 250",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map([], row_to_l2_discovery).map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Inserts or updates an operator-configured SNMPv2c target.
    pub fn save_snmp_target(&self, target: &SnmpTargetConfig) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO snmp_targets (
                target_id, host, port, community, label, enabled, timeout_ms,
                last_polled_ns, last_status, last_device_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)
            ON CONFLICT(target_id) DO UPDATE SET
                host = excluded.host,
                port = excluded.port,
                community = excluded.community,
                label = excluded.label,
                enabled = excluded.enabled,
                timeout_ms = excluded.timeout_ms,
                last_polled_ns = COALESCE(excluded.last_polled_ns, snmp_targets.last_polled_ns),
                last_status = COALESCE(excluded.last_status, snmp_targets.last_status)",
            params![
                target.target_id,
                target.host,
                i64::from(target.port),
                target.community,
                target.label,
                i64::from(target.enabled),
                i64::from(target.timeout_ms),
                target.last_polled_ns,
                target.last_status,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Fetches a single SNMPv2c target configuration by ID.
    pub fn get_snmp_target(&self, target_id: &str) -> Result<Option<SnmpTargetConfig>, CoreError> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT target_id, host, port, community, label, enabled, timeout_ms,
                    last_polled_ns, last_status
             FROM snmp_targets
             WHERE target_id = ?1",
            params![target_id],
            row_to_snmp_target,
        )
        .optional()
        .map_err(db_err)
    }

    /// Lists all configured SNMPv2c targets.
    pub fn list_snmp_targets(&self) -> Result<Vec<SnmpTargetConfig>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT target_id, host, port, community, label, enabled, timeout_ms,
                        last_polled_ns, last_status
                 FROM snmp_targets
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_snmp_target).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Deletes an SNMPv2c target configuration by ID.
    pub fn delete_snmp_target(&self, target_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM snmp_targets WHERE target_id = ?1", params![target_id])
            .map_err(db_err)?;
        Ok(())
    }

    /// Persists the outcome of an SNMPv2c poll (device snapshot, interfaces, LLDP neighbors, and status).
    pub fn record_snmp_poll_result(&self, result: &SnmpPollResult) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let device_json = serde_json::to_string(&result.device)?;
        tx.execute(
            "UPDATE snmp_targets
             SET last_polled_ns = ?2,
                 last_status = ?3,
                 last_device_json = ?4
             WHERE target_id = ?1",
            params![
                result.target_id,
                result.polled_at_ns,
                format!("OK ({} interfaces)", result.interfaces.len()),
                device_json,
            ],
        )
        .map_err(db_err)?;

        tx.execute(
            "DELETE FROM device_interfaces WHERE device_id = ?1",
            params![result.device.device_id],
        )
        .map_err(db_err)?;

        for iface in &result.interfaces {
            tx.execute(
                "INSERT INTO device_interfaces (
                    interface_key, device_id, if_index, name, description,
                    mac_address, speed_bps, admin_status, oper_status,
                    in_octets, out_octets, in_errors, out_errors,
                    vlan_id, duplex, source, confidence, observed_at_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    iface.interface_key,
                    iface.device_id,
                    i64::from(iface.if_index),
                    iface.name,
                    iface.description,
                    iface.mac_address,
                    iface.speed_bps.map(u64_to_i64).transpose()?,
                    iface.admin_status,
                    iface.oper_status,
                    iface.in_octets.map(u64_to_i64).transpose()?,
                    iface.out_octets.map(u64_to_i64).transpose()?,
                    iface.in_errors.map(u64_to_i64).transpose()?,
                    iface.out_errors.map(u64_to_i64).transpose()?,
                    iface.vlan_id.map(i64::from),
                    iface.duplex,
                    iface.source,
                    confidence_to_str(iface.confidence),
                    iface.observed_at_ns,
                ],
            )
            .map_err(db_err)?;
        }

        tx.execute(
            "DELETE FROM l2_discoveries WHERE session_id = ?1",
            params![format!("snmp:{}", result.device.ips.first().map(String::as_str).unwrap_or(""))],
        )
        .map_err(db_err)?;
        for ev in &result.lldp_neighbors {
            insert_l2_discovery_conn(&tx, ev)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists persisted SNMP-polled device snapshots retained across topology rebuilds.
    pub fn list_snmp_devices(&self) -> Result<Vec<Device>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT last_device_json
                 FROM snmp_targets
                 WHERE last_device_json IS NOT NULL",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                let raw: String = row.get(0)?;
                serde_json::from_str::<Device>(&raw).map_err(from_sql_other)
            })
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists all persisted device interfaces or filters by `device_id`.
    pub fn list_device_interfaces(
        &self,
        device_id: Option<&str>,
    ) -> Result<Vec<DeviceInterface>, CoreError> {
        let conn = self.lock_conn()?;
        if let Some(did) = device_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT interface_key, device_id, if_index, name, description,
                            mac_address, speed_bps, admin_status, oper_status,
                            in_octets, out_octets, in_errors, out_errors,
                            vlan_id, duplex, source, confidence, observed_at_ns
                     FROM device_interfaces
                     WHERE device_id = ?1
                     ORDER BY if_index ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map(params![did], row_to_device_interface)
                .map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT interface_key, device_id, if_index, name, description,
                            mac_address, speed_bps, admin_status, oper_status,
                            in_octets, out_octets, in_errors, out_errors,
                            vlan_id, duplex, source, confidence, observed_at_ns
                     FROM device_interfaces
                     ORDER BY device_id ASC, if_index ASC",
                )
                .map_err(db_err)?;
            let rows = stmt
                .query_map([], row_to_device_interface)
                .map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Replaces local CMDB / asset inventory rows atomically.
    pub fn replace_inventory_assets(&self, assets: &[InventoryAsset]) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute("DELETE FROM inventory_assets", [])
            .map_err(db_err)?;

        for asset in assets {
            tx.execute(
                "INSERT INTO inventory_assets (
                    asset_id, hostname, ip_address, mac_address, device_type,
                    vendor, model, serial_number, site, rack, owner, notes, imported_at_ns
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                params![
                    asset.asset_id,
                    asset.hostname,
                    asset.ip_address,
                    asset.mac_address,
                    asset.device_type.map(device_type_to_str),
                    asset.vendor,
                    asset.model,
                    asset.serial_number,
                    asset.site,
                    asset.rack,
                    asset.owner,
                    asset.notes,
                    asset.imported_at_ns,
                ],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists persisted CMDB / asset inventory records.
    pub fn list_inventory_assets(&self) -> Result<Vec<InventoryAsset>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT asset_id, hostname, ip_address, mac_address, device_type,
                        vendor, model, serial_number, site, rack, owner, notes, imported_at_ns
                 FROM inventory_assets
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_inventory_asset).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists persisted DNS events (optionally filtered to a single capture session).
    pub fn list_dns_events(
        &self,
        session_id: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<DnsEvent>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(1000).min(10_000));
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT dns_id, session_id, flow_id, timestamp_ns,
                            query_name, query_type, rcode, answers_json,
                            latency_ms, process_id, source, confidence
                     FROM dns_events
                     WHERE session_id = ?1
                     ORDER BY timestamp_ns DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![sid, row_limit], row_to_dns).map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT dns_id, session_id, flow_id, timestamp_ns,
                            query_name, query_type, rcode, answers_json,
                            latency_ms, process_id, source, confidence
                     FROM dns_events
                     ORDER BY timestamp_ns DESC
                     LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![row_limit], row_to_dns).map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Lists persisted TLS sessions (optionally filtered by joining `flows.session_id`).
    pub fn list_tls_sessions(
        &self,
        session_id: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<TlsSession>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(1000).min(10_000));
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT t.tls_id, t.flow_id, t.timestamp_ns, t.sni,
                            t.tls_version, t.cipher_suite, t.alpn, t.handshake_ms,
                            t.source, t.confidence
                     FROM tls_sessions t
                     INNER JOIN flows f ON f.flow_id = t.flow_id
                     WHERE f.session_id = ?1
                     ORDER BY t.timestamp_ns DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![sid, row_limit], row_to_tls).map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT tls_id, flow_id, timestamp_ns, sni,
                            tls_version, cipher_suite, alpn, handshake_ms,
                            source, confidence
                     FROM tls_sessions
                     ORDER BY timestamp_ns DESC
                     LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![row_limit], row_to_tls).map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Lists persisted HTTP requests (optionally filtered by joining `flows.session_id`).
    pub fn list_http_requests(
        &self,
        session_id: Option<&str>,
        limit: Option<u32>,
    ) -> Result<Vec<HttpRequest>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(1000).min(10_000));
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT h.http_id, h.flow_id, h.timestamp_ns, h.method,
                            h.host, h.path, h.status_code, h.source, h.confidence
                     FROM http_requests h
                     INNER JOIN flows f ON f.flow_id = h.flow_id
                     WHERE f.session_id = ?1
                     ORDER BY h.timestamp_ns DESC
                     LIMIT ?2",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![sid, row_limit], row_to_http).map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT http_id, flow_id, timestamp_ns, method,
                            host, path, status_code, source, confidence
                     FROM http_requests
                     ORDER BY timestamp_ns DESC
                     LIMIT ?1",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![row_limit], row_to_http).map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Inserts or updates alerts deduplicated by `fingerprint`, strictly preserving existing
    /// analyst triage `status` and `analyst_note` on conflict.
    pub fn upsert_alerts(&self, alerts: &[AlertRecord]) -> Result<usize, CoreError> {
        if alerts.is_empty() {
            return Ok(0);
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let mut affected = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO alerts (
                        alert_id, session_id, fingerprint, title, description,
                        severity, status, source, rule_id, mitre_json,
                        confidence, src_ip, dst_ip, dst_port, protocol,
                        process_id, process_name, flow_ids_json, packet_ids_json,
                        dns_ids_json, conflict_ids_json, evidence_summary,
                        analyst_note, observed_at_ns, updated_at_ns
                    ) VALUES (
                        ?1, ?2, ?3, ?4, ?5,
                        ?6, ?7, ?8, ?9, ?10,
                        ?11, ?12, ?13, ?14, ?15,
                        ?16, ?17, ?18, ?19,
                        ?20, ?21, ?22,
                        ?23, ?24, ?25
                    )
                    ON CONFLICT(fingerprint) DO UPDATE SET
                        session_id = COALESCE(excluded.session_id, alerts.session_id),
                        title = excluded.title,
                        description = excluded.description,
                        severity = excluded.severity,
                        source = excluded.source,
                        rule_id = excluded.rule_id,
                        mitre_json = COALESCE(excluded.mitre_json, alerts.mitre_json),
                        confidence = excluded.confidence,
                        src_ip = COALESCE(excluded.src_ip, alerts.src_ip),
                        dst_ip = COALESCE(excluded.dst_ip, alerts.dst_ip),
                        dst_port = COALESCE(excluded.dst_port, alerts.dst_port),
                        protocol = COALESCE(excluded.protocol, alerts.protocol),
                        process_id = COALESCE(excluded.process_id, alerts.process_id),
                        process_name = COALESCE(excluded.process_name, alerts.process_name),
                        flow_ids_json = excluded.flow_ids_json,
                        packet_ids_json = excluded.packet_ids_json,
                        dns_ids_json = excluded.dns_ids_json,
                        conflict_ids_json = excluded.conflict_ids_json,
                        evidence_summary = excluded.evidence_summary,
                        observed_at_ns = MAX(alerts.observed_at_ns, excluded.observed_at_ns),
                        updated_at_ns = excluded.updated_at_ns",
                )
                .map_err(db_err)?;

            for a in alerts {
                let mitre_json = a
                    .mitre
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?;
                stmt.execute(params![
                    a.alert_id,
                    a.session_id,
                    a.fingerprint,
                    a.title,
                    a.description,
                    alert_severity_to_str(a.severity),
                    alert_status_to_str(a.status),
                    alert_source_to_str(a.source),
                    a.rule_id,
                    mitre_json,
                    confidence_to_str(a.confidence),
                    a.src_ip,
                    a.dst_ip,
                    a.dst_port.map(i64::from),
                    a.protocol,
                    a.process_id.map(i64::from),
                    a.process_name,
                    serde_json::to_string(&a.flow_ids)?,
                    serde_json::to_string(&a.packet_ids)?,
                    serde_json::to_string(&a.dns_ids)?,
                    serde_json::to_string(&a.conflict_ids)?,
                    a.evidence_summary,
                    a.analyst_note,
                    a.observed_at_ns,
                    a.updated_at_ns,
                ])
                .map_err(db_err)?;
                affected += 1;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(affected)
    }

    /// Queries persisted security alerts ordered newest-first using optional [`AlertFilter`].
    pub fn list_alerts(&self, filter: &AlertFilter) -> Result<Vec<AlertRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(sid) = filter.session_id.as_deref().filter(|s| !s.trim().is_empty()) {
            clauses.push("(session_id = ? OR session_id IS NULL)".to_string());
            values.push(Value::Text(sid.to_string()));
        }
        if let Some(sev) = filter.severity {
            clauses.push("severity = ?".to_string());
            values.push(Value::Text(alert_severity_to_str(sev).to_string()));
        }
        if let Some(st) = filter.status {
            clauses.push("status = ?".to_string());
            values.push(Value::Text(alert_status_to_str(st).to_string()));
        }
        if let Some(src) = filter.source {
            clauses.push("source = ?".to_string());
            values.push(Value::Text(alert_source_to_str(src).to_string()));
        }
        if let Some(search) = filter.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let pat = format!("%{}%", search.to_ascii_lowercase());
            clauses.push(
                "(LOWER(title) LIKE ? OR LOWER(description) LIKE ? OR LOWER(rule_id) LIKE ? OR LOWER(COALESCE(src_ip, '')) LIKE ? OR LOWER(COALESCE(dst_ip, '')) LIKE ? OR LOWER(COALESCE(process_name, '')) LIKE ? OR LOWER(COALESCE(mitre_json, '')) LIKE ?)".to_string(),
            );
            for _ in 0..7 {
                values.push(Value::Text(pat.clone()));
            }
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let row_limit = i64::from(filter.limit.unwrap_or(500).min(5_000));
        values.push(Value::Integer(row_limit));

        let sql = format!(
            "SELECT alert_id, session_id, fingerprint, title, description,
                    severity, status, source, rule_id, mitre_json,
                    confidence, src_ip, dst_ip, dst_port, protocol,
                    process_id, process_name, flow_ids_json, packet_ids_json,
                    dns_ids_json, conflict_ids_json, evidence_summary,
                    analyst_note, observed_at_ns, updated_at_ns
             FROM alerts
             {where_sql}
             ORDER BY observed_at_ns DESC, rowid DESC
             LIMIT ?"
        );
        let mut stmt = conn.prepare(&sql).map_err(db_err)?;
        let rows = stmt
            .query_map(rusqlite::params_from_iter(values), row_to_alert)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Updates an alert's analyst status and note, returning the updated [`AlertRecord`].
    pub fn update_alert_status(
        &self,
        alert_id: &str,
        status: AlertStatus,
        analyst_note: Option<&str>,
        updated_at_ns: i64,
    ) -> Result<AlertRecord, CoreError> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE alerts
                 SET status = ?1,
                     analyst_note = ?2,
                     updated_at_ns = ?3
                 WHERE alert_id = ?4",
                params![
                    alert_status_to_str(status),
                    analyst_note.map(str::trim).filter(|s| !s.is_empty()),
                    updated_at_ns,
                    alert_id
                ],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "Alert '{alert_id}' not found"
            )));
        }
        let mut stmt = conn
            .prepare_cached(
                "SELECT alert_id, session_id, fingerprint, title, description,
                        severity, status, source, rule_id, mitre_json,
                        confidence, src_ip, dst_ip, dst_port, protocol,
                        process_id, process_name, flow_ids_json, packet_ids_json,
                        dns_ids_json, conflict_ids_json, evidence_summary,
                        analyst_note, observed_at_ns, updated_at_ns
                 FROM alerts
                 WHERE alert_id = ?1",
            )
            .map_err(db_err)?;
        stmt.query_row(params![alert_id], row_to_alert)
            .map_err(db_err)
    }

    /// Lists built-in detection rules merged with persisted operator enable/disable overrides.
    pub fn list_detection_rules(&self) -> Result<Vec<DetectionRule>, CoreError> {
        let overrides = self.rule_enabled_map()?;
        let mut rules = default_detection_rules();
        for rule in &mut rules {
            if let Some(&enabled) = overrides.get(&rule.rule_id) {
                rule.enabled = enabled;
            }
        }
        Ok(rules)
    }

    /// Returns a map of persisted `rule_id -> enabled` overrides.
    pub fn rule_enabled_map(&self) -> Result<HashMap<String, bool>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached("SELECT rule_id, enabled FROM detection_rules")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                let id: String = row.get(0)?;
                let enabled: i64 = row.get(1)?;
                Ok((id, enabled != 0))
            })
            .map_err(db_err)?;
        let mut map = HashMap::new();
        for item in rows {
            let (id, enabled) = item.map_err(db_err)?;
            map.insert(id, enabled);
        }
        Ok(map)
    }

    /// Persists an enable/disable override for a built-in rule.
    pub fn set_rule_enabled(
        &self,
        rule_id: &str,
        enabled: bool,
        updated_at_ns: i64,
    ) -> Result<DetectionRule, CoreError> {
        let mut rule = default_detection_rules()
            .into_iter()
            .find(|r| r.rule_id == rule_id)
            .ok_or_else(|| CoreError::InvalidConfig(format!("Unknown detection rule '{rule_id}'")))?;
        {
            let conn = self.lock_conn()?;
            conn.execute(
                "INSERT INTO detection_rules (rule_id, enabled, updated_at_ns)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(rule_id) DO UPDATE SET
                     enabled = excluded.enabled,
                     updated_at_ns = excluded.updated_at_ns",
                params![rule_id, i64::from(enabled), updated_at_ns],
            )
            .map_err(db_err)?;
        }
        rule.enabled = enabled;
        Ok(rule)
    }

    /// Upserts learned per-host outbound traffic baselines.
    pub fn upsert_host_baselines(&self, baselines: &[HostBaseline]) -> Result<(), CoreError> {
        if baselines.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO host_baselines (
                        baseline_key, host_ip, flow_count, avg_bytes_tx,
                        max_bytes_tx, known_dst_ips_json, updated_at_ns
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                    ON CONFLICT(baseline_key) DO UPDATE SET
                        flow_count = excluded.flow_count,
                        avg_bytes_tx = excluded.avg_bytes_tx,
                        max_bytes_tx = excluded.max_bytes_tx,
                        known_dst_ips_json = excluded.known_dst_ips_json,
                        updated_at_ns = excluded.updated_at_ns",
                )
                .map_err(db_err)?;
            for b in baselines {
                stmt.execute(params![
                    b.baseline_key,
                    b.host_ip,
                    u64_to_i64(b.flow_count)?,
                    b.avg_bytes_tx,
                    u64_to_i64(b.max_bytes_tx)?,
                    serde_json::to_string(&b.known_dst_ips)?,
                    b.updated_at_ns,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists learned per-host traffic baselines ordered by `flow_count DESC`.
    pub fn list_host_baselines(&self) -> Result<Vec<HostBaseline>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT baseline_key, host_ip, flow_count, avg_bytes_tx,
                        max_bytes_tx, known_dst_ips_json, updated_at_ns
                 FROM host_baselines
                 ORDER BY flow_count DESC, updated_at_ns DESC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_host_baseline).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Lists persisted process lineage records (optionally scoped to `session_id`).
    pub fn list_processes(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<ProcessRecord>, CoreError> {
        let conn = self.lock_conn()?;
        if let Some(sid) = session_id {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT record_id, session_id, pid, parent_pid, exe_path,
                            name, username, first_seen_ns, last_seen_ns, source, confidence
                     FROM processes
                     WHERE session_id = ?1
                     ORDER BY pid ASC",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map(params![sid], row_to_process).map_err(db_err)?;
            collect_rows(rows)
        } else {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT record_id, session_id, pid, parent_pid, exe_path,
                            name, username, first_seen_ns, last_seen_ns, source, confidence
                     FROM processes
                     ORDER BY last_seen_ns DESC
                     LIMIT 2000",
                )
                .map_err(db_err)?;
            let rows = stmt.query_map([], row_to_process).map_err(db_err)?;
            collect_rows(rows)
        }
    }

    /// Replaces operator-imported anonymizer / Tor exit / VPN entries atomically.
    pub fn replace_anonymizer_entries(
        &self,
        entries: &[AnonymizerEntry],
    ) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute("DELETE FROM anonymizer_lists", [])
            .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO anonymizer_lists (
                        entry_key, ip_or_cidr, kind, label, source, imported_at_ns
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                    ON CONFLICT(entry_key) DO UPDATE SET
                        kind = excluded.kind,
                        label = excluded.label,
                        source = excluded.source,
                        imported_at_ns = excluded.imported_at_ns",
                )
                .map_err(db_err)?;
            for e in entries {
                stmt.execute(params![
                    e.entry_key,
                    e.ip_or_cidr,
                    anonymizer_kind_to_str(e.kind),
                    e.label,
                    e.source,
                    e.imported_at_ns,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists imported anonymizer / Tor exit / VPN IP or CIDR entries.
    pub fn list_anonymizer_entries(&self) -> Result<Vec<AnonymizerEntry>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT entry_key, ip_or_cidr, kind, label, source, imported_at_ns
                 FROM anonymizer_lists
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], row_to_anonymizer_entry)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Appends imported file-access / Sysmon Event 11 metadata events.
    pub fn append_file_access_events(
        &self,
        events: &[FileAccessEvent],
    ) -> Result<(), CoreError> {
        if events.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO file_access_events (
                        event_id, timestamp_ns, pid, process_name, file_path,
                        action, size_bytes, sha256, source
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                    ON CONFLICT(event_id) DO NOTHING",
                )
                .map_err(db_err)?;
            for ev in events {
                stmt.execute(params![
                    ev.event_id,
                    ev.timestamp_ns,
                    ev.pid.map(i64::from),
                    ev.process_name,
                    ev.file_path,
                    ev.action,
                    ev.size_bytes.map(u64_to_i64).transpose()?,
                    ev.sha256,
                    ev.source,
                ])
                .map_err(db_err)?;
            }
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists imported file-access metadata events ordered newest-first.
    pub fn list_file_access_events(
        &self,
        limit: Option<u32>,
    ) -> Result<Vec<FileAccessEvent>, CoreError> {
        let conn = self.lock_conn()?;
        let row_limit = i64::from(limit.unwrap_or(500).min(10_000));
        let mut stmt = conn
            .prepare_cached(
                "SELECT event_id, timestamp_ns, pid, process_name, file_path,
                        action, size_bytes, sha256, source
                 FROM file_access_events
                 ORDER BY timestamp_ns DESC, rowid DESC
                 LIMIT ?1",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map(params![row_limit], row_to_file_access_event)
            .map_err(db_err)?;
        collect_rows(rows)
    }

    /// Inserts or updates an [`IncidentRecord`] and replaces/merges its timeline events atomically.
    pub fn upsert_incident(&self, incident: &IncidentRecord) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        let blast_json = incident
            .blast_radius
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        tx.execute(
            "INSERT INTO incidents (
                incident_id, title, summary, severity, status, target_ip,
                affected_device_ids_json, affected_flow_ids_json, linked_alert_ids_json,
                commit_refs_json, external_refs_json, postmortem_note, blast_radius_json,
                created_at_ns, updated_at_ns, resolved_at_ns
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9,
                ?10, ?11, ?12, ?13,
                ?14, ?15, ?16
            )
            ON CONFLICT(incident_id) DO UPDATE SET
                title = excluded.title,
                summary = excluded.summary,
                severity = excluded.severity,
                status = excluded.status,
                target_ip = COALESCE(excluded.target_ip, incidents.target_ip),
                affected_device_ids_json = excluded.affected_device_ids_json,
                affected_flow_ids_json = excluded.affected_flow_ids_json,
                linked_alert_ids_json = excluded.linked_alert_ids_json,
                commit_refs_json = excluded.commit_refs_json,
                external_refs_json = excluded.external_refs_json,
                postmortem_note = excluded.postmortem_note,
                blast_radius_json = COALESCE(excluded.blast_radius_json, incidents.blast_radius_json),
                updated_at_ns = excluded.updated_at_ns,
                resolved_at_ns = excluded.resolved_at_ns",
            params![
                incident.incident_id,
                incident.title,
                incident.summary,
                alert_severity_to_str(incident.severity),
                incident_status_to_str(incident.status),
                incident.target_ip,
                serde_json::to_string(&incident.affected_device_ids)?,
                serde_json::to_string(&incident.affected_flow_ids)?,
                serde_json::to_string(&incident.linked_alert_ids)?,
                serde_json::to_string(&incident.commit_refs)?,
                serde_json::to_string(&incident.external_refs)?,
                incident.postmortem_note,
                blast_json,
                incident.created_at_ns,
                incident.updated_at_ns,
                incident.resolved_at_ns,
            ],
        )
        .map_err(db_err)?;

        for ev in &incident.timeline {
            tx.execute(
                "INSERT INTO incident_timeline (
                    event_id, incident_id, timestamp_ns, kind, actor, message, reference_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                ON CONFLICT(event_id) DO NOTHING",
                params![
                    ev.event_id,
                    incident.incident_id,
                    ev.timestamp_ns,
                    incident_event_kind_to_str(ev.kind),
                    ev.actor,
                    ev.message,
                    ev.reference_id,
                ],
            )
            .map_err(db_err)?;
        }
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Lists all persisted incidents ordered newest-first with full chronological timelines.
    pub fn list_incidents(&self) -> Result<Vec<IncidentRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT incident_id, title, summary, severity, status, target_ip,
                        affected_device_ids_json, affected_flow_ids_json, linked_alert_ids_json,
                        commit_refs_json, external_refs_json, postmortem_note, blast_radius_json,
                        created_at_ns, updated_at_ns, resolved_at_ns
                 FROM incidents
                 ORDER BY updated_at_ns DESC, rowid DESC
                 LIMIT 500",
            )
            .map_err(db_err)?;
        let mut incidents = collect_rows(stmt.query_map([], row_to_incident).map_err(db_err)?)?;
        for inc in &mut incidents {
            inc.timeline = load_incident_timeline(&conn, &inc.incident_id)?;
        }
        Ok(incidents)
    }

    /// Loads a single [`IncidentRecord`] with its timeline by ID.
    pub fn get_incident(&self, incident_id: &str) -> Result<Option<IncidentRecord>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT incident_id, title, summary, severity, status, target_ip,
                        affected_device_ids_json, affected_flow_ids_json, linked_alert_ids_json,
                        commit_refs_json, external_refs_json, postmortem_note, blast_radius_json,
                        created_at_ns, updated_at_ns, resolved_at_ns
                 FROM incidents
                 WHERE incident_id = ?1",
            )
            .map_err(db_err)?;
        let Some(mut inc) = stmt
            .query_row(params![incident_id], row_to_incident)
            .optional()
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        inc.timeline = load_incident_timeline(&conn, &inc.incident_id)?;
        Ok(Some(inc))
    }

    /// Saves or updates an explicit opt-in [`IntegrationConfig`].
    pub fn save_integration(&self, cfg: &IntegrationConfig) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO integrations (
                integration_id, kind, name, base_url, project_or_repo,
                token_or_webhook, enabled, read_only, last_sync_ns, last_status
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(integration_id) DO UPDATE SET
                kind = excluded.kind,
                name = excluded.name,
                base_url = excluded.base_url,
                project_or_repo = excluded.project_or_repo,
                token_or_webhook = excluded.token_or_webhook,
                enabled = excluded.enabled,
                read_only = excluded.read_only,
                last_sync_ns = COALESCE(excluded.last_sync_ns, integrations.last_sync_ns),
                last_status = COALESCE(excluded.last_status, integrations.last_status)",
            params![
                cfg.integration_id,
                integration_kind_to_str(cfg.kind),
                cfg.name,
                cfg.base_url,
                cfg.project_or_repo,
                cfg.token_or_webhook,
                i64::from(cfg.enabled),
                i64::from(cfg.read_only),
                cfg.last_sync_ns,
                cfg.last_status,
            ],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Lists configured external integrations.
    pub fn list_integrations(&self) -> Result<Vec<IntegrationConfig>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT integration_id, kind, name, base_url, project_or_repo,
                        token_or_webhook, enabled, read_only, last_sync_ns, last_status
                 FROM integrations
                 ORDER BY rowid ASC",
            )
            .map_err(db_err)?;
        let rows = stmt.query_map([], row_to_integration).map_err(db_err)?;
        collect_rows(rows)
    }

    /// Loads a single integration config by ID.
    pub fn get_integration(
        &self,
        integration_id: &str,
    ) -> Result<Option<IntegrationConfig>, CoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT integration_id, kind, name, base_url, project_or_repo,
                        token_or_webhook, enabled, read_only, last_sync_ns, last_status
                 FROM integrations
                 WHERE integration_id = ?1",
            )
            .map_err(db_err)?;
        stmt.query_row(params![integration_id], row_to_integration)
            .optional()
            .map_err(db_err)
    }

    /// Deletes a configured integration by ID.
    pub fn delete_integration(&self, integration_id: &str) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM integrations WHERE integration_id = ?1",
            params![integration_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Records the latest sync/export timestamp and sanitized status message for an integration.
    pub fn update_integration_sync_status(
        &self,
        integration_id: &str,
        synced_at_ns: i64,
        status: &str,
    ) -> Result<(), CoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE integrations SET last_sync_ns = ?1, last_status = ?2 WHERE integration_id = ?3",
            params![synced_at_ns, status, integration_id],
        )
        .map_err(db_err)?;
        Ok(())
    }

    /// Deletes all captured/imported session telemetry while preserving settings and audit logs.
    pub fn reset_session_data(&self) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute_batch(
            "DELETE FROM incident_timeline;
             DELETE FROM incidents;
             DELETE FROM file_access_events;
             DELETE FROM alerts;
             DELETE FROM host_baselines;
             DELETE FROM l2_discoveries;
             DELETE FROM device_interfaces;
             UPDATE snmp_targets SET last_device_json = NULL, last_status = NULL;
             DELETE FROM links;
             DELETE FROM devices;
             DELETE FROM geo_cache;
             DELETE FROM route_hops;
             DELETE FROM route_traces;
             DELETE FROM arp_conflicts;
             DELETE FROM http_requests;
             DELETE FROM tls_sessions;
             DELETE FROM dns_events;
             DELETE FROM packets;
             DELETE FROM processes;
             DELETE FROM flows;
             DELETE FROM capture_sessions;",
        )
        .map_err(db_err)?;
        tx.commit().map_err(db_err)?;
        Ok(())
    }

    /// Computes a [`DashboardSnapshot`] (counts, throughput buckets, top talkers, baseline sensor stats)
    /// for `session_id` (or the most recent session if `None`).
    pub fn get_dashboard_snapshot(
        &self,
        session_id: Option<&str>,
    ) -> Result<DashboardSnapshot, CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(db_err)?;
        let settings = get_settings_conn(&tx)?;
        let session = match session_id {
            Some(sid) => get_session_conn(&tx, sid)?,
            None => get_latest_session_conn(&tx)?,
        };

        let ring_buffer_bytes_cap = settings
            .pcap_segment_max_bytes
            .saturating_mul(u64::from(settings.pcap_max_segments));

        let Some(sess) = session else {
            tx.commit().map_err(db_err)?;
            return Ok(DashboardSnapshot {
                session: None,
                total_flows: 0,
                total_packets: 0,
                evicted_packets: 0,
                total_bytes: 0,
                throughput_series: Vec::new(),
                top_processes: Vec::new(),
                top_remotes: Vec::new(),
                sensor_stats: SensorHealth {
                    capture_mode: CaptureMode::SocketOnly,
                    is_elevated: false,
                    npcap_status: "Idle".to_string(),
                    ip_helper_status: "Standby".to_string(),
                    sysmon_status: "Unknown".to_string(),
                    tshark_available: false,
                    tshark_path: None,
                    ring_buffer_bytes_used: 0,
                    ring_buffer_bytes_cap,
                    ring_buffer_segments: 0,
                    packets_received_total: 0,
                    packets_dropped_total: 0,
                    if_dropped_total: 0,
                    channel_dropped_total: 0,
                    adapters: Vec::new(),
                },
            });
        };

        let sid = &sess.session_id;

        let total_flows = i64_to_u64(
            tx.query_row(
                "SELECT COUNT(*) FROM flows WHERE session_id = ?1",
                params![sid],
                |row| row.get(0),
            )
            .map_err(db_err)?,
        )?;

        let (total_packets, evicted_packets, packet_bytes) = {
            let (cnt, evicted, bytes): (i64, i64, i64) = tx
                .query_row(
                    "SELECT COUNT(*),
                            COALESCE(SUM(CASE WHEN raw_evicted != 0 THEN 1 ELSE 0 END), 0),
                            COALESCE(SUM(orig_len), 0)
                     FROM packets
                     WHERE session_id = ?1",
                    params![sid],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .map_err(db_err)?;
            (i64_to_u64(cnt)?, i64_to_u64(evicted)?, i64_to_u64(bytes)?)
        };

        let flow_bytes = i64_to_u64(
            tx.query_row(
                "SELECT COALESCE(SUM(bytes_tx + bytes_rx), 0) FROM flows WHERE session_id = ?1",
                params![sid],
                |row| row.get(0),
            )
            .map_err(db_err)?,
        )?;
        let total_bytes = if flow_bytes > 0 {
            flow_bytes
        } else {
            packet_bytes
        };

        let throughput_series = query_throughput_series(&tx, sid)?;
        let top_processes = query_top_processes(&tx, sid)?;
        let top_remotes = query_top_remotes(&tx, sid)?;
        tx.commit().map_err(db_err)?;

        let packets_received_total: u64 = sess.adapters.iter().map(|a| a.packets_received).sum();
        let packets_dropped_total: u64 = sess.adapters.iter().map(|a| a.packets_dropped).sum();
        let if_dropped_total: u64 = sess.adapters.iter().map(|a| a.if_dropped).sum();
        let channel_dropped_total: u64 = sess.adapters.iter().map(|a| a.channel_dropped).sum();

        let npcap_status = match sess.mode {
            CaptureMode::LiveNpcap => "Active".to_string(),
            CaptureMode::PcapImport => "Offline (PCAP Import)".to_string(),
            CaptureMode::SocketOnly => "Idle".to_string(),
        };

        Ok(DashboardSnapshot {
            total_flows,
            total_packets,
            evicted_packets,
            total_bytes,
            throughput_series,
            top_processes,
            top_remotes,
            sensor_stats: SensorHealth {
                capture_mode: sess.mode,
                is_elevated: false,
                npcap_status,
                ip_helper_status: "Standby".to_string(),
                sysmon_status: "Unknown".to_string(),
                tshark_available: false,
                tshark_path: None,
                ring_buffer_bytes_used: 0,
                ring_buffer_bytes_cap,
                ring_buffer_segments: 0,
                packets_received_total,
                packets_dropped_total,
                if_dropped_total,
                channel_dropped_total,
                adapters: sess.adapters.clone(),
            },
            session: Some(sess),
        })
    }
}

fn validate_settings(settings: &AppSettings) -> Result<(), CoreError> {
    if settings.pcap_segment_max_bytes < MIN_SEGMENT_BYTES {
        return Err(CoreError::InvalidConfig(format!(
            "pcap_segment_max_bytes must be >= {MIN_SEGMENT_BYTES} bytes"
        )));
    }
    if settings.pcap_max_segments < MIN_MAX_SEGMENTS {
        return Err(CoreError::InvalidConfig(format!(
            "pcap_max_segments must be >= {MIN_MAX_SEGMENTS}"
        )));
    }
    if settings.max_packet_rows < MIN_MAX_PACKET_ROWS {
        return Err(CoreError::InvalidConfig(format!(
            "max_packet_rows must be >= {MIN_MAX_PACKET_ROWS}"
        )));
    }
    if settings.in_ram_snaplen < MIN_IN_RAM_SNAPLEN {
        return Err(CoreError::InvalidConfig(format!(
            "in_ram_snaplen must be >= {MIN_IN_RAM_SNAPLEN} bytes"
        )));
    }
    if settings.traceroute_max_hops == 0 || settings.traceroute_max_hops > 64 {
        return Err(CoreError::InvalidConfig(
            "traceroute_max_hops must be between 1 and 64".to_string(),
        ));
    }
    if settings.traceroute_timeout_ms < 100 || settings.traceroute_timeout_ms > 10_000 {
        return Err(CoreError::InvalidConfig(
            "traceroute_timeout_ms must be between 100 and 10000 ms".to_string(),
        ));
    }
    Ok(())
}

fn configure_and_migrate(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA foreign_keys=ON;
         PRAGMA busy_timeout=5000;

         CREATE TABLE IF NOT EXISTS capture_sessions (
             session_id TEXT PRIMARY KEY,
             mode TEXT NOT NULL,
             adapters_json TEXT NOT NULL,
             privacy_mode TEXT NOT NULL,
             source_file_path TEXT,
             source_file_sha256 TEXT,
             source_file_len INTEGER,
             started_at_ns INTEGER NOT NULL,
             ended_at_ns INTEGER
         );

         CREATE TABLE IF NOT EXISTS flows (
             flow_id TEXT PRIMARY KEY,
             session_id TEXT NOT NULL REFERENCES capture_sessions(session_id) ON DELETE CASCADE,
             interface_name TEXT NOT NULL,
             protocol TEXT NOT NULL,
             src_ip TEXT NOT NULL,
             dst_ip TEXT NOT NULL,
             src_port INTEGER NOT NULL,
             dst_port INTEGER NOT NULL,
             start_ns INTEGER NOT NULL,
             end_ns INTEGER NOT NULL,
             bytes_tx INTEGER NOT NULL,
             bytes_rx INTEGER NOT NULL,
             packet_count INTEGER NOT NULL,
             retransmits INTEGER NOT NULL,
             handshake_rtt_ms REAL,
             tcp_state TEXT,
             process_id INTEGER,
             process_name TEXT,
             attribution_source TEXT,
             attribution_confidence TEXT NOT NULL,
             dns_event_id TEXT,
             dns_confidence TEXT,
             tls_sni TEXT
         );

         CREATE TABLE IF NOT EXISTS packets (
             packet_id TEXT PRIMARY KEY,
             session_id TEXT NOT NULL REFERENCES capture_sessions(session_id) ON DELETE CASCADE,
             flow_id TEXT REFERENCES flows(flow_id) ON DELETE SET NULL,
             pcap_file TEXT NOT NULL,
             pcap_packet_index INTEGER NOT NULL,
             raw_evicted INTEGER NOT NULL DEFAULT 0,
             timestamp_ns INTEGER NOT NULL,
             interface_name TEXT NOT NULL,
             direction TEXT NOT NULL,
             src_mac TEXT,
             dst_mac TEXT,
             src_ip TEXT,
             dst_ip TEXT,
             src_port INTEGER,
             dst_port INTEGER,
             l4_protocol TEXT NOT NULL,
             app_protocol TEXT,
             orig_len INTEGER NOT NULL,
             captured_in_ram_len INTEGER NOT NULL,
             stored_len INTEGER NOT NULL,
             tcp_flags INTEGER,
             seq_num INTEGER,
             ack_num INTEGER,
             payload_sha256 TEXT,
             summary TEXT NOT NULL,
             source TEXT NOT NULL,
             confidence TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS dns_events (
             dns_id TEXT PRIMARY KEY,
             session_id TEXT NOT NULL REFERENCES capture_sessions(session_id) ON DELETE CASCADE,
             flow_id TEXT REFERENCES flows(flow_id) ON DELETE SET NULL,
             timestamp_ns INTEGER NOT NULL,
             query_name TEXT NOT NULL,
             query_type TEXT NOT NULL,
             rcode INTEGER,
             answers_json TEXT NOT NULL,
             latency_ms REAL,
             process_id INTEGER,
             source TEXT NOT NULL,
             confidence TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS tls_sessions (
             tls_id TEXT PRIMARY KEY,
             flow_id TEXT NOT NULL REFERENCES flows(flow_id) ON DELETE CASCADE,
             timestamp_ns INTEGER NOT NULL,
             sni TEXT,
             tls_version TEXT,
             cipher_suite TEXT,
             alpn TEXT,
             handshake_ms REAL,
             source TEXT NOT NULL,
             confidence TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS http_requests (
             http_id TEXT PRIMARY KEY,
             flow_id TEXT NOT NULL REFERENCES flows(flow_id) ON DELETE CASCADE,
             timestamp_ns INTEGER NOT NULL,
             method TEXT NOT NULL,
             host TEXT,
             path TEXT,
             status_code INTEGER,
             source TEXT NOT NULL,
             confidence TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS processes (
             record_id TEXT PRIMARY KEY,
             session_id TEXT NOT NULL REFERENCES capture_sessions(session_id) ON DELETE CASCADE,
             pid INTEGER NOT NULL,
             parent_pid INTEGER,
             exe_path TEXT,
             name TEXT,
             username TEXT,
             first_seen_ns INTEGER NOT NULL,
             last_seen_ns INTEGER NOT NULL,
             source TEXT NOT NULL,
             confidence TEXT NOT NULL,
             UNIQUE(session_id, pid)
         );

         CREATE TABLE IF NOT EXISTS audit_logs (
             audit_id TEXT PRIMARY KEY,
             timestamp_ns INTEGER NOT NULL,
             os_user TEXT NOT NULL,
             action TEXT NOT NULL,
             details_json TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS settings (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             settings_json TEXT NOT NULL,
             updated_at_ns INTEGER NOT NULL
         );

         CREATE INDEX IF NOT EXISTS idx_flows_session ON flows(session_id);
         CREATE INDEX IF NOT EXISTS idx_flows_start_ns ON flows(start_ns);
         CREATE INDEX IF NOT EXISTS idx_flows_ips ON flows(src_ip, dst_ip);
         CREATE INDEX IF NOT EXISTS idx_flows_proto ON flows(protocol);

         CREATE INDEX IF NOT EXISTS idx_packets_session_ts ON packets(session_id, timestamp_ns);
         CREATE INDEX IF NOT EXISTS idx_packets_flow_ts ON packets(flow_id, timestamp_ns);
         CREATE INDEX IF NOT EXISTS idx_packets_pcap_file ON packets(pcap_file);
         CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp_ns);
         CREATE INDEX IF NOT EXISTS idx_packets_ips ON packets(src_ip, dst_ip);
         CREATE INDEX IF NOT EXISTS idx_packets_l4 ON packets(l4_protocol);

         CREATE INDEX IF NOT EXISTS idx_dns_session_flow ON dns_events(session_id, flow_id);
         CREATE INDEX IF NOT EXISTS idx_tls_flow ON tls_sessions(flow_id);
         CREATE INDEX IF NOT EXISTS idx_http_flow ON http_requests(flow_id);
         CREATE INDEX IF NOT EXISTS idx_processes_session_pid ON processes(session_id, pid);
         CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp_ns DESC);",
    )
    .map_err(db_err)?;

    let schema_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_err)?;

    if schema_version < 2 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS devices (
                 device_id TEXT PRIMARY KEY,
                 device_type TEXT NOT NULL,
                 name TEXT,
                 vendor TEXT,
                 model TEXT,
                 mac_addresses_json TEXT NOT NULL,
                 ips_json TEXT NOT NULL,
                 rdns_hostname TEXT,
                 asn INTEGER,
                 as_org TEXT,
                 country TEXT,
                 discovery_method TEXT NOT NULL,
                 confidence TEXT NOT NULL,
                 first_seen_ns INTEGER NOT NULL,
                 last_seen_ns INTEGER NOT NULL,
                 missing_notes_json TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS links (
                 link_id TEXT PRIMARY KEY,
                 layer TEXT NOT NULL,
                 src_device_id TEXT NOT NULL,
                 dst_device_id TEXT NOT NULL,
                 medium TEXT,
                 status TEXT NOT NULL,
                 rtt_ms REAL,
                 estimated INTEGER NOT NULL DEFAULT 0,
                 cable_name TEXT,
                 confidence TEXT NOT NULL,
                 source TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS geo_cache (
                 ip TEXT PRIMARY KEY,
                 lat REAL,
                 lon REAL,
                 accuracy_radius_km INTEGER,
                 country TEXT,
                 city TEXT,
                 asn INTEGER,
                 as_org TEXT,
                 cdn_provider TEXT,
                 ixp_name TEXT,
                 is_anycast_or_cdn INTEGER NOT NULL DEFAULT 0,
                 is_private_or_reserved INTEGER NOT NULL DEFAULT 0,
                 source TEXT NOT NULL,
                 confidence TEXT NOT NULL,
                 observed_at_ns INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS route_traces (
                 trace_id TEXT PRIMARY KEY,
                 session_id TEXT REFERENCES capture_sessions(session_id) ON DELETE SET NULL,
                 flow_id TEXT REFERENCES flows(flow_id) ON DELETE SET NULL,
                 target_ip TEXT NOT NULL,
                 target_host TEXT,
                 probe_protocol TEXT NOT NULL,
                 tcp_reachable INTEGER,
                 tcp_probe_port INTEGER,
                 tcp_connect_ms REAL,
                 max_hops INTEGER NOT NULL,
                 reached_target INTEGER NOT NULL DEFAULT 0,
                 asymmetric_divergence INTEGER NOT NULL DEFAULT 0,
                 divergence_note TEXT,
                 started_at_ns INTEGER NOT NULL,
                 ended_at_ns INTEGER NOT NULL,
                 source TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS route_hops (
                 hop_id TEXT PRIMARY KEY,
                 trace_id TEXT NOT NULL REFERENCES route_traces(trace_id) ON DELETE CASCADE,
                 ttl INTEGER NOT NULL,
                 hop_ip TEXT,
                 rdns_hostname TEXT,
                 rtt_min_ms REAL,
                 rtt_avg_ms REAL,
                 rtt_max_ms REAL,
                 probes_sent INTEGER NOT NULL,
                 probes_received INTEGER NOT NULL,
                 is_unknown_hop INTEGER NOT NULL DEFAULT 0,
                 asn INTEGER,
                 as_org TEXT,
                 geo_json TEXT,
                 estimated_cable TEXT,
                 ixp_name TEXT,
                 confidence TEXT NOT NULL,
                 UNIQUE(trace_id, ttl)
             );

             CREATE TABLE IF NOT EXISTS arp_conflicts (
                 conflict_id TEXT PRIMARY KEY,
                 interface_luid INTEGER NOT NULL,
                 interface_alias TEXT NOT NULL,
                 ip_address TEXT NOT NULL,
                 previous_mac TEXT NOT NULL,
                 observed_mac TEXT NOT NULL,
                 detected_at_ns INTEGER NOT NULL,
                 source TEXT NOT NULL,
                 confidence TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_route_traces_started ON route_traces(started_at_ns DESC);
             CREATE INDEX IF NOT EXISTS idx_route_traces_target ON route_traces(target_ip);
             CREATE INDEX IF NOT EXISTS idx_route_hops_trace_ttl ON route_hops(trace_id, ttl);
             CREATE INDEX IF NOT EXISTS idx_arp_conflicts_ts ON arp_conflicts(detected_at_ns DESC);

             PRAGMA user_version = 2;",
        )
        .map_err(db_err)?;
    }

    if schema_version < 3 {
        conn.execute_batch(
            "ALTER TABLE devices ADD COLUMN serial_number TEXT;
             ALTER TABLE devices ADD COLUMN firmware TEXT;
             ALTER TABLE devices ADD COLUMN site TEXT;
             ALTER TABLE devices ADD COLUMN rack TEXT;
             ALTER TABLE devices ADD COLUMN uptime_seconds INTEGER;

             ALTER TABLE links ADD COLUMN src_port TEXT;
             ALTER TABLE links ADD COLUMN dst_port TEXT;
             ALTER TABLE links ADD COLUMN vlan_id INTEGER;
             ALTER TABLE links ADD COLUMN speed_bps INTEGER;

             CREATE TABLE IF NOT EXISTS l2_discoveries (
                 event_id TEXT PRIMARY KEY,
                 session_id TEXT NOT NULL,
                 packet_id TEXT NOT NULL,
                 interface_name TEXT NOT NULL,
                 protocol TEXT NOT NULL,
                 src_mac TEXT NOT NULL,
                 chassis_id TEXT,
                 system_name TEXT,
                 system_description TEXT,
                 port_id TEXT,
                 port_description TEXT,
                 management_ip TEXT,
                 native_vlan INTEGER,
                 capabilities_json TEXT NOT NULL,
                 observed_at_ns INTEGER NOT NULL,
                 confidence TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS device_interfaces (
                 interface_key TEXT PRIMARY KEY,
                 device_id TEXT NOT NULL,
                 if_index INTEGER NOT NULL,
                 name TEXT NOT NULL,
                 description TEXT,
                 mac_address TEXT,
                 speed_bps INTEGER,
                 admin_status TEXT NOT NULL,
                 oper_status TEXT NOT NULL,
                 in_octets INTEGER,
                 out_octets INTEGER,
                 in_errors INTEGER,
                 out_errors INTEGER,
                 vlan_id INTEGER,
                 duplex TEXT,
                 source TEXT NOT NULL,
                 confidence TEXT NOT NULL,
                 observed_at_ns INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS snmp_targets (
                 target_id TEXT PRIMARY KEY,
                 host TEXT NOT NULL,
                 port INTEGER NOT NULL,
                 community TEXT NOT NULL,
                 label TEXT,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 timeout_ms INTEGER NOT NULL,
                 last_polled_ns INTEGER,
                 last_status TEXT,
                 last_device_json TEXT
             );

             CREATE TABLE IF NOT EXISTS inventory_assets (
                 asset_id TEXT PRIMARY KEY,
                 hostname TEXT,
                 ip_address TEXT,
                 mac_address TEXT,
                 device_type TEXT,
                 vendor TEXT,
                 model TEXT,
                 serial_number TEXT,
                 site TEXT,
                 rack TEXT,
                 owner TEXT,
                 notes TEXT,
                 imported_at_ns INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_l2_session_ts ON l2_discoveries(session_id, observed_at_ns DESC);
             CREATE INDEX IF NOT EXISTS idx_l2_mac ON l2_discoveries(src_mac);
             CREATE INDEX IF NOT EXISTS idx_dev_ifaces_dev ON device_interfaces(device_id, if_index);
             CREATE INDEX IF NOT EXISTS idx_dev_ifaces_mac ON device_interfaces(mac_address);

             PRAGMA user_version = 3;",
        )
        .map_err(db_err)?;
    }

    if schema_version < 4 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS alerts (
                 alert_id TEXT PRIMARY KEY,
                 session_id TEXT,
                 fingerprint TEXT NOT NULL UNIQUE,
                 title TEXT NOT NULL,
                 description TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 status TEXT NOT NULL,
                 source TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 mitre_json TEXT,
                 confidence TEXT NOT NULL,
                 src_ip TEXT,
                 dst_ip TEXT,
                 dst_port INTEGER,
                 protocol TEXT,
                 process_id INTEGER,
                 process_name TEXT,
                 flow_ids_json TEXT NOT NULL,
                 packet_ids_json TEXT NOT NULL,
                 dns_ids_json TEXT NOT NULL,
                 conflict_ids_json TEXT NOT NULL,
                 evidence_summary TEXT NOT NULL,
                 analyst_note TEXT,
                 observed_at_ns INTEGER NOT NULL,
                 updated_at_ns INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS detection_rules (
                 rule_id TEXT PRIMARY KEY,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 updated_at_ns INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS host_baselines (
                 baseline_key TEXT PRIMARY KEY,
                 host_ip TEXT NOT NULL,
                 flow_count INTEGER NOT NULL,
                 avg_bytes_tx REAL NOT NULL,
                 max_bytes_tx INTEGER NOT NULL,
                 known_dst_ips_json TEXT NOT NULL,
                 updated_at_ns INTEGER NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_alerts_status_sev_ts ON alerts(status, severity, observed_at_ns DESC);
             CREATE INDEX IF NOT EXISTS idx_alerts_session ON alerts(session_id);

             PRAGMA user_version = 4;",
        )
        .map_err(db_err)?;
    }

    if schema_version < 5 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS anonymizer_lists (
                 entry_key TEXT PRIMARY KEY,
                 ip_or_cidr TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 label TEXT,
                 source TEXT NOT NULL,
                 imported_at_ns INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS file_access_events (
                 event_id TEXT PRIMARY KEY,
                 timestamp_ns INTEGER NOT NULL,
                 pid INTEGER,
                 process_name TEXT,
                 file_path TEXT NOT NULL,
                 action TEXT NOT NULL,
                 size_bytes INTEGER,
                 sha256 TEXT,
                 source TEXT NOT NULL
             );

             CREATE INDEX IF NOT EXISTS idx_file_access_pid_ts ON file_access_events(pid, timestamp_ns DESC);

             PRAGMA user_version = 5;",
        )
        .map_err(db_err)?;
    }

    if schema_version < 6 {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS incidents (
                 incident_id TEXT PRIMARY KEY,
                 title TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 status TEXT NOT NULL,
                 target_ip TEXT,
                 affected_device_ids_json TEXT NOT NULL,
                 affected_flow_ids_json TEXT NOT NULL,
                 linked_alert_ids_json TEXT NOT NULL,
                 commit_refs_json TEXT NOT NULL,
                 external_refs_json TEXT NOT NULL,
                 postmortem_note TEXT,
                 blast_radius_json TEXT,
                 created_at_ns INTEGER NOT NULL,
                 updated_at_ns INTEGER NOT NULL,
                 resolved_at_ns INTEGER
             );

             CREATE TABLE IF NOT EXISTS incident_timeline (
                 event_id TEXT PRIMARY KEY,
                 incident_id TEXT NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
                 timestamp_ns INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 actor TEXT NOT NULL,
                 message TEXT NOT NULL,
                 reference_id TEXT
             );

             CREATE TABLE IF NOT EXISTS integrations (
                 integration_id TEXT PRIMARY KEY,
                 kind TEXT NOT NULL,
                 name TEXT NOT NULL,
                 base_url TEXT,
                 project_or_repo TEXT,
                 token_or_webhook TEXT NOT NULL,
                 enabled INTEGER NOT NULL DEFAULT 1,
                 read_only INTEGER NOT NULL DEFAULT 1,
                 last_sync_ns INTEGER,
                 last_status TEXT
             );

             CREATE INDEX IF NOT EXISTS idx_incident_timeline_inc_ts ON incident_timeline(incident_id, timestamp_ns ASC);

             PRAGMA user_version = 6;",
        )
        .map_err(db_err)?;
    }

    Ok(())
}

fn upsert_session_conn(conn: &Connection, session: &CaptureSession) -> Result<(), CoreError> {
    let adapters_json = serde_json::to_string(&session.adapters)?;
    let source_len = session.source_file_len.map(u64_to_i64).transpose()?;

    conn.execute(
        "INSERT INTO capture_sessions (
            session_id, mode, adapters_json, privacy_mode,
            source_file_path, source_file_sha256, source_file_len,
            started_at_ns, ended_at_ns
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(session_id) DO UPDATE SET
            mode = excluded.mode,
            adapters_json = excluded.adapters_json,
            privacy_mode = excluded.privacy_mode,
            source_file_path = excluded.source_file_path,
            source_file_sha256 = excluded.source_file_sha256,
            source_file_len = excluded.source_file_len,
            started_at_ns = excluded.started_at_ns,
            ended_at_ns = excluded.ended_at_ns",
        params![
            session.session_id,
            capture_mode_to_str(session.mode),
            adapters_json,
            privacy_mode_to_str(session.privacy_mode),
            session.source_file_path,
            session.source_file_sha256,
            source_len,
            session.started_at_ns,
            session.ended_at_ns,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn get_session_conn(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<CaptureSession>, CoreError> {
    conn.query_row(
        "SELECT session_id, mode, adapters_json, privacy_mode,
                source_file_path, source_file_sha256, source_file_len,
                started_at_ns, ended_at_ns
         FROM capture_sessions
         WHERE session_id = ?1",
        params![session_id],
        row_to_session,
    )
    .optional()
    .map_err(db_err)
}

fn get_latest_session_conn(conn: &Connection) -> Result<Option<CaptureSession>, CoreError> {
    conn.query_row(
        "SELECT session_id, mode, adapters_json, privacy_mode,
                source_file_path, source_file_sha256, source_file_len,
                started_at_ns, ended_at_ns
         FROM capture_sessions
         ORDER BY started_at_ns DESC, rowid DESC
         LIMIT 1",
        [],
        row_to_session,
    )
    .optional()
    .map_err(db_err)
}

fn get_settings_conn(conn: &Connection) -> Result<AppSettings, CoreError> {
    let json_opt: Option<String> = conn
        .query_row(
            "SELECT settings_json FROM settings WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_err)?;

    match json_opt {
        Some(json) => Ok(serde_json::from_str(&json)?),
        None => Ok(AppSettings::default()),
    }
}

fn flush_batch_conn(
    conn: &Connection,
    outputs: &[CorrelatedOutput],
    processes: &[ProcessRecord],
) -> Result<(), CoreError> {
    if outputs.is_empty() && processes.is_empty() {
        return Ok(());
    }

    // 1. Upsert deduplicated FlowRecords first so child foreign keys resolve cleanly.
    let mut latest_flows: HashMap<&str, &FlowRecord> = HashMap::new();
    let mut flow_order: Vec<&str> = Vec::new();
    for out in outputs {
        if let Some(flow) = &out.flow {
            let fid = flow.flow_id.as_str();
            if !latest_flows.contains_key(fid) {
                flow_order.push(fid);
            }
            latest_flows.insert(fid, flow);
        }
    }

    if !flow_order.is_empty() {
        let mut flow_stmt = conn
            .prepare_cached(
                "INSERT INTO flows (
                    flow_id, session_id, interface_name, protocol,
                    src_ip, dst_ip, src_port, dst_port,
                    start_ns, end_ns, bytes_tx, bytes_rx, packet_count, retransmits,
                    handshake_rtt_ms, tcp_state, process_id, process_name,
                    attribution_source, attribution_confidence,
                    dns_event_id, dns_confidence, tls_sni
                ) VALUES (
                    ?1, ?2, ?3, ?4,
                    ?5, ?6, ?7, ?8,
                    ?9, ?10, ?11, ?12, ?13, ?14,
                    ?15, ?16, ?17, ?18,
                    ?19, ?20,
                    ?21, ?22, ?23
                )
                ON CONFLICT(flow_id) DO UPDATE SET
                    start_ns = MIN(flows.start_ns, excluded.start_ns),
                    end_ns = MAX(flows.end_ns, excluded.end_ns),
                    bytes_tx = excluded.bytes_tx,
                    bytes_rx = excluded.bytes_rx,
                    packet_count = excluded.packet_count,
                    retransmits = excluded.retransmits,
                    handshake_rtt_ms = COALESCE(excluded.handshake_rtt_ms, flows.handshake_rtt_ms),
                    tcp_state = COALESCE(excluded.tcp_state, flows.tcp_state),
                    process_id = COALESCE(excluded.process_id, flows.process_id),
                    process_name = COALESCE(excluded.process_name, flows.process_name),
                    attribution_source = COALESCE(excluded.attribution_source, flows.attribution_source),
                    attribution_confidence = excluded.attribution_confidence,
                    dns_event_id = COALESCE(excluded.dns_event_id, flows.dns_event_id),
                    dns_confidence = COALESCE(excluded.dns_confidence, flows.dns_confidence),
                    tls_sni = COALESCE(excluded.tls_sni, flows.tls_sni)",
            )
            .map_err(db_err)?;

        for fid in flow_order {
            let flow = latest_flows[fid];
            flow_stmt
                .execute(params![
                    flow.flow_id,
                    flow.session_id,
                    flow.interface_name,
                    flow.protocol,
                    flow.src_ip,
                    flow.dst_ip,
                    flow.src_port,
                    flow.dst_port,
                    flow.start_ns,
                    flow.end_ns,
                    u64_to_i64(flow.bytes_tx)?,
                    u64_to_i64(flow.bytes_rx)?,
                    u64_to_i64(flow.packet_count)?,
                    u64_to_i64(flow.retransmits)?,
                    flow.handshake_rtt_ms,
                    flow.tcp_state,
                    flow.process_id,
                    flow.process_name,
                    flow.attribution_source,
                    confidence_to_str(flow.attribution_confidence),
                    flow.dns_event_id,
                    flow.dns_confidence.map(confidence_to_str),
                    flow.tls_sni,
                ])
                .map_err(db_err)?;
        }
    }

    // 2. Upsert ProcessRecords keyed by (session_id, pid).
    if !processes.is_empty() {
        let mut proc_stmt = conn
            .prepare_cached(
                "INSERT INTO processes (
                    record_id, session_id, pid, parent_pid,
                    exe_path, name, username,
                    first_seen_ns, last_seen_ns, source, confidence
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                ON CONFLICT(session_id, pid) DO UPDATE SET
                    parent_pid = COALESCE(excluded.parent_pid, processes.parent_pid),
                    exe_path = COALESCE(excluded.exe_path, processes.exe_path),
                    name = COALESCE(excluded.name, processes.name),
                    username = COALESCE(excluded.username, processes.username),
                    first_seen_ns = MIN(processes.first_seen_ns, excluded.first_seen_ns),
                    last_seen_ns = MAX(processes.last_seen_ns, excluded.last_seen_ns),
                    source = excluded.source,
                    confidence = excluded.confidence",
            )
            .map_err(db_err)?;

        for p in processes {
            proc_stmt
                .execute(params![
                    p.record_id,
                    p.session_id,
                    p.pid,
                    p.parent_pid,
                    p.exe_path,
                    p.name,
                    p.username,
                    p.first_seen_ns,
                    p.last_seen_ns,
                    p.source,
                    confidence_to_str(p.confidence),
                ])
                .map_err(db_err)?;
        }
    }

    // 3. Insert PacketRecords, DnsEvents, TlsSessions, and HttpRequests.
    if !outputs.is_empty() {
        let mut pkt_stmt = conn
            .prepare_cached(
                "INSERT INTO packets (
                    packet_id, session_id, flow_id, pcap_file, pcap_packet_index,
                    raw_evicted, timestamp_ns, interface_name, direction,
                    src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port,
                    l4_protocol, app_protocol, orig_len, captured_in_ram_len, stored_len,
                    tcp_flags, seq_num, ack_num, payload_sha256,
                    summary, source, confidence
                ) VALUES (
                    ?1, ?2, ?3, ?4, ?5,
                    ?6, ?7, ?8, ?9,
                    ?10, ?11, ?12, ?13, ?14, ?15,
                    ?16, ?17, ?18, ?19, ?20,
                    ?21, ?22, ?23, ?24,
                    ?25, ?26, ?27
                )
                ON CONFLICT(packet_id) DO NOTHING",
            )
            .map_err(db_err)?;

        let mut dns_stmt = conn
            .prepare_cached(
                "INSERT INTO dns_events (
                    dns_id, session_id, flow_id, timestamp_ns,
                    query_name, query_type, rcode, answers_json,
                    latency_ms, process_id, source, confidence
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(dns_id) DO UPDATE SET
                    flow_id = COALESCE(excluded.flow_id, dns_events.flow_id),
                    rcode = COALESCE(excluded.rcode, dns_events.rcode),
                    answers_json = excluded.answers_json,
                    latency_ms = COALESCE(excluded.latency_ms, dns_events.latency_ms),
                    process_id = COALESCE(excluded.process_id, dns_events.process_id),
                    confidence = excluded.confidence",
            )
            .map_err(db_err)?;

        let mut tls_stmt = conn
            .prepare_cached(
                "INSERT INTO tls_sessions (
                    tls_id, flow_id, timestamp_ns, sni,
                    tls_version, cipher_suite, alpn, handshake_ms,
                    source, confidence
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                ON CONFLICT(tls_id) DO NOTHING",
            )
            .map_err(db_err)?;

        let mut http_stmt = conn
            .prepare_cached(
                "INSERT INTO http_requests (
                    http_id, flow_id, timestamp_ns, method,
                    host, path, status_code, source, confidence
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                ON CONFLICT(http_id) DO UPDATE SET
                    status_code = COALESCE(excluded.status_code, http_requests.status_code),
                    timestamp_ns = MAX(http_requests.timestamp_ns, excluded.timestamp_ns)",
            )
            .map_err(db_err)?;

        for out in outputs {
            let p = &out.packet;
            pkt_stmt
                .execute(params![
                    p.packet_id,
                    p.session_id,
                    p.flow_id,
                    p.pcap_file,
                    p.pcap_packet_index,
                    p.raw_evicted,
                    p.timestamp_ns,
                    p.interface_name,
                    direction_to_str(p.direction),
                    p.src_mac,
                    p.dst_mac,
                    p.src_ip,
                    p.dst_ip,
                    p.src_port,
                    p.dst_port,
                    p.l4_protocol,
                    p.app_protocol,
                    p.orig_len,
                    p.captured_in_ram_len,
                    p.stored_len,
                    p.tcp_flags,
                    p.seq_num,
                    p.ack_num,
                    p.payload_sha256,
                    p.summary,
                    p.source,
                    confidence_to_str(p.confidence),
                ])
                .map_err(db_err)?;

            if let Some(dns) = &out.dns_event {
                let answers_json = serde_json::to_string(&dns.answers)?;
                dns_stmt
                    .execute(params![
                        dns.dns_id,
                        dns.session_id,
                        dns.flow_id,
                        dns.timestamp_ns,
                        dns.query_name,
                        dns.query_type,
                        dns.rcode,
                        answers_json,
                        dns.latency_ms,
                        dns.process_id,
                        dns.source,
                        confidence_to_str(dns.confidence),
                    ])
                    .map_err(db_err)?;
            }

            if let Some(tls) = &out.tls_session {
                tls_stmt
                    .execute(params![
                        tls.tls_id,
                        tls.flow_id,
                        tls.timestamp_ns,
                        tls.sni,
                        tls.tls_version,
                        tls.cipher_suite,
                        tls.alpn,
                        tls.handshake_ms,
                        tls.source,
                        confidence_to_str(tls.confidence),
                    ])
                    .map_err(db_err)?;
            }

            if let Some(http) = &out.http_request {
                http_stmt
                    .execute(params![
                        http.http_id,
                        http.flow_id,
                        http.timestamp_ns,
                        http.method,
                        http.host,
                        http.path,
                        http.status_code,
                        http.source,
                        confidence_to_str(http.confidence),
                    ])
                    .map_err(db_err)?;
            }

            if let Some(l2) = &out.l2_discovery {
                insert_l2_discovery_conn(conn, l2)?;
            }
        }
    }

    Ok(())
}

fn insert_audit_conn(conn: &Connection, entry: &AuditLogEntry) -> Result<(), CoreError> {
    let details_str = serde_json::to_string(&entry.details_json)?;
    conn.execute(
        "INSERT INTO audit_logs (audit_id, timestamp_ns, os_user, action, details_json)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            entry.audit_id,
            entry.timestamp_ns,
            entry.os_user,
            entry.action,
            details_str,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn query_throughput_series(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<ThroughputBucket>, CoreError> {
    let (min_opt, max_opt): (Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT MIN(timestamp_ns), MAX(timestamp_ns) FROM packets WHERE session_id = ?1",
            params![session_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(db_err)?;
    let (Some(min_ts), Some(max_ts)) = (min_opt, max_opt) else {
        return Ok(Vec::new());
    };

    let span_i128 = i128::from(max_ts) - i128::from(min_ts);
    let bucket_width: i64 = if span_i128 <= 0 {
        1_000_000_000
    } else {
        ((span_i128 + 59) / 60).clamp(1, i128::from(i64::MAX)) as i64
    };

    if span_i128 <= i128::from(i64::MAX) {
        let mut stmt = conn
            .prepare(
                "SELECT
                     ((timestamp_ns - ?2) / ?3) AS bucket_idx,
                     COALESCE(SUM(CASE WHEN direction = 'ingress' THEN orig_len ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN direction = 'egress' THEN orig_len ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN direction IN ('loopback', 'unknown') THEN orig_len ELSE 0 END), 0),
                     COALESCE(SUM(CASE WHEN direction NOT IN ('ingress', 'egress', 'loopback', 'unknown') THEN 1 ELSE 0 END), 0),
                     COUNT(*)
                 FROM packets
                 WHERE session_id = ?1
                 GROUP BY bucket_idx
                 ORDER BY bucket_idx ASC",
            )
            .map_err(db_err)?;

        let mut rows = stmt
            .query(params![session_id, min_ts, bucket_width])
            .map_err(db_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(db_err)? {
            let idx: i64 = row.get(0).map_err(db_err)?;
            let ingress_bytes = i64_to_u64(row.get(1).map_err(db_err)?)?;
            let egress_bytes = i64_to_u64(row.get(2).map_err(db_err)?)?;
            let other_bytes = i64_to_u64(row.get(3).map_err(db_err)?)?;
            let invalid_dirs: i64 = row.get(4).map_err(db_err)?;
            if invalid_dirs > 0 {
                return Err(CoreError::Database(
                    "unknown direction value in packets table".to_string(),
                ));
            }
            let packet_count = i64_to_u64(row.get(5).map_err(db_err)?)?;

            let idx = idx.max(0);
            let b_start = min_ts.saturating_add(idx.saturating_mul(bucket_width));
            let b_end = b_start.saturating_add(bucket_width);
            out.push(ThroughputBucket {
                bucket_start_ns: b_start,
                bucket_end_ns: b_end,
                ingress_bytes,
                egress_bytes,
                other_bytes,
                packet_count,
            });
        }
        return Ok(out);
    }

    // Fallback for extreme >i64::MAX synthetic spans: stream with zero String allocations.
    let mut stmt = conn
        .prepare(
            "SELECT timestamp_ns, direction, orig_len
             FROM packets
             WHERE session_id = ?1
             ORDER BY timestamp_ns ASC, rowid ASC",
        )
        .map_err(db_err)?;
    let mut rows = stmt.query(params![session_id]).map_err(db_err)?;
    let mut buckets: BTreeMap<i64, ThroughputBucket> = BTreeMap::new();
    while let Some(row) = rows.next().map_err(db_err)? {
        let ts: i64 = row.get(0).map_err(db_err)?;
        let dir_str = row
            .get_ref(1)
            .map_err(db_err)?
            .as_str()
            .map_err(|e| db_err(rusqlite::Error::from(e)))?;
        let dir = parse_direction(dir_str).map_err(db_err)?;
        let orig_len: u32 = row.get(2).map_err(db_err)?;

        let idx_i128 = ((i128::from(ts) - i128::from(min_ts)) / i128::from(bucket_width)).max(0);
        let idx = i64::try_from(idx_i128).unwrap_or(i64::MAX);
        let b_start = min_ts.saturating_add(idx.saturating_mul(bucket_width));
        let b_end = b_start.saturating_add(bucket_width);
        let entry = buckets.entry(idx).or_insert_with(|| ThroughputBucket {
            bucket_start_ns: b_start,
            bucket_end_ns: b_end,
            ingress_bytes: 0,
            egress_bytes: 0,
            other_bytes: 0,
            packet_count: 0,
        });
        let len_u64 = u64::from(orig_len);
        match dir {
            Direction::Ingress => entry.ingress_bytes += len_u64,
            Direction::Egress => entry.egress_bytes += len_u64,
            Direction::Loopback | Direction::Unknown => entry.other_bytes += len_u64,
        }
        entry.packet_count += 1;
    }

    Ok(buckets.into_values().collect())
}

fn query_top_processes(
    conn: &Connection,
    session_id: &str,
) -> Result<Vec<ProcessTalker>, CoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT process_id,
                    MAX(process_name) AS pname,
                    SUM(bytes_tx) AS tx_sum,
                    SUM(bytes_rx) AS rx_sum,
                    SUM(bytes_tx + bytes_rx) AS total_sum,
                    COUNT(*) AS flow_cnt,
                    MAX(CASE attribution_confidence
                        WHEN 'exact' THEN 3
                        WHEN 'verified' THEN 2
                        WHEN 'estimated' THEN 1
                        ELSE 0
                    END) AS conf_rank
             FROM flows
             WHERE session_id = ?1
               AND (process_id IS NOT NULL OR process_name IS NOT NULL)
             GROUP BY process_id
             ORDER BY total_sum DESC, flow_cnt DESC
             LIMIT 10",
        )
        .map_err(db_err)?;

    let rows = stmt
        .query_map(params![session_id], |row| {
            let pid: Option<u32> = row.get(0)?;
            let name: Option<String> = row.get(1)?;
            let tx: i64 = row.get(2)?;
            let rx: i64 = row.get(3)?;
            let total: i64 = row.get(4)?;
            let flow_cnt: i64 = row.get(5)?;
            let conf_rank: i64 = row.get(6)?;
            Ok(ProcessTalker {
                process_id: pid,
                process_name: name,
                bytes_tx: tx.max(0) as u64,
                bytes_rx: rx.max(0) as u64,
                bytes_total: total.max(0) as u64,
                flow_count: flow_cnt.max(0) as u64,
                confidence: match conf_rank {
                    3 => Confidence::Exact,
                    2 => Confidence::Verified,
                    1 => Confidence::Estimated,
                    _ => Confidence::Unknown,
                },
            })
        })
        .map_err(db_err)?;

    collect_rows(rows)
}

fn query_top_remotes(conn: &Connection, session_id: &str) -> Result<Vec<RemoteTalker>, CoreError> {
    let mut stmt = conn
        .prepare(
            "SELECT dst_ip,
                    MAX(tls_sni) AS sni,
                    SUM(bytes_tx) AS tx_sum,
                    SUM(bytes_rx) AS rx_sum,
                    SUM(bytes_tx + bytes_rx) AS total_sum,
                    COUNT(*) AS flow_cnt,
                    SUM(packet_count) AS pkt_cnt
             FROM flows
             WHERE session_id = ?1
             GROUP BY dst_ip
             ORDER BY total_sum DESC, pkt_cnt DESC
             LIMIT 10",
        )
        .map_err(db_err)?;

    let rows = stmt
        .query_map(params![session_id], |row| {
            let remote_ip: String = row.get(0)?;
            let tls_sni: Option<String> = row.get(1)?;
            let tx: i64 = row.get(2)?;
            let rx: i64 = row.get(3)?;
            let total: i64 = row.get(4)?;
            let flow_cnt: i64 = row.get(5)?;
            let pkt_cnt: i64 = row.get(6)?;
            Ok(RemoteTalker {
                remote_ip,
                tls_sni,
                bytes_tx: tx.max(0) as u64,
                bytes_rx: rx.max(0) as u64,
                bytes_total: total.max(0) as u64,
                flow_count: flow_cnt.max(0) as u64,
                packet_count: pkt_cnt.max(0) as u64,
            })
        })
        .map_err(db_err)?;

    collect_rows(rows)
}

fn append_limit_offset(
    sql: &mut String,
    values: &mut Vec<Value>,
    limit: Option<u32>,
    offset: Option<u32>,
) {
    match (limit, offset) {
        (Some(lim), Some(off)) => {
            values.push(Value::Integer(i64::from(lim)));
            let lp = values.len();
            values.push(Value::Integer(i64::from(off)));
            let op = values.len();
            sql.push_str(&format!(" LIMIT ?{lp} OFFSET ?{op}"));
        }
        (Some(lim), None) => {
            values.push(Value::Integer(i64::from(lim)));
            sql.push_str(&format!(" LIMIT ?{}", values.len()));
        }
        (None, Some(off)) => {
            values.push(Value::Integer(i64::from(off)));
            sql.push_str(&format!(" LIMIT -1 OFFSET ?{}", values.len()));
        }
        (None, None) => {}
    }
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn row_to_session(row: &Row<'_>) -> rusqlite::Result<CaptureSession> {
    let mode_str: String = row.get(1)?;
    let adapters_json: String = row.get(2)?;
    let privacy_str: String = row.get(3)?;
    let source_len_opt: Option<i64> = row.get(6)?;

    let mode = parse_capture_mode(&mode_str)?;
    let adapters: Vec<AdapterCaptureStats> =
        serde_json::from_str(&adapters_json).map_err(from_sql_other)?;
    let privacy_mode = parse_privacy_mode(&privacy_str)?;
    let source_file_len = source_len_opt
        .map(|v| {
            u64::try_from(v)
                .map_err(|_| rusqlite::types::FromSqlError::OutOfRange(v))
                .map_err(rusqlite::Error::from)
        })
        .transpose()?;

    Ok(CaptureSession {
        session_id: row.get(0)?,
        mode,
        adapters,
        privacy_mode,
        source_file_path: row.get(4)?,
        source_file_sha256: row.get(5)?,
        source_file_len,
        started_at_ns: row.get(7)?,
        ended_at_ns: row.get(8)?,
    })
}

fn row_to_flow(row: &Row<'_>) -> rusqlite::Result<FlowRecord> {
    let bytes_tx: i64 = row.get(10)?;
    let bytes_rx: i64 = row.get(11)?;
    let packet_count: i64 = row.get(12)?;
    let retransmits: i64 = row.get(13)?;
    let attr_conf_str: String = row.get(19)?;
    let dns_conf_str: Option<String> = row.get(21)?;

    Ok(FlowRecord {
        flow_id: row.get(0)?,
        session_id: row.get(1)?,
        interface_name: row.get(2)?,
        protocol: row.get(3)?,
        src_ip: row.get(4)?,
        dst_ip: row.get(5)?,
        src_port: row.get(6)?,
        dst_port: row.get(7)?,
        start_ns: row.get(8)?,
        end_ns: row.get(9)?,
        bytes_tx: row_i64_to_u64(bytes_tx)?,
        bytes_rx: row_i64_to_u64(bytes_rx)?,
        packet_count: row_i64_to_u64(packet_count)?,
        retransmits: row_i64_to_u64(retransmits)?,
        handshake_rtt_ms: row.get(14)?,
        tcp_state: row.get(15)?,
        process_id: row.get(16)?,
        process_name: row.get(17)?,
        attribution_source: row.get(18)?,
        attribution_confidence: parse_confidence(&attr_conf_str)?,
        dns_event_id: row.get(20)?,
        dns_confidence: dns_conf_str.as_deref().map(parse_confidence).transpose()?,
        tls_sni: row.get(22)?,
    })
}

fn row_to_packet(row: &Row<'_>) -> rusqlite::Result<PacketRecord> {
    let dir_str: String = row.get(8)?;
    let conf_str: String = row.get(26)?;
    Ok(PacketRecord {
        packet_id: row.get(0)?,
        session_id: row.get(1)?,
        flow_id: row.get(2)?,
        pcap_file: row.get(3)?,
        pcap_packet_index: row.get(4)?,
        raw_evicted: row.get(5)?,
        timestamp_ns: row.get(6)?,
        interface_name: row.get(7)?,
        direction: parse_direction(&dir_str)?,
        src_mac: row.get(9)?,
        dst_mac: row.get(10)?,
        src_ip: row.get(11)?,
        dst_ip: row.get(12)?,
        src_port: row.get(13)?,
        dst_port: row.get(14)?,
        l4_protocol: row.get(15)?,
        app_protocol: row.get(16)?,
        orig_len: row.get(17)?,
        captured_in_ram_len: row.get(18)?,
        stored_len: row.get(19)?,
        tcp_flags: row.get(20)?,
        seq_num: row.get(21)?,
        ack_num: row.get(22)?,
        payload_sha256: row.get(23)?,
        summary: row.get(24)?,
        source: row.get(25)?,
        confidence: parse_confidence(&conf_str)?,
    })
}

fn row_to_dns(row: &Row<'_>) -> rusqlite::Result<DnsEvent> {
    let answers_json: String = row.get(7)?;
    let conf_str: String = row.get(11)?;
    let answers: Vec<String> = serde_json::from_str(&answers_json).map_err(from_sql_other)?;
    Ok(DnsEvent {
        dns_id: row.get(0)?,
        session_id: row.get(1)?,
        flow_id: row.get(2)?,
        timestamp_ns: row.get(3)?,
        query_name: row.get(4)?,
        query_type: row.get(5)?,
        rcode: row.get(6)?,
        answers,
        latency_ms: row.get(8)?,
        process_id: row.get(9)?,
        source: row.get(10)?,
        confidence: parse_confidence(&conf_str)?,
    })
}

fn row_to_tls(row: &Row<'_>) -> rusqlite::Result<TlsSession> {
    let conf_str: String = row.get(9)?;
    Ok(TlsSession {
        tls_id: row.get(0)?,
        flow_id: row.get(1)?,
        timestamp_ns: row.get(2)?,
        sni: row.get(3)?,
        tls_version: row.get(4)?,
        cipher_suite: row.get(5)?,
        alpn: row.get(6)?,
        handshake_ms: row.get(7)?,
        source: row.get(8)?,
        confidence: parse_confidence(&conf_str)?,
    })
}

fn row_to_http(row: &Row<'_>) -> rusqlite::Result<HttpRequest> {
    let conf_str: String = row.get(8)?;
    Ok(HttpRequest {
        http_id: row.get(0)?,
        flow_id: row.get(1)?,
        timestamp_ns: row.get(2)?,
        method: row.get(3)?,
        host: row.get(4)?,
        path: row.get(5)?,
        status_code: row.get(6)?,
        source: row.get(7)?,
        confidence: parse_confidence(&conf_str)?,
    })
}

fn row_to_process(row: &Row<'_>) -> rusqlite::Result<ProcessRecord> {
    let conf_str: String = row.get(10)?;
    Ok(ProcessRecord {
        record_id: row.get(0)?,
        session_id: row.get(1)?,
        pid: row.get(2)?,
        parent_pid: row.get(3)?,
        exe_path: row.get(4)?,
        name: row.get(5)?,
        username: row.get(6)?,
        first_seen_ns: row.get(7)?,
        last_seen_ns: row.get(8)?,
        source: row.get(9)?,
        confidence: parse_confidence(&conf_str)?,
    })
}

fn row_to_audit(row: &Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    let details_str: String = row.get(4)?;
    let details_json: serde_json::Value =
        serde_json::from_str(&details_str).map_err(from_sql_other)?;
    Ok(AuditLogEntry {
        audit_id: row.get(0)?,
        timestamp_ns: row.get(1)?,
        os_user: row.get(2)?,
        action: row.get(3)?,
        details_json,
    })
}

fn collect_rows<T>(rows: rusqlite::MappedRows<'_, impl FnMut(&Row<'_>) -> rusqlite::Result<T>>) -> Result<Vec<T>, CoreError> {
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(db_err)?);
    }
    Ok(out)
}

fn capture_mode_to_str(mode: CaptureMode) -> &'static str {
    match mode {
        CaptureMode::LiveNpcap => "live_npcap",
        CaptureMode::PcapImport => "pcap_import",
        CaptureMode::SocketOnly => "socket_only",
    }
}

fn parse_capture_mode(s: &str) -> rusqlite::Result<CaptureMode> {
    match s {
        "live_npcap" => Ok(CaptureMode::LiveNpcap),
        "pcap_import" => Ok(CaptureMode::PcapImport),
        "socket_only" => Ok(CaptureMode::SocketOnly),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown capture_mode: {s}"),
        ))),
    }
}

fn privacy_mode_to_str(mode: PrivacyMode) -> &'static str {
    match mode {
        PrivacyMode::MetadataFirst => "metadata_first",
        PrivacyMode::FullPayload => "full_payload",
    }
}

fn parse_privacy_mode(s: &str) -> rusqlite::Result<PrivacyMode> {
    match s {
        "metadata_first" => Ok(PrivacyMode::MetadataFirst),
        "full_payload" => Ok(PrivacyMode::FullPayload),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown privacy_mode: {s}"),
        ))),
    }
}

fn incident_status_to_str(st: IncidentStatus) -> &'static str {
    match st {
        IncidentStatus::Open => "open",
        IncidentStatus::Acknowledged => "acknowledged",
        IncidentStatus::Investigating => "investigating",
        IncidentStatus::Mitigated => "mitigated",
        IncidentStatus::Resolved => "resolved",
    }
}

fn parse_incident_status(s: &str) -> rusqlite::Result<IncidentStatus> {
    match s {
        "open" => Ok(IncidentStatus::Open),
        "acknowledged" => Ok(IncidentStatus::Acknowledged),
        "investigating" => Ok(IncidentStatus::Investigating),
        "mitigated" => Ok(IncidentStatus::Mitigated),
        "resolved" => Ok(IncidentStatus::Resolved),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown incident status: {s}"),
        ))),
    }
}

fn incident_event_kind_to_str(k: IncidentEventKind) -> &'static str {
    match k {
        IncidentEventKind::Detected => "detected",
        IncidentEventKind::OutageCheck => "outage_check",
        IncidentEventKind::Acknowledged => "acknowledged",
        IncidentEventKind::Note => "note",
        IncidentEventKind::CommitLink => "commit_link",
        IncidentEventKind::IntegrationSync => "integration_sync",
        IncidentEventKind::StatusChange => "status_change",
        IncidentEventKind::Postmortem => "postmortem",
        IncidentEventKind::AlertLinked => "alert_linked",
        IncidentEventKind::Recovered => "recovered",
    }
}

fn parse_incident_event_kind(s: &str) -> rusqlite::Result<IncidentEventKind> {
    match s {
        "detected" => Ok(IncidentEventKind::Detected),
        "outage_check" => Ok(IncidentEventKind::OutageCheck),
        "acknowledged" => Ok(IncidentEventKind::Acknowledged),
        "note" => Ok(IncidentEventKind::Note),
        "commit_link" => Ok(IncidentEventKind::CommitLink),
        "integration_sync" => Ok(IncidentEventKind::IntegrationSync),
        "status_change" => Ok(IncidentEventKind::StatusChange),
        "postmortem" => Ok(IncidentEventKind::Postmortem),
        "alert_linked" => Ok(IncidentEventKind::AlertLinked),
        "recovered" => Ok(IncidentEventKind::Recovered),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown incident event kind: {s}"),
        ))),
    }
}

fn integration_kind_to_str(k: IntegrationKind) -> &'static str {
    match k {
        IntegrationKind::Github => "github",
        IntegrationKind::Jira => "jira",
        IntegrationKind::Pagerduty => "pagerduty",
        IntegrationKind::SlackWebhook => "slack_webhook",
        IntegrationKind::TeamsWebhook => "teams_webhook",
    }
}

fn parse_integration_kind(s: &str) -> rusqlite::Result<IntegrationKind> {
    match s {
        "github" => Ok(IntegrationKind::Github),
        "jira" => Ok(IntegrationKind::Jira),
        "pagerduty" => Ok(IntegrationKind::Pagerduty),
        "slack_webhook" => Ok(IntegrationKind::SlackWebhook),
        "teams_webhook" => Ok(IntegrationKind::TeamsWebhook),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown integration kind: {s}"),
        ))),
    }
}

fn load_incident_timeline(
    conn: &Connection,
    incident_id: &str,
) -> Result<Vec<IncidentTimelineEvent>, CoreError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT event_id, incident_id, timestamp_ns, kind, actor, message, reference_id
             FROM incident_timeline
             WHERE incident_id = ?1
             ORDER BY timestamp_ns ASC, rowid ASC",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map(params![incident_id], |row| {
            let kind_str: String = row.get(3)?;
            Ok(IncidentTimelineEvent {
                event_id: row.get(0)?,
                incident_id: row.get(1)?,
                timestamp_ns: row.get(2)?,
                kind: parse_incident_event_kind(&kind_str)?,
                actor: row.get(4)?,
                message: row.get(5)?,
                reference_id: row.get(6)?,
            })
        })
        .map_err(db_err)?;
    collect_rows(rows)
}

fn row_to_incident(row: &Row<'_>) -> rusqlite::Result<IncidentRecord> {
    let sev_str: String = row.get(3)?;
    let st_str: String = row.get(4)?;
    let dev_json: String = row.get(6)?;
    let flow_json: String = row.get(7)?;
    let alert_json: String = row.get(8)?;
    let commit_json: String = row.get(9)?;
    let ext_json: String = row.get(10)?;
    let blast_json: Option<String> = row.get(12)?;

    let affected_device_ids: Vec<String> = serde_json::from_str(&dev_json).map_err(from_sql_other)?;
    let affected_flow_ids: Vec<String> = serde_json::from_str(&flow_json).map_err(from_sql_other)?;
    let linked_alert_ids: Vec<String> = serde_json::from_str(&alert_json).map_err(from_sql_other)?;
    let commit_refs: Vec<ExternalCommitRef> = serde_json::from_str(&commit_json).map_err(from_sql_other)?;
    let external_refs: Vec<String> = serde_json::from_str(&ext_json).map_err(from_sql_other)?;
    let blast_radius: Option<BlastRadiusSummary> = blast_json
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(from_sql_other)?;

    Ok(IncidentRecord {
        incident_id: row.get(0)?,
        title: row.get(1)?,
        summary: row.get(2)?,
        severity: parse_alert_severity(&sev_str)?,
        status: parse_incident_status(&st_str)?,
        target_ip: row.get(5)?,
        affected_device_ids,
        affected_flow_ids,
        linked_alert_ids,
        commit_refs,
        external_refs,
        postmortem_note: row.get(11)?,
        blast_radius,
        created_at_ns: row.get(13)?,
        updated_at_ns: row.get(14)?,
        resolved_at_ns: row.get(15)?,
        timeline: Vec::new(),
    })
}

fn row_to_integration(row: &Row<'_>) -> rusqlite::Result<IntegrationConfig> {
    let kind_str: String = row.get(1)?;
    let enabled_i: i64 = row.get(6)?;
    let ro_i: i64 = row.get(7)?;
    Ok(IntegrationConfig {
        integration_id: row.get(0)?,
        kind: parse_integration_kind(&kind_str)?,
        name: row.get(2)?,
        base_url: row.get(3)?,
        project_or_repo: row.get(4)?,
        token_or_webhook: row.get(5)?,
        enabled: enabled_i != 0,
        read_only: ro_i != 0,
        last_sync_ns: row.get(8)?,
        last_status: row.get(9)?,
    })
}

fn anonymizer_kind_to_str(kind: AnonymizerKind) -> &'static str {
    match kind {
        AnonymizerKind::None => "none",
        AnonymizerKind::Vpn => "vpn",
        AnonymizerKind::TorExit => "tor_exit",
        AnonymizerKind::Proxy => "proxy",
        AnonymizerKind::Datacenter => "datacenter",
        AnonymizerKind::CloudStorage => "cloud_storage",
        AnonymizerKind::Unknown => "unknown",
    }
}

fn parse_anonymizer_kind(s: &str) -> rusqlite::Result<AnonymizerKind> {
    match s {
        "none" => Ok(AnonymizerKind::None),
        "vpn" => Ok(AnonymizerKind::Vpn),
        "tor_exit" => Ok(AnonymizerKind::TorExit),
        "proxy" => Ok(AnonymizerKind::Proxy),
        "datacenter" => Ok(AnonymizerKind::Datacenter),
        "cloud_storage" => Ok(AnonymizerKind::CloudStorage),
        "unknown" => Ok(AnonymizerKind::Unknown),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown anonymizer kind: {s}"),
        ))),
    }
}

fn row_to_anonymizer_entry(row: &Row<'_>) -> rusqlite::Result<AnonymizerEntry> {
    let kind_str: String = row.get(2)?;
    Ok(AnonymizerEntry {
        entry_key: row.get(0)?,
        ip_or_cidr: row.get(1)?,
        kind: parse_anonymizer_kind(&kind_str)?,
        label: row.get(3)?,
        source: row.get(4)?,
        imported_at_ns: row.get(5)?,
    })
}

fn row_to_file_access_event(row: &Row<'_>) -> rusqlite::Result<FileAccessEvent> {
    let pid_i64: Option<i64> = row.get(2)?;
    let size_i64: Option<i64> = row.get(6)?;
    Ok(FileAccessEvent {
        event_id: row.get(0)?,
        timestamp_ns: row.get(1)?,
        pid: pid_i64.and_then(|v| u32::try_from(v).ok()),
        process_name: row.get(3)?,
        file_path: row.get(4)?,
        action: row.get(5)?,
        size_bytes: size_i64.and_then(|v| u64::try_from(v).ok()),
        sha256: row.get(7)?,
        source: row.get(8)?,
    })
}

fn alert_severity_to_str(sev: AlertSeverity) -> &'static str {
    match sev {
        AlertSeverity::Info => "info",
        AlertSeverity::Low => "low",
        AlertSeverity::Medium => "medium",
        AlertSeverity::High => "high",
        AlertSeverity::Critical => "critical",
    }
}

fn parse_alert_severity(s: &str) -> rusqlite::Result<AlertSeverity> {
    match s {
        "info" => Ok(AlertSeverity::Info),
        "low" => Ok(AlertSeverity::Low),
        "medium" => Ok(AlertSeverity::Medium),
        "high" => Ok(AlertSeverity::High),
        "critical" => Ok(AlertSeverity::Critical),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown alert severity: {s}"),
        ))),
    }
}

fn alert_status_to_str(st: AlertStatus) -> &'static str {
    match st {
        AlertStatus::Open => "open",
        AlertStatus::Confirmed => "confirmed",
        AlertStatus::Benign => "benign",
        AlertStatus::Resolved => "resolved",
    }
}

fn parse_alert_status(s: &str) -> rusqlite::Result<AlertStatus> {
    match s {
        "open" => Ok(AlertStatus::Open),
        "confirmed" => Ok(AlertStatus::Confirmed),
        "benign" => Ok(AlertStatus::Benign),
        "resolved" => Ok(AlertStatus::Resolved),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown alert status: {s}"),
        ))),
    }
}

fn alert_source_to_str(src: AlertSource) -> &'static str {
    match src {
        AlertSource::NativeRule => "native_rule",
        AlertSource::Behavioral => "behavioral",
        AlertSource::Sysmon => "sysmon",
        AlertSource::Suricata => "suricata",
        AlertSource::Zeek => "zeek",
    }
}

fn parse_alert_source(s: &str) -> rusqlite::Result<AlertSource> {
    match s {
        "native_rule" => Ok(AlertSource::NativeRule),
        "behavioral" => Ok(AlertSource::Behavioral),
        "sysmon" => Ok(AlertSource::Sysmon),
        "suricata" => Ok(AlertSource::Suricata),
        "zeek" => Ok(AlertSource::Zeek),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown alert source: {s}"),
        ))),
    }
}

fn row_to_alert(row: &Row<'_>) -> rusqlite::Result<AlertRecord> {
    let sev_str: String = row.get(5)?;
    let status_str: String = row.get(6)?;
    let src_str: String = row.get(7)?;
    let mitre_json: Option<String> = row.get(9)?;
    let conf_str: String = row.get(10)?;
    let flow_ids_json: String = row.get(17)?;
    let packet_ids_json: String = row.get(18)?;
    let dns_ids_json: String = row.get(19)?;
    let conflict_ids_json: String = row.get(20)?;

    let mitre: Option<MitreMapping> = mitre_json
        .map(|s| serde_json::from_str(&s))
        .transpose()
        .map_err(from_sql_other)?;
    let flow_ids: Vec<String> = serde_json::from_str(&flow_ids_json).map_err(from_sql_other)?;
    let packet_ids: Vec<String> = serde_json::from_str(&packet_ids_json).map_err(from_sql_other)?;
    let dns_ids: Vec<String> = serde_json::from_str(&dns_ids_json).map_err(from_sql_other)?;
    let conflict_ids: Vec<String> =
        serde_json::from_str(&conflict_ids_json).map_err(from_sql_other)?;
    let dst_port_i64: Option<i64> = row.get(13)?;
    let pid_i64: Option<i64> = row.get(15)?;

    Ok(AlertRecord {
        alert_id: row.get(0)?,
        session_id: row.get(1)?,
        fingerprint: row.get(2)?,
        title: row.get(3)?,
        description: row.get(4)?,
        severity: parse_alert_severity(&sev_str)?,
        status: parse_alert_status(&status_str)?,
        source: parse_alert_source(&src_str)?,
        rule_id: row.get(8)?,
        mitre,
        confidence: parse_confidence(&conf_str)?,
        src_ip: row.get(11)?,
        dst_ip: row.get(12)?,
        dst_port: dst_port_i64.and_then(|v| u16::try_from(v).ok()),
        protocol: row.get(14)?,
        process_id: pid_i64.and_then(|v| u32::try_from(v).ok()),
        process_name: row.get(16)?,
        flow_ids,
        packet_ids,
        dns_ids,
        conflict_ids,
        evidence_summary: row.get(21)?,
        analyst_note: row.get(22)?,
        observed_at_ns: row.get(23)?,
        updated_at_ns: row.get(24)?,
    })
}

fn row_to_host_baseline(row: &Row<'_>) -> rusqlite::Result<HostBaseline> {
    let flow_count_i64: i64 = row.get(2)?;
    let max_bytes_i64: i64 = row.get(4)?;
    let known_json: String = row.get(5)?;
    let known_dst_ips: Vec<String> = serde_json::from_str(&known_json).map_err(from_sql_other)?;
    Ok(HostBaseline {
        baseline_key: row.get(0)?,
        host_ip: row.get(1)?,
        flow_count: u64::try_from(flow_count_i64).unwrap_or(0),
        avg_bytes_tx: row.get(3)?,
        max_bytes_tx: u64::try_from(max_bytes_i64).unwrap_or(0),
        known_dst_ips,
        updated_at_ns: row.get(6)?,
    })
}

fn direction_to_str(dir: Direction) -> &'static str {
    match dir {
        Direction::Ingress => "ingress",
        Direction::Egress => "egress",
        Direction::Loopback => "loopback",
        Direction::Unknown => "unknown",
    }
}

fn parse_direction(s: &str) -> rusqlite::Result<Direction> {
    match s {
        "ingress" => Ok(Direction::Ingress),
        "egress" => Ok(Direction::Egress),
        "loopback" => Ok(Direction::Loopback),
        "unknown" => Ok(Direction::Unknown),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown direction: {s}"),
        ))),
    }
}

fn upsert_geo_record_conn(conn: &Connection, geo: &GeoRecord) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO geo_cache (
            ip, lat, lon, accuracy_radius_km, country, city, asn, as_org,
            cdn_provider, ixp_name, is_anycast_or_cdn, is_private_or_reserved,
            source, confidence, observed_at_ns
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
        ON CONFLICT(ip) DO UPDATE SET
            lat = COALESCE(excluded.lat, geo_cache.lat),
            lon = COALESCE(excluded.lon, geo_cache.lon),
            accuracy_radius_km = COALESCE(excluded.accuracy_radius_km, geo_cache.accuracy_radius_km),
            country = COALESCE(excluded.country, geo_cache.country),
            city = COALESCE(excluded.city, geo_cache.city),
            asn = COALESCE(excluded.asn, geo_cache.asn),
            as_org = COALESCE(excluded.as_org, geo_cache.as_org),
            cdn_provider = COALESCE(excluded.cdn_provider, geo_cache.cdn_provider),
            ixp_name = COALESCE(excluded.ixp_name, geo_cache.ixp_name),
            is_anycast_or_cdn = excluded.is_anycast_or_cdn,
            is_private_or_reserved = excluded.is_private_or_reserved,
            source = excluded.source,
            confidence = excluded.confidence,
            observed_at_ns = excluded.observed_at_ns",
        params![
            geo.ip,
            geo.lat,
            geo.lon,
            geo.accuracy_radius_km.map(i64::from),
            geo.country,
            geo.city,
            geo.asn.map(i64::from),
            geo.as_org,
            geo.cdn_provider,
            geo.ixp_name,
            i64::from(geo.is_anycast_or_cdn),
            i64::from(geo.is_private_or_reserved),
            geo.source,
            confidence_to_str(geo.confidence),
            geo.observed_at_ns,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn load_hops_for_trace_conn(conn: &Connection, trace_id: &str) -> Result<Vec<RouteHop>, CoreError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT hop_id, trace_id, ttl, hop_ip, rdns_hostname,
                    rtt_min_ms, rtt_avg_ms, rtt_max_ms, probes_sent, probes_received,
                    is_unknown_hop, asn, as_org, geo_json, estimated_cable,
                    ixp_name, confidence
             FROM route_hops
             WHERE trace_id = ?1
             ORDER BY ttl ASC",
        )
        .map_err(db_err)?;
    let rows = stmt.query_map(params![trace_id], row_to_route_hop).map_err(db_err)?;
    collect_rows(rows)
}

fn row_to_geo_record(row: &Row<'_>) -> rusqlite::Result<GeoRecord> {
    let acc_opt: Option<i64> = row.get(3)?;
    let asn_opt: Option<i64> = row.get(6)?;
    let anycast_i: i64 = row.get(10)?;
    let priv_i: i64 = row.get(11)?;
    let conf_s: String = row.get(13)?;
    Ok(GeoRecord {
        ip: row.get(0)?,
        lat: row.get(1)?,
        lon: row.get(2)?,
        accuracy_radius_km: acc_opt.and_then(|v| u32::try_from(v).ok()),
        country: row.get(4)?,
        city: row.get(5)?,
        asn: asn_opt.and_then(|v| u32::try_from(v).ok()),
        as_org: row.get(7)?,
        cdn_provider: row.get(8)?,
        ixp_name: row.get(9)?,
        is_anycast_or_cdn: anycast_i != 0,
        is_private_or_reserved: priv_i != 0,
        source: row.get(12)?,
        confidence: parse_confidence(&conf_s)?,
        observed_at_ns: row.get(14)?,
    })
}

fn row_to_route_trace(row: &Row<'_>) -> rusqlite::Result<RouteTrace> {
    let proto_s: String = row.get(5)?;
    let tcp_reach_i: Option<i64> = row.get(6)?;
    let tcp_port_i: Option<i64> = row.get(7)?;
    let max_hops_i: i64 = row.get(9)?;
    let reached_i: i64 = row.get(10)?;
    let diverged_i: i64 = row.get(11)?;
    Ok(RouteTrace {
        trace_id: row.get(0)?,
        session_id: row.get(1)?,
        flow_id: row.get(2)?,
        target_ip: row.get(3)?,
        target_host: row.get(4)?,
        probe_protocol: parse_probe_protocol(&proto_s)?,
        tcp_reachable: tcp_reach_i.map(|v| v != 0),
        tcp_probe_port: tcp_port_i.and_then(|v| u16::try_from(v).ok()),
        tcp_connect_ms: row.get(8)?,
        max_hops: u8::try_from(max_hops_i).unwrap_or(30),
        reached_target: reached_i != 0,
        asymmetric_divergence: diverged_i != 0,
        divergence_note: row.get(12)?,
        started_at_ns: row.get(13)?,
        ended_at_ns: row.get(14)?,
        source: row.get(15)?,
        hops: Vec::new(),
    })
}

fn row_to_route_hop(row: &Row<'_>) -> rusqlite::Result<RouteHop> {
    let ttl_i: i64 = row.get(2)?;
    let sent_i: i64 = row.get(8)?;
    let recv_i: i64 = row.get(9)?;
    let unknown_i: i64 = row.get(10)?;
    let asn_opt: Option<i64> = row.get(11)?;
    let geo_json: Option<String> = row.get(13)?;
    let geo = match geo_json {
        Some(raw) => serde_json::from_str(&raw).map_err(from_sql_other)?,
        None => None,
    };
    let conf_s: String = row.get(16)?;
    Ok(RouteHop {
        hop_id: row.get(0)?,
        trace_id: row.get(1)?,
        ttl: u8::try_from(ttl_i).unwrap_or(0),
        hop_ip: row.get(3)?,
        rdns_hostname: row.get(4)?,
        rtt_min_ms: row.get(5)?,
        rtt_avg_ms: row.get(6)?,
        rtt_max_ms: row.get(7)?,
        probes_sent: u8::try_from(sent_i).unwrap_or(0),
        probes_received: u8::try_from(recv_i).unwrap_or(0),
        is_unknown_hop: unknown_i != 0,
        asn: asn_opt.and_then(|v| u32::try_from(v).ok()),
        as_org: row.get(12)?,
        geo,
        estimated_cable: row.get(14)?,
        ixp_name: row.get(15)?,
        confidence: parse_confidence(&conf_s)?,
    })
}

fn row_to_arp_conflict(row: &Row<'_>) -> rusqlite::Result<ArpConflict> {
    let luid_i: i64 = row.get(1)?;
    let conf_s: String = row.get(8)?;
    Ok(ArpConflict {
        conflict_id: row.get(0)?,
        interface_luid: row_i64_to_u64(luid_i)?,
        interface_alias: row.get(2)?,
        ip_address: row.get(3)?,
        previous_mac: row.get(4)?,
        observed_mac: row.get(5)?,
        detected_at_ns: row.get(6)?,
        source: row.get(7)?,
        confidence: parse_confidence(&conf_s)?,
    })
}

fn row_to_device(row: &Row<'_>) -> rusqlite::Result<Device> {
    let dtype_s: String = row.get(1)?;
    let mac_json: String = row.get(5)?;
    let ips_json: String = row.get(6)?;
    let asn_opt: Option<i64> = row.get(8)?;
    let conf_s: String = row.get(12)?;
    let notes_json: String = row.get(15)?;
    let uptime_opt: Option<i64> = row.get(20)?;
    Ok(Device {
        device_id: row.get(0)?,
        device_type: parse_device_type(&dtype_s)?,
        name: row.get(2)?,
        vendor: row.get(3)?,
        model: row.get(4)?,
        mac_addresses: serde_json::from_str(&mac_json).map_err(from_sql_other)?,
        ips: serde_json::from_str(&ips_json).map_err(from_sql_other)?,
        rdns_hostname: row.get(7)?,
        asn: asn_opt.and_then(|v| u32::try_from(v).ok()),
        as_org: row.get(9)?,
        country: row.get(10)?,
        discovery_method: row.get(11)?,
        confidence: parse_confidence(&conf_s)?,
        first_seen_ns: row.get(13)?,
        last_seen_ns: row.get(14)?,
        missing_notes: serde_json::from_str(&notes_json).map_err(from_sql_other)?,
        serial_number: row.get(16)?,
        firmware: row.get(17)?,
        site: row.get(18)?,
        rack: row.get(19)?,
        uptime_seconds: uptime_opt.and_then(|v| u64::try_from(v).ok()),
    })
}

fn row_to_link(row: &Row<'_>) -> rusqlite::Result<LinkRecord> {
    let layer_s: String = row.get(1)?;
    let status_s: String = row.get(5)?;
    let est_i: i64 = row.get(7)?;
    let conf_s: String = row.get(9)?;
    let vlan_opt: Option<i64> = row.get(13)?;
    let speed_opt: Option<i64> = row.get(14)?;
    Ok(LinkRecord {
        link_id: row.get(0)?,
        layer: parse_topology_layer(&layer_s)?,
        src_device_id: row.get(2)?,
        dst_device_id: row.get(3)?,
        medium: row.get(4)?,
        status: parse_link_status(&status_s)?,
        rtt_ms: row.get(6)?,
        estimated: est_i != 0,
        cable_name: row.get(8)?,
        confidence: parse_confidence(&conf_s)?,
        source: row.get(10)?,
        src_port: row.get(11)?,
        dst_port: row.get(12)?,
        vlan_id: vlan_opt.and_then(|v| u16::try_from(v).ok()),
        speed_bps: speed_opt.and_then(|v| u64::try_from(v).ok()),
    })
}

fn insert_l2_discovery_conn(conn: &Connection, ev: &L2DiscoveryEvent) -> Result<(), CoreError> {
    conn.execute(
        "INSERT INTO l2_discoveries (
            event_id, session_id, packet_id, interface_name, protocol,
            src_mac, chassis_id, system_name, system_description,
            port_id, port_description, management_ip, native_vlan,
            capabilities_json, observed_at_ns, confidence
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        ON CONFLICT(event_id) DO NOTHING",
        params![
            ev.event_id,
            ev.session_id,
            ev.packet_id,
            ev.interface_name,
            l2_proto_to_str(ev.protocol),
            ev.src_mac,
            ev.chassis_id,
            ev.system_name,
            ev.system_description,
            ev.port_id,
            ev.port_description,
            ev.management_ip,
            ev.native_vlan.map(i64::from),
            serde_json::to_string(&ev.capabilities)?,
            ev.observed_at_ns,
            confidence_to_str(ev.confidence),
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn row_to_l2_discovery(row: &Row<'_>) -> rusqlite::Result<L2DiscoveryEvent> {
    let proto_s: String = row.get(4)?;
    let vlan_opt: Option<i64> = row.get(12)?;
    let cap_json: String = row.get(13)?;
    let conf_s: String = row.get(15)?;
    Ok(L2DiscoveryEvent {
        event_id: row.get(0)?,
        session_id: row.get(1)?,
        packet_id: row.get(2)?,
        interface_name: row.get(3)?,
        protocol: parse_l2_proto(&proto_s)?,
        src_mac: row.get(5)?,
        chassis_id: row.get(6)?,
        system_name: row.get(7)?,
        system_description: row.get(8)?,
        port_id: row.get(9)?,
        port_description: row.get(10)?,
        management_ip: row.get(11)?,
        native_vlan: vlan_opt.and_then(|v| u16::try_from(v).ok()),
        capabilities: serde_json::from_str(&cap_json).map_err(from_sql_other)?,
        observed_at_ns: row.get(14)?,
        confidence: parse_confidence(&conf_s)?,
    })
}

fn row_to_snmp_target(row: &Row<'_>) -> rusqlite::Result<SnmpTargetConfig> {
    let port_i: i64 = row.get(2)?;
    let enabled_i: i64 = row.get(5)?;
    let timeout_i: i64 = row.get(6)?;
    Ok(SnmpTargetConfig {
        target_id: row.get(0)?,
        host: row.get(1)?,
        port: u16::try_from(port_i).unwrap_or(161),
        community: row.get(3)?,
        label: row.get(4)?,
        enabled: enabled_i != 0,
        timeout_ms: u32::try_from(timeout_i).unwrap_or(1500),
        last_polled_ns: row.get(7)?,
        last_status: row.get(8)?,
    })
}

fn row_to_device_interface(row: &Row<'_>) -> rusqlite::Result<DeviceInterface> {
    let idx_i: i64 = row.get(2)?;
    let speed_opt: Option<i64> = row.get(6)?;
    let in_oct_opt: Option<i64> = row.get(9)?;
    let out_oct_opt: Option<i64> = row.get(10)?;
    let in_err_opt: Option<i64> = row.get(11)?;
    let out_err_opt: Option<i64> = row.get(12)?;
    let vlan_opt: Option<i64> = row.get(13)?;
    let conf_s: String = row.get(16)?;
    Ok(DeviceInterface {
        interface_key: row.get(0)?,
        device_id: row.get(1)?,
        if_index: u32::try_from(idx_i).unwrap_or(0),
        name: row.get(3)?,
        description: row.get(4)?,
        mac_address: row.get(5)?,
        speed_bps: speed_opt.and_then(|v| u64::try_from(v).ok()),
        admin_status: row.get(7)?,
        oper_status: row.get(8)?,
        in_octets: in_oct_opt.and_then(|v| u64::try_from(v).ok()),
        out_octets: out_oct_opt.and_then(|v| u64::try_from(v).ok()),
        in_errors: in_err_opt.and_then(|v| u64::try_from(v).ok()),
        out_errors: out_err_opt.and_then(|v| u64::try_from(v).ok()),
        vlan_id: vlan_opt.and_then(|v| u16::try_from(v).ok()),
        duplex: row.get(14)?,
        source: row.get(15)?,
        confidence: parse_confidence(&conf_s)?,
        observed_at_ns: row.get(17)?,
    })
}

fn row_to_inventory_asset(row: &Row<'_>) -> rusqlite::Result<InventoryAsset> {
    let dtype_opt: Option<String> = row.get(4)?;
    let device_type = match dtype_opt {
        Some(s) => Some(parse_device_type(&s)?),
        None => None,
    };
    Ok(InventoryAsset {
        asset_id: row.get(0)?,
        hostname: row.get(1)?,
        ip_address: row.get(2)?,
        mac_address: row.get(3)?,
        device_type,
        vendor: row.get(5)?,
        model: row.get(6)?,
        serial_number: row.get(7)?,
        site: row.get(8)?,
        rack: row.get(9)?,
        owner: row.get(10)?,
        notes: row.get(11)?,
        imported_at_ns: row.get(12)?,
    })
}

fn l2_proto_to_str(p: L2DiscoveryProtocol) -> &'static str {
    match p {
        L2DiscoveryProtocol::Lldp => "lldp",
        L2DiscoveryProtocol::Cdp => "cdp",
    }
}

fn parse_l2_proto(s: &str) -> rusqlite::Result<L2DiscoveryProtocol> {
    match s {
        "lldp" => Ok(L2DiscoveryProtocol::Lldp),
        "cdp" => Ok(L2DiscoveryProtocol::Cdp),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown l2_protocol: {s}"),
        ))),
    }
}

fn device_type_to_str(dt: DeviceType) -> &'static str {
    match dt {
        DeviceType::LocalHost => "local_host",
        DeviceType::Adapter => "adapter",
        DeviceType::Switch => "switch",
        DeviceType::AccessPoint => "access_point",
        DeviceType::Firewall => "firewall",
        DeviceType::Router => "router",
        DeviceType::Gateway => "gateway",
        DeviceType::LanNeighbor => "lan_neighbor",
        DeviceType::TransitHop => "transit_hop",
        DeviceType::InternetExchange => "internet_exchange",
        DeviceType::CdnEdge => "cdn_edge",
        DeviceType::CloudServer => "cloud_server",
        DeviceType::Unknown => "unknown",
    }
}

fn parse_device_type(s: &str) -> rusqlite::Result<DeviceType> {
    match s {
        "local_host" => Ok(DeviceType::LocalHost),
        "adapter" => Ok(DeviceType::Adapter),
        "switch" => Ok(DeviceType::Switch),
        "access_point" => Ok(DeviceType::AccessPoint),
        "firewall" => Ok(DeviceType::Firewall),
        "router" => Ok(DeviceType::Router),
        "gateway" => Ok(DeviceType::Gateway),
        "lan_neighbor" => Ok(DeviceType::LanNeighbor),
        "transit_hop" => Ok(DeviceType::TransitHop),
        "internet_exchange" => Ok(DeviceType::InternetExchange),
        "cdn_edge" => Ok(DeviceType::CdnEdge),
        "cloud_server" => Ok(DeviceType::CloudServer),
        "unknown" => Ok(DeviceType::Unknown),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown device_type: {s}"),
        ))),
    }
}

fn topology_layer_to_str(layer: TopologyLayer) -> &'static str {
    match layer {
        TopologyLayer::Physical => "physical",
        TopologyLayer::Network => "network",
        TopologyLayer::Service => "service",
    }
}

fn parse_topology_layer(s: &str) -> rusqlite::Result<TopologyLayer> {
    match s {
        "physical" => Ok(TopologyLayer::Physical),
        "network" => Ok(TopologyLayer::Network),
        "service" => Ok(TopologyLayer::Service),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown topology_layer: {s}"),
        ))),
    }
}

fn link_status_to_str(status: LinkStatus) -> &'static str {
    match status {
        LinkStatus::Up => "up",
        LinkStatus::Down => "down",
        LinkStatus::Unknown => "unknown",
    }
}

fn parse_link_status(s: &str) -> rusqlite::Result<LinkStatus> {
    match s {
        "up" => Ok(LinkStatus::Up),
        "down" => Ok(LinkStatus::Down),
        "unknown" => Ok(LinkStatus::Unknown),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown link_status: {s}"),
        ))),
    }
}

fn probe_protocol_to_str(proto: ProbeProtocol) -> &'static str {
    match proto {
        ProbeProtocol::Icmp => "icmp",
        ProbeProtocol::RipeAtlas => "ripe_atlas",
    }
}

fn parse_probe_protocol(s: &str) -> rusqlite::Result<ProbeProtocol> {
    match s {
        "icmp" => Ok(ProbeProtocol::Icmp),
        "ripe_atlas" => Ok(ProbeProtocol::RipeAtlas),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown probe_protocol: {s}"),
        ))),
    }
}

fn confidence_to_str(conf: Confidence) -> &'static str {
    match conf {
        Confidence::Exact => "exact",
        Confidence::Verified => "verified",
        Confidence::Estimated => "estimated",
        Confidence::Unknown => "unknown",
    }
}

fn parse_confidence(s: &str) -> rusqlite::Result<Confidence> {
    match s {
        "exact" => Ok(Confidence::Exact),
        "verified" => Ok(Confidence::Verified),
        "estimated" => Ok(Confidence::Estimated),
        "unknown" => Ok(Confidence::Unknown),
        _ => Err(from_sql_other(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unknown confidence: {s}"),
        ))),
    }
}

fn from_sql_other<E: std::error::Error + Send + Sync + 'static>(err: E) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(err),
    )
}

fn row_i64_to_u64(v: i64) -> rusqlite::Result<u64> {
    u64::try_from(v).map_err(|_| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Integer,
            Box::new(rusqlite::types::FromSqlError::OutOfRange(v)),
        )
    })
}

fn u64_to_i64(v: u64) -> Result<i64, CoreError> {
    i64::try_from(v).map_err(|_| {
        CoreError::InvalidConfig(format!("value {v} exceeds SQLite signed 64-bit limit"))
    })
}

fn i64_to_u64(v: i64) -> Result<u64, CoreError> {
    u64::try_from(v)
        .map_err(|_| CoreError::Database(format!("negative integer {v} in unsigned SQLite column")))
}

fn db_err(err: rusqlite::Error) -> CoreError {
    CoreError::Database(err.to_string())
}

pub(crate) fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::dissect_frame;
    use crate::model::{LinkType, SocketSnapshot};
    use crate::FlowCorrelator;
    use etherparse::PacketBuilder;

    #[test]
    fn wal_mode_is_enabled_and_settings_round_trip() {
        let dir = std::env::temp_dir().join(format!("netpath_wal_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test.db");

        let store = SqliteStore::open(&db_path).unwrap();
        {
            let conn = store.lock_conn().unwrap();
            let mode: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_ascii_lowercase(), "wal");
            let fk: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .unwrap();
            assert_eq!(fk, 1);
        }

        assert_eq!(store.get_settings().unwrap(), AppSettings::default());
        let custom = AppSettings {
            privacy_mode: PrivacyMode::FullPayload,
            pcap_segment_max_bytes: 1024,
            pcap_max_segments: 4,
            max_packet_rows: 100,
            in_ram_snaplen: 4096,
            record_socket_history: true,
            global_bpf_filter: Some("tcp port 443".to_string()),
            selected_adapters: vec![],
            tshark_path_override: None,
            ..AppSettings::default()
        };
        store.save_settings(&custom).unwrap();
        assert_eq!(store.get_settings().unwrap(), custom);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn get_packet_by_id_and_dashboard_snapshot_work_and_reset_preserves_audit_and_settings() {
        let store = SqliteStore::open_in_memory().unwrap();
        let custom = AppSettings {
            max_packet_rows: 500,
            ..Default::default()
        };
        store.save_settings(&custom).unwrap();

        let session_id = Uuid::new_v4().to_string();
        let session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::LiveNpcap,
            adapters: vec![AdapterCaptureStats {
                adapter_id: "wifi".to_string(),
                adapter_name: "Wi-Fi".to_string(),
                link_type: LinkType::Ethernet,
                bpf_filter: None,
                packets_received: 2,
                packets_dropped: 0,
                if_dropped: 0,
                channel_dropped: 0,
                bytes_received: 200,
                last_error: None,
            }],
            privacy_mode: PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000_000,
            ended_at_ns: Some(2_000_000),
        };
        store.upsert_session(&session).unwrap();

        let mut correlator = FlowCorrelator::new(session_id.clone(), PrivacyMode::MetadataFirst);
        let builder = PacketBuilder::ethernet2([0xaa; 6], [0xbb; 6])
            .ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
            .tcp(50000, 443, 1, 65535)
            .syn();
        let mut raw = Vec::with_capacity(builder.size(0));
        builder.write(&mut raw, &[]).unwrap();

        let frame = dissect_frame(
            LinkType::Ethernet,
            &raw,
            &["10.0.0.2".parse().unwrap()],
            &[],
        );
        let out = correlator.ingest_packet(
            "Wi-Fi",
            1_000_000,
            raw.len() as u32,
            raw.len() as u32,
            &frame,
            "seg_000001.pcapng",
            1,
            raw.len() as u32,
            "npcap",
        );
        let pid = out.packet.packet_id.clone();

        let proc_rec = ProcessRecord {
            record_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            pid: 4242,
            parent_pid: Some(100),
            exe_path: Some(r"C:\Windows\System32\curl.exe".to_string()),
            name: Some("curl.exe".to_string()),
            username: None,
            first_seen_ns: 1_000_000,
            last_seen_ns: 1_000_000,
            source: "iphelper".to_string(),
            confidence: Confidence::Exact,
        };
        store.flush_batch(&[out], &[proc_rec]).unwrap();

        let fetched = store.get_packet_by_id(&pid).unwrap().unwrap();
        assert_eq!(fetched.packet_id, pid);

        let snap = store.get_dashboard_snapshot(Some(&session_id)).unwrap();
        assert_eq!(snap.total_flows, 1);
        assert_eq!(snap.total_packets, 1);
        assert_eq!(snap.evicted_packets, 0);
        assert_eq!(snap.throughput_series.len(), 1);
        assert_eq!(snap.top_remotes.len(), 1);

        store
            .append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: 3_000_000,
                os_user: "Lab".to_string(),
                action: "manual_check".to_string(),
                details_json: serde_json::json!({}),
            })
            .unwrap();

        store.reset_session_data().unwrap();
        assert!(store.list_sessions().unwrap().is_empty());
        assert!(store
            .list_flows(None, &FlowFilter::default())
            .unwrap()
            .is_empty());
        assert!(store
            .list_packets(None, &PacketFilter::default())
            .unwrap()
            .is_empty());
        assert_eq!(store.get_settings().unwrap().max_packet_rows, 500);
        assert_eq!(store.list_audit_logs(None).unwrap().len(), 1);
    }

    #[test]
    fn filters_process_lineage_and_top_processes_snapshot_work() {
        let store = SqliteStore::open_in_memory().unwrap();
        let session_id = Uuid::new_v4().to_string();
        let session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::LiveNpcap,
            adapters: vec![],
            privacy_mode: PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000,
            ended_at_ns: Some(2_000),
        };
        store.upsert_session(&session).unwrap();

        let parent_proc = ProcessRecord {
            record_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            pid: 1000,
            parent_pid: Some(4),
            exe_path: Some(r"C:\Windows\explorer.exe".to_string()),
            name: Some("explorer.exe".to_string()),
            username: Some("Lab".to_string()),
            first_seen_ns: 900,
            last_seen_ns: 1_000,
            source: "iphelper".to_string(),
            confidence: Confidence::Verified,
        };
        let child_proc = ProcessRecord {
            record_id: Uuid::new_v4().to_string(),
            session_id: session_id.clone(),
            pid: 4242,
            parent_pid: Some(1000),
            exe_path: Some(r"C:\Windows\System32\curl.exe".to_string()),
            name: Some("curl.exe".to_string()),
            username: Some("Lab".to_string()),
            first_seen_ns: 1_000,
            last_seen_ns: 2_000,
            source: "iphelper".to_string(),
            confidence: Confidence::Exact,
        };

        let mut correlator = FlowCorrelator::new(session_id.clone(), PrivacyMode::MetadataFirst);
        correlator.update_sockets(
            &[SocketSnapshot {
                protocol: "TCP".to_string(),
                local_ip: "10.0.0.2".to_string(),
                local_port: 51000,
                remote_ip: Some("1.1.1.1".to_string()),
                remote_port: Some(443),
                state: Some("ESTABLISHED".to_string()),
                pid: Some(4242),
                process_name: Some("curl.exe".to_string()),
                exe_path: Some(r"C:\Windows\System32\curl.exe".to_string()),
                observed_at_ns: 1_000,
                source: "iphelper".to_string(),
                confidence: Confidence::Exact,
            }],
            &[parent_proc.clone(), child_proc.clone()],
        );

        let builder = PacketBuilder::ethernet2([0xaa; 6], [0xbb; 6])
            .ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
            .tcp(51000, 443, 1, 65535)
            .syn();
        let mut raw = Vec::with_capacity(builder.size(0));
        builder.write(&mut raw, &[]).unwrap();
        let frame = dissect_frame(
            LinkType::Ethernet,
            &raw,
            &["10.0.0.2".parse().unwrap()],
            &[],
        );
        let out = correlator.ingest_packet(
            "Wi-Fi",
            1_500,
            raw.len() as u32,
            raw.len() as u32,
            &frame,
            "seg_000001.pcapng",
            1,
            raw.len() as u32,
            "npcap",
        );
        let flow_id = out.flow.as_ref().unwrap().flow_id.clone();
        store.flush_batch(&[out], &[parent_proc, child_proc]).unwrap();

        let filtered_flows = store
            .list_flows(
                Some(&session_id),
                &FlowFilter {
                    interface_name: Some("Wi-Fi".to_string()),
                    protocol: Some("tcp".to_string()),
                    ip: Some("1.1.1.1".to_string()),
                    port: Some(443),
                    process_id: Some(4242),
                    search: Some("curl".to_string()),
                    limit: Some(10),
                    offset: Some(0),
                },
            )
            .unwrap();
        assert_eq!(filtered_flows.len(), 1);
        assert_eq!(filtered_flows[0].flow_id, flow_id);

        let filtered_pkts = store
            .list_packets(
                Some(&session_id),
                &PacketFilter {
                    flow_id: Some(flow_id.clone()),
                    protocol: Some("tcp".to_string()),
                    port: Some(443),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(filtered_pkts.len(), 1);

        let ev = store.get_flow_evidence(&flow_id).unwrap().unwrap();
        assert_eq!(ev.process.as_ref().map(|p| p.pid), Some(4242));
        assert_eq!(
            ev.parent_process.as_ref().and_then(|p| p.name.as_deref()),
            Some("explorer.exe")
        );

        let snap = store.get_dashboard_snapshot(Some(&session_id)).unwrap();
        assert_eq!(snap.top_processes.len(), 1);
        assert_eq!(snap.top_processes[0].process_id, Some(4242));
        assert_eq!(
            snap.top_processes[0].process_name.as_deref(),
            Some("curl.exe")
        );

        assert!(matches!(
            store.enforce_packet_row_cap(0),
            Err(CoreError::InvalidConfig(_))
        ));
    }

    #[test]
    fn throughput_series_buckets_ingress_egress_and_other_accurately() {
        let store = SqliteStore::open_in_memory().unwrap();
        let session_id = Uuid::new_v4().to_string();
        let session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::LiveNpcap,
            adapters: vec![],
            privacy_mode: PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000_000_000,
            ended_at_ns: Some(2_000_000_000),
        };
        store.upsert_session(&session).unwrap();

        let empty_snap = store.get_dashboard_snapshot(Some(&session_id)).unwrap();
        assert!(empty_snap.throughput_series.is_empty());

        let mk_packet = |idx: u32, ts_ns: i64, dir: Direction, orig_len: u32| CorrelatedOutput {
            packet: PacketRecord {
                packet_id: format!("pkt-{idx}"),
                session_id: session_id.clone(),
                flow_id: None,
                pcap_file: "seg_000001.pcapng".to_string(),
                pcap_packet_index: idx,
                raw_evicted: false,
                timestamp_ns: ts_ns,
                interface_name: "Wi-Fi".to_string(),
                direction: dir,
                src_mac: None,
                dst_mac: None,
                src_ip: None,
                dst_ip: None,
                src_port: None,
                dst_port: None,
                l4_protocol: "TCP".to_string(),
                app_protocol: None,
                orig_len,
                captured_in_ram_len: orig_len,
                stored_len: orig_len,
                tcp_flags: None,
                seq_num: None,
                ack_num: None,
                payload_sha256: None,
                summary: "pkt".to_string(),
                source: "npcap".to_string(),
                confidence: Confidence::Unknown,
            },
            flow: None,
            dns_event: None,
            tls_session: None,
            http_request: None,
            l2_discovery: None,
        };

        let batch = vec![
            mk_packet(1, 1_000_000_000, Direction::Ingress, 100),
            mk_packet(2, 1_000_000_000, Direction::Egress, 250),
            mk_packet(3, 1_000_000_000, Direction::Loopback, 40),
            mk_packet(4, 1_000_000_000, Direction::Unknown, 60),
            mk_packet(5, 61_000_000_000, Direction::Ingress, 500),
        ];
        store.flush_batch(&batch, &[]).unwrap();

        let snap = store.get_dashboard_snapshot(Some(&session_id)).unwrap();
        assert_eq!(snap.total_packets, 5);
        assert_eq!(snap.total_bytes, 950);
        assert_eq!(snap.throughput_series.len(), 2);

        let b0 = &snap.throughput_series[0];
        assert_eq!(b0.bucket_start_ns, 1_000_000_000);
        assert_eq!(b0.bucket_end_ns, 2_000_000_000);
        assert_eq!(b0.ingress_bytes, 100);
        assert_eq!(b0.egress_bytes, 250);
        assert_eq!(b0.other_bytes, 100);
        assert_eq!(b0.packet_count, 4);

        let b1 = &snap.throughput_series[1];
        assert_eq!(b1.bucket_start_ns, 61_000_000_000);
        assert_eq!(b1.bucket_end_ns, 62_000_000_000);
        assert_eq!(b1.ingress_bytes, 500);
        assert_eq!(b1.egress_bytes, 0);
        assert_eq!(b1.other_bytes, 0);
        assert_eq!(b1.packet_count, 1);
    }

    #[test]
    fn dashboard_snapshot_is_consistent_under_concurrent_writes_and_reset() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let store = SqliteStore::open_in_memory().unwrap();
        let writer = store.clone();
        let reader = store.clone();
        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);

        let reader_handle = std::thread::spawn(move || {
            while !done_reader.load(Ordering::Acquire) {
                let snap = reader.get_dashboard_snapshot(None).unwrap();
                if snap.session.is_some() {
                    assert_eq!(snap.total_packets, 2);
                    assert_eq!(snap.total_bytes, 128);
                    let bucket_packets: u64 =
                        snap.throughput_series.iter().map(|b| b.packet_count).sum();
                    assert_eq!(bucket_packets, 2);
                } else {
                    assert_eq!(snap.total_packets, 0);
                }
                std::thread::yield_now();
            }
        });

        for iter in 0..40i64 {
            let session_id = Uuid::new_v4().to_string();
            let session = CaptureSession {
                session_id: session_id.clone(),
                mode: CaptureMode::LiveNpcap,
                adapters: vec![],
                privacy_mode: PrivacyMode::MetadataFirst,
                source_file_path: None,
                source_file_sha256: None,
                source_file_len: None,
                started_at_ns: 1_000 + iter,
                ended_at_ns: Some(2_000 + iter),
            };
            let mk = |idx: u32| CorrelatedOutput {
                packet: PacketRecord {
                    packet_id: Uuid::new_v4().to_string(),
                    session_id: session_id.clone(),
                    flow_id: None,
                    pcap_file: "seg_000001.pcapng".to_string(),
                    pcap_packet_index: idx,
                    raw_evicted: false,
                    timestamp_ns: 1_000 + i64::from(idx),
                    interface_name: "Wi-Fi".to_string(),
                    direction: Direction::Ingress,
                    src_mac: None,
                    dst_mac: None,
                    src_ip: None,
                    dst_ip: None,
                    src_port: None,
                    dst_port: None,
                    l4_protocol: "TCP".to_string(),
                    app_protocol: None,
                    orig_len: 64,
                    captured_in_ram_len: 64,
                    stored_len: 54,
                    tcp_flags: None,
                    seq_num: None,
                    ack_num: None,
                    payload_sha256: None,
                    summary: "pkt".to_string(),
                    source: "npcap".to_string(),
                    confidence: Confidence::Unknown,
                },
                flow: None,
                dns_event: None,
                tls_session: None,
                http_request: None,
                l2_discovery: None,
            };
            let batch = [mk(1), mk(2)];
            writer
                .with_write_tx(|tx| {
                    tx.upsert_session(&session)?;
                    tx.flush_batch(&batch, &[])?;
                    Ok(())
                })
                .unwrap();
            writer.reset_session_data().unwrap();
        }

        done.store(true, Ordering::Release);
        reader_handle.join().unwrap();
    }

    #[test]
    fn separate_wal_connections_see_consistent_snapshot_and_flow_evidence() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("netpath_wal_iso_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("wal_iso.db");

        let writer = SqliteStore::open(&db_path).unwrap();
        let reader = SqliteStore::open(&db_path).unwrap();

        let session_id = Uuid::new_v4().to_string();
        let session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::LiveNpcap,
            adapters: vec![],
            privacy_mode: PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000,
            ended_at_ns: Some(2_000),
        };
        let flow_id = Uuid::new_v4().to_string();

        let make_output = |seq: u64| {
            let mut flow = FlowRecord::new_unattributed(
                &session_id,
                "Wi-Fi",
                "TCP",
                "10.0.0.2",
                "1.1.1.1",
                50000,
                443,
                1_000,
            );
            flow.flow_id = flow_id.clone();
            flow.end_ns = 1_000 + (seq as i64);
            flow.bytes_tx = seq * 100;
            flow.packet_count = seq;

            CorrelatedOutput {
                packet: PacketRecord {
                    packet_id: Uuid::new_v4().to_string(),
                    session_id: session_id.clone(),
                    flow_id: Some(flow_id.clone()),
                    pcap_file: "seg_000001.pcapng".to_string(),
                    pcap_packet_index: seq as u32,
                    raw_evicted: false,
                    timestamp_ns: 1_000 + (seq as i64),
                    interface_name: "Wi-Fi".to_string(),
                    direction: Direction::Egress,
                    src_mac: None,
                    dst_mac: None,
                    src_ip: Some("10.0.0.2".to_string()),
                    dst_ip: Some("1.1.1.1".to_string()),
                    src_port: Some(50000),
                    dst_port: Some(443),
                    l4_protocol: "TCP".to_string(),
                    app_protocol: None,
                    orig_len: 100,
                    captured_in_ram_len: 100,
                    stored_len: 54,
                    tcp_flags: None,
                    seq_num: None,
                    ack_num: None,
                    payload_sha256: None,
                    summary: "pkt".to_string(),
                    source: "npcap".to_string(),
                    confidence: Confidence::Unknown,
                },
                flow: Some(flow),
                dns_event: None,
                tls_session: None,
                http_request: None,
                l2_discovery: None,
            }
        };

        writer
            .with_write_tx(|tx| {
                tx.upsert_session(&session)?;
                tx.flush_batch(&[make_output(1)], &[])?;
                Ok(())
            })
            .unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let done_reader = Arc::clone(&done);
        let reader_sid = session_id.clone();
        let reader_fid = flow_id.clone();

        let reader_handle = std::thread::spawn(move || {
            while !done_reader.load(Ordering::Acquire) {
                let snap = reader.get_dashboard_snapshot(Some(&reader_sid)).unwrap();
                let bucket_pkts: u64 = snap.throughput_series.iter().map(|b| b.packet_count).sum();
                assert_eq!(
                    snap.total_packets, bucket_pkts,
                    "torn dashboard snapshot across WAL commits: total_packets={} vs bucket_pkts={}",
                    snap.total_packets, bucket_pkts
                );
                assert_eq!(
                    snap.total_bytes,
                    snap.total_packets * 100,
                    "torn flow_bytes vs total_packets in dashboard snapshot"
                );

                if let Some(ev) = reader.get_flow_evidence(&reader_fid).unwrap() {
                    assert_eq!(
                        ev.flow.packet_count, ev.packet_count_stored,
                        "torn flow evidence across WAL commits: flow.packet_count={} vs stored={}",
                        ev.flow.packet_count, ev.packet_count_stored
                    );
                }
                std::thread::yield_now();
            }
        });

        for seq in 2..=120u64 {
            let out = make_output(seq);
            writer
                .with_write_tx(|tx| {
                    tx.flush_batch(&[out], &[])?;
                    Ok(())
                })
                .unwrap();
        }

        done.store(true, Ordering::Release);
        reader_handle.join().unwrap();
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_v2_migration_preserves_stage1_data_and_round_trips_stage2_records() {
        let dir = std::env::temp_dir().join(format!("netpath_v2_mig_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("stage1.db");

        // Create a Stage 1 database at user_version = 1 with persisted session + flow rows.
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "PRAGMA foreign_keys=ON;
                 CREATE TABLE capture_sessions (
                     session_id TEXT PRIMARY KEY,
                     mode TEXT NOT NULL,
                     adapters_json TEXT NOT NULL,
                     privacy_mode TEXT NOT NULL,
                     source_file_path TEXT,
                     source_file_sha256 TEXT,
                     source_file_len INTEGER,
                     started_at_ns INTEGER NOT NULL,
                     ended_at_ns INTEGER
                 );
                 CREATE TABLE flows (
                     flow_id TEXT PRIMARY KEY,
                     session_id TEXT NOT NULL REFERENCES capture_sessions(session_id) ON DELETE CASCADE,
                     interface_name TEXT NOT NULL,
                     protocol TEXT NOT NULL,
                     src_ip TEXT NOT NULL,
                     dst_ip TEXT NOT NULL,
                     src_port INTEGER NOT NULL,
                     dst_port INTEGER NOT NULL,
                     start_ns INTEGER NOT NULL,
                     end_ns INTEGER NOT NULL,
                     bytes_tx INTEGER NOT NULL,
                     bytes_rx INTEGER NOT NULL,
                     packet_count INTEGER NOT NULL,
                     retransmits INTEGER NOT NULL,
                     handshake_rtt_ms REAL,
                     tcp_state TEXT,
                     process_id INTEGER,
                     process_name TEXT,
                     attribution_source TEXT,
                     attribution_confidence TEXT NOT NULL,
                     dns_event_id TEXT,
                     dns_confidence TEXT,
                     tls_sni TEXT
                 );
                 INSERT INTO capture_sessions (
                     session_id, mode, adapters_json, privacy_mode,
                     source_file_path, source_file_sha256, source_file_len,
                     started_at_ns, ended_at_ns
                 ) VALUES ('s1', 'pcap_import', '[]', 'metadata_first', NULL, NULL, NULL, 100, 200);
                 INSERT INTO flows (
                     flow_id, session_id, interface_name, protocol,
                     src_ip, dst_ip, src_port, dst_port,
                     start_ns, end_ns, bytes_tx, bytes_rx, packet_count, retransmits,
                     handshake_rtt_ms, tcp_state, process_id, process_name,
                     attribution_source, attribution_confidence, dns_event_id, dns_confidence, tls_sni
                 ) VALUES ('f1', 's1', 'Wi-Fi', 'TCP', '10.0.0.2', '1.1.1.1', 50000, 443, 100, 200, 10, 20, 2, 0, NULL, NULL, NULL, NULL, NULL, 'unknown', NULL, NULL, NULL);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db_path).unwrap();
        {
            let conn = store.lock_conn().unwrap();
            let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert!(ver >= 2);
        }

        // Stage 1 records must survive migration intact.
        assert!(store.get_session("s1").unwrap().is_some());
        assert_eq!(
            store.list_flows(Some("s1"), &FlowFilter::default()).unwrap().len(),
            1
        );

        let geo_no_coords = GeoRecord {
            ip: "1.1.1.1".to_string(),
            lat: None,
            lon: None,
            accuracy_radius_km: None,
            country: Some("AU".to_string()),
            city: None,
            asn: Some(13335),
            as_org: Some("Cloudflare".to_string()),
            cdn_provider: Some("Cloudflare".to_string()),
            ixp_name: None,
            is_anycast_or_cdn: true,
            is_private_or_reserved: false,
            source: "offline_cdn_catalog".to_string(),
            confidence: Confidence::Estimated,
            observed_at_ns: 300,
        };
        store.upsert_geo_record(&geo_no_coords).unwrap();
        let fetched_geo = store.get_geo_record("1.1.1.1").unwrap().unwrap();
        assert_eq!(fetched_geo.lat, None);
        assert_eq!(fetched_geo.lon, None);

        let mut unknown = RouteHop::unknown_hop("t1", 1);
        unknown.probes_sent = 3;
        let trace = RouteTrace {
            trace_id: "t1".to_string(),
            session_id: Some("s1".to_string()),
            flow_id: Some("f1".to_string()),
            target_ip: "1.1.1.1".to_string(),
            target_host: Some("one.one.one.one".to_string()),
            probe_protocol: ProbeProtocol::Icmp,
            tcp_reachable: Some(true),
            tcp_probe_port: Some(443),
            tcp_connect_ms: Some(11.5),
            max_hops: 30,
            reached_target: true,
            asymmetric_divergence: true,
            divergence_note: Some("External probe differs".to_string()),
            started_at_ns: 1000,
            ended_at_ns: 2000,
            source: "windows_icmp".to_string(),
            hops: vec![
                unknown,
                RouteHop {
                    hop_id: "h2".to_string(),
                    trace_id: "t1".to_string(),
                    ttl: 2,
                    hop_ip: Some("1.1.1.1".to_string()),
                    rdns_hostname: Some("one.one.one.one".to_string()),
                    rtt_min_ms: Some(9.0),
                    rtt_avg_ms: Some(10.0),
                    rtt_max_ms: Some(11.0),
                    probes_sent: 3,
                    probes_received: 3,
                    is_unknown_hop: false,
                    asn: Some(13335),
                    as_org: Some("Cloudflare".to_string()),
                    geo: Some(geo_no_coords),
                    estimated_cable: Some("INDIGO-West (Estimated Cable Path)".to_string()),
                    ixp_name: None,
                    confidence: Confidence::Verified,
                },
            ],
        };
        store.save_route_trace(&trace).unwrap();
        let loaded_trace = store.get_route_trace("t1").unwrap().unwrap();
        assert_eq!(loaded_trace.hops.len(), 2);
        assert!(loaded_trace.hops[0].is_unknown_hop);
        assert_eq!(loaded_trace.hops[0].hop_ip, None);
        assert!(loaded_trace.asymmetric_divergence);
        assert_eq!(store.list_route_traces(None).unwrap().len(), 1);

        let conflict = ArpConflict {
            conflict_id: "c1".to_string(),
            interface_luid: 42,
            interface_alias: "Wi-Fi".to_string(),
            ip_address: "192.168.1.1".to_string(),
            previous_mac: "00:11:22:33:44:55".to_string(),
            observed_mac: "aa:bb:cc:dd:ee:ff".to_string(),
            detected_at_ns: 500,
            source: "iphelper_arp".to_string(),
            confidence: Confidence::Verified,
        };
        store.append_arp_conflict(&conflict).unwrap();
        assert_eq!(store.list_arp_conflicts(None).unwrap(), vec![conflict]);

        let dev = Device {
            device_id: "ip:1.1.1.1".to_string(),
            device_type: DeviceType::CdnEdge,
            name: Some("Cloudflare".to_string()),
            vendor: None,
            model: None,
            mac_addresses: vec![],
            ips: vec!["1.1.1.1".to_string()],
            rdns_hostname: Some("one.one.one.one".to_string()),
            asn: Some(13335),
            as_org: Some("Cloudflare".to_string()),
            country: Some("AU".to_string()),
            discovery_method: "windows_icmp".to_string(),
            confidence: Confidence::Verified,
            first_seen_ns: 1000,
            last_seen_ns: 2000,
            missing_notes: vec![],
            ..Default::default()
        };
        let link = LinkRecord {
            link_id: "l1".to_string(),
            layer: TopologyLayer::Network,
            src_device_id: "host:local".to_string(),
            dst_device_id: "ip:1.1.1.1".to_string(),
            medium: Some("ICMP".to_string()),
            status: LinkStatus::Up,
            rtt_ms: Some(10.0),
            estimated: true,
            cable_name: Some("INDIGO-West (Estimated Cable Path)".to_string()),
            confidence: Confidence::Estimated,
            source: "windows_icmp".to_string(),
            ..Default::default()
        };
        store
            .replace_topology_snapshot(std::slice::from_ref(&dev), std::slice::from_ref(&link))
            .unwrap();
        assert_eq!(store.list_devices().unwrap(), vec![dev]);
        assert_eq!(store.list_links().unwrap(), vec![link]);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_v3_migration_preserves_v2_data_and_persists_stage3_tables() {
        let dir = std::env::temp_dir().join(format!("netpath_v3_mig_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("stage2.db");

        // Create an authentic Stage 2 (user_version = 2) database by seeding all Stage 1+2 tables
        // without any Stage 3 columns/tables.
        {
            let store_init = SqliteStore::open(&db_path).unwrap();
            let conn = store_init.lock_conn().unwrap();
            conn.execute_batch(
                "DROP TABLE IF EXISTS l2_discoveries;
                 DROP TABLE IF EXISTS device_interfaces;
                 DROP TABLE IF EXISTS snmp_targets;
                 DROP TABLE IF EXISTS inventory_assets;
                 DROP TABLE IF EXISTS links;
                 DROP TABLE IF EXISTS devices;
                 CREATE TABLE devices (
                     device_id TEXT PRIMARY KEY, device_type TEXT NOT NULL, name TEXT, vendor TEXT, model TEXT,
                     mac_addresses_json TEXT NOT NULL, ips_json TEXT NOT NULL, rdns_hostname TEXT, asn INTEGER, as_org TEXT,
                     country TEXT, discovery_method TEXT NOT NULL, confidence TEXT NOT NULL, first_seen_ns INTEGER NOT NULL,
                     last_seen_ns INTEGER NOT NULL, missing_notes_json TEXT NOT NULL
                 );
                 CREATE TABLE links (
                     link_id TEXT PRIMARY KEY, layer TEXT NOT NULL, src_device_id TEXT NOT NULL, dst_device_id TEXT NOT NULL,
                     medium TEXT, status TEXT NOT NULL, rtt_ms REAL, estimated INTEGER NOT NULL DEFAULT 0, cable_name TEXT,
                     confidence TEXT NOT NULL, source TEXT NOT NULL
                 );
                 INSERT INTO capture_sessions VALUES ('s-v2', 'pcap_import', '[]', 'metadata_first', NULL, NULL, NULL, 10, 20);
                 INSERT INTO devices VALUES ('ip:192.168.1.1', 'gateway', 'gw', NULL, NULL, '[]', '[\"192.168.1.1\"]', NULL, NULL, NULL, NULL, 'iphelper_route', 'exact', 10, 20, '[]');
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db_path).unwrap();
        {
            let conn = store.lock_conn().unwrap();
            let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert!(ver >= 3);
        }

        // Stage 1/2 rows survive intact.
        assert!(store.get_session("s-v2").unwrap().is_some());
        assert_eq!(store.list_devices().unwrap().len(), 1);

        // Save SNMP target & poll result + CMDB inventory, verify persistence, then test reset_session_data boundary.
        let target = SnmpTargetConfig {
            target_id: "snmp-1".to_string(),
            host: "10.0.0.2".to_string(),
            port: 161,
            community: "private_ro".to_string(),
            label: Some("Core SW".to_string()),
            enabled: true,
            timeout_ms: 1000,
            last_polled_ns: None,
            last_status: None,
        };
        store.save_snmp_target(&target).unwrap();
        assert_eq!(store.list_snmp_targets().unwrap().len(), 1);

        let poll_res = SnmpPollResult {
            target_id: "snmp-1".to_string(),
            device: Device {
                device_id: "ip:10.0.0.2".to_string(),
                device_type: DeviceType::Switch,
                name: Some("core-sw-01".to_string()),
                ips: vec!["10.0.0.2".to_string()],
                mac_addresses: vec!["00:11:22:33:44:55".to_string()],
                firmware: Some("IOS XE 17.9".to_string()),
                uptime_seconds: Some(86400),
                discovery_method: "snmpv2c".to_string(),
                confidence: Confidence::Verified,
                first_seen_ns: 100,
                last_seen_ns: 200,
                ..Default::default()
            },
            interfaces: vec![DeviceInterface {
                interface_key: "ip:10.0.0.2:1".to_string(),
                device_id: "ip:10.0.0.2".to_string(),
                if_index: 1,
                name: "Gi1/0/1".to_string(),
                description: Some("Uplink".to_string()),
                mac_address: Some("00:11:22:33:44:55".to_string()),
                speed_bps: Some(1_000_000_000),
                admin_status: "up".to_string(),
                oper_status: "up".to_string(),
                in_octets: Some(100),
                out_octets: Some(200),
                in_errors: Some(0),
                out_errors: Some(0),
                vlan_id: Some(10),
                duplex: Some("full".to_string()),
                source: "snmpv2c".to_string(),
                confidence: Confidence::Verified,
                observed_at_ns: 200,
            }],
            lldp_neighbors: vec![L2DiscoveryEvent {
                event_id: "l2-ev-1".to_string(),
                session_id: "snmp:10.0.0.2".to_string(),
                packet_id: String::new(),
                interface_name: "10.0.0.2".to_string(),
                protocol: L2DiscoveryProtocol::Lldp,
                src_mac: "00:11:22:33:44:55".to_string(),
                chassis_id: Some("00:11:22:33:44:99".to_string()),
                system_name: Some("access-ap-01".to_string()),
                system_description: None,
                port_id: Some("eth0".to_string()),
                port_description: None,
                management_ip: Some("10.0.0.15".to_string()),
                native_vlan: Some(10),
                capabilities: vec!["WLAN Access Point".to_string()],
                observed_at_ns: 200,
                confidence: Confidence::Verified,
            }],
            polled_at_ns: 200,
        };
        store.record_snmp_poll_result(&poll_res).unwrap();
        assert_eq!(store.list_device_interfaces(Some("ip:10.0.0.2")).unwrap().len(), 1);
        assert_eq!(store.list_l2_discoveries(None).unwrap().len(), 1);
        assert_eq!(store.list_snmp_devices().unwrap().len(), 1);

        let asset = InventoryAsset {
            asset_id: "a-1".to_string(),
            hostname: Some("core-sw-01".to_string()),
            ip_address: Some("10.0.0.2".to_string()),
            mac_address: Some("00:11:22:33:44:55".to_string()),
            device_type: Some(DeviceType::Switch),
            vendor: Some("Cisco".to_string()),
            model: Some("C9300".to_string()),
            serial_number: Some("SN99".to_string()),
            site: Some("HQ".to_string()),
            rack: Some("R2".to_string()),
            owner: Some("Ops".to_string()),
            notes: None,
            imported_at_ns: 300,
        };
        store.replace_inventory_assets(std::slice::from_ref(&asset)).unwrap();
        assert_eq!(store.list_inventory_assets().unwrap(), vec![asset]);

        // Review Focus: reset_session_data clears l2_discoveries & device_interfaces while preserving snmp_targets & inventory_assets.
        store.reset_session_data().unwrap();
        assert!(store.list_l2_discoveries(None).unwrap().is_empty());
        assert!(store.list_device_interfaces(None).unwrap().is_empty());
        assert_eq!(store.list_snmp_targets().unwrap().len(), 1);
        assert_eq!(store.list_inventory_assets().unwrap().len(), 1);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_v4_migration_preserves_v3_data_and_persists_alerts_rules_baselines() {
        let dir = std::env::temp_dir().join(format!("netpath-v4-mig-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("netpath.db");

        {
            let store = SqliteStore::open(&db_path).unwrap();
            {
                let conn = store.lock_conn().unwrap();
                let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
                assert!(ver >= 4);
            }
            let rule = store
                .set_rule_enabled("nx-port-scan", false, 100)
                .unwrap();
            assert!(!rule.enabled);

            let alert = AlertRecord {
                alert_id: "al-v4-1".to_string(),
                session_id: Some("sess-1".to_string()),
                fingerprint: "fp-v4-1".to_string(),
                title: "Test Alert".to_string(),
                description: "Initial alert".to_string(),
                severity: AlertSeverity::High,
                status: AlertStatus::Open,
                source: AlertSource::NativeRule,
                rule_id: "nx-arp-mac-flip".to_string(),
                mitre: Some(MitreMapping {
                    tactic: "Credential Access".to_string(),
                    technique_id: "T1557.002".to_string(),
                    technique_name: "ARP Cache Poisoning".to_string(),
                }),
                confidence: Confidence::Verified,
                src_ip: Some("192.168.1.1".to_string()),
                dst_ip: None,
                dst_port: None,
                protocol: Some("ARP".to_string()),
                process_id: None,
                process_name: None,
                flow_ids: vec!["f-1".to_string()],
                packet_ids: vec![],
                dns_ids: vec![],
                conflict_ids: vec!["c-1".to_string()],
                evidence_summary: "ev".to_string(),
                analyst_note: None,
                observed_at_ns: 1_000,
                updated_at_ns: 1_000,
            };
            store.upsert_alerts(std::slice::from_ref(&alert)).unwrap();

            let triaged = store
                .update_alert_status("al-v4-1", AlertStatus::Benign, Some("Planned failover"), 2_000)
                .unwrap();
            assert_eq!(triaged.status, AlertStatus::Benign);
            assert_eq!(triaged.analyst_note.as_deref(), Some("Planned failover"));

            // Re-upserting the same fingerprint must preserve analyst status and note.
            let mut updated_alert = alert.clone();
            updated_alert.alert_id = "al-v4-new".to_string();
            updated_alert.observed_at_ns = 3_000;
            store.upsert_alerts(&[updated_alert]).unwrap();
            let listed = store.list_alerts(&AlertFilter::default()).unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].status, AlertStatus::Benign);
            assert_eq!(listed[0].analyst_note.as_deref(), Some("Planned failover"));
            assert_eq!(listed[0].observed_at_ns, 3_000);

            store
                .upsert_host_baselines(&[HostBaseline {
                    baseline_key: "10.0.0.5".to_string(),
                    host_ip: "10.0.0.5".to_string(),
                    flow_count: 4,
                    avg_bytes_tx: 512.0,
                    max_bytes_tx: 1024,
                    known_dst_ips: vec!["1.1.1.1".to_string()],
                    updated_at_ns: 4_000,
                }])
                .unwrap();
            assert_eq!(store.list_host_baselines().unwrap().len(), 1);

            // reset_session_data clears alerts & baselines while preserving rule overrides.
            store.reset_session_data().unwrap();
            assert!(store.list_alerts(&AlertFilter::default()).unwrap().is_empty());
            assert!(store.list_host_baselines().unwrap().is_empty());
            let rules = store.list_detection_rules().unwrap();
            assert!(!rules.iter().find(|r| r.rule_id == "nx-port-scan").unwrap().enabled);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_v5_migration_persists_anonymizer_lists_and_file_access_events() {
        let store = SqliteStore::open_in_memory().unwrap();
        {
            let conn = store.lock_conn().unwrap();
            let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert!(ver >= 5);
        }

        let entry = AnonymizerEntry {
            entry_key: "torexit:198.51.100.77".to_string(),
            ip_or_cidr: "198.51.100.77".to_string(),
            kind: AnonymizerKind::TorExit,
            label: Some("Tor Exit".to_string()),
            source: "tor_list.txt".to_string(),
            imported_at_ns: 100,
        };
        store.replace_anonymizer_entries(std::slice::from_ref(&entry)).unwrap();
        assert_eq!(store.list_anonymizer_entries().unwrap(), vec![entry.clone()]);

        let fe = FileAccessEvent {
            event_id: "fe-v5-1".to_string(),
            timestamp_ns: 500,
            pid: Some(4242),
            process_name: Some("curl.exe".to_string()),
            file_path: r"C:\Temp\export.zip".to_string(),
            action: "read".to_string(),
            size_bytes: Some(2048),
            sha256: Some("abc".to_string()),
            source: "csv".to_string(),
        };
        store.append_file_access_events(std::slice::from_ref(&fe)).unwrap();
        assert_eq!(store.list_file_access_events(None).unwrap(), vec![fe]);

        // reset_session_data wipes file_access_events while preserving anonymizer_lists.
        store.reset_session_data().unwrap();
        assert!(store.list_file_access_events(None).unwrap().is_empty());
        assert_eq!(store.list_anonymizer_entries().unwrap(), vec![entry]);
    }

    #[test]
    fn sqlite_v6_migration_persists_incidents_timeline_and_integrations() {
        let store = SqliteStore::open_in_memory().unwrap();
        {
            let conn = store.lock_conn().unwrap();
            let ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap();
            assert_eq!(ver, 6);
        }

        let inc = IncidentRecord {
            incident_id: "inc-v6-1".to_string(),
            title: "ISP Flap".to_string(),
            summary: "Packet loss".to_string(),
            severity: AlertSeverity::High,
            status: IncidentStatus::Investigating,
            target_ip: Some("198.51.100.1".to_string()),
            affected_device_ids: vec!["ip:198.51.100.1".to_string()],
            affected_flow_ids: vec!["f-1".to_string()],
            linked_alert_ids: vec![],
            commit_refs: vec![],
            external_refs: vec![],
            postmortem_note: Some("Fixed BGP filter".to_string()),
            blast_radius: None,
            created_at_ns: 100,
            updated_at_ns: 200,
            resolved_at_ns: None,
            timeline: vec![IncidentTimelineEvent {
                event_id: "ev-v6-1".to_string(),
                incident_id: "inc-v6-1".to_string(),
                timestamp_ns: 100,
                kind: IncidentEventKind::Detected,
                actor: "netpath".to_string(),
                message: "Outage detected".to_string(),
                reference_id: None,
            }],
        };
        store.upsert_incident(&inc).unwrap();
        assert_eq!(store.get_incident("inc-v6-1").unwrap().unwrap().timeline.len(), 1);

        let cfg = IntegrationConfig {
            integration_id: "int-1".to_string(),
            kind: IntegrationKind::Github,
            name: "GH".to_string(),
            base_url: None,
            project_or_repo: Some("org/repo".to_string()),
            token_or_webhook: "secret".to_string(),
            enabled: true,
            read_only: true,
            last_sync_ns: None,
            last_status: None,
        };
        store.save_integration(&cfg).unwrap();
        assert_eq!(store.list_integrations().unwrap().len(), 1);

        // reset_session_data wipes incidents & timeline while preserving integrations.
        store.reset_session_data().unwrap();
        assert!(store.list_incidents().unwrap().is_empty());
        assert_eq!(store.list_integrations().unwrap().len(), 1);
    }

    #[test]
    fn sqlite_health_check_and_optimize_succeed() {
        let dir = std::env::temp_dir().join(format!("netpath-health-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("netpath.db");
        let store = SqliteStore::open(&db_path).unwrap();

        let h1 = store.check_health().unwrap();
        assert!(h1.integrity_ok);
        assert_eq!(h1.schema_version, 6);
        assert!(h1.db_size_bytes > 0);

        let h2 = store.optimize_database().unwrap();
        assert!(h2.integrity_ok);
        assert_eq!(h2.schema_version, 6);

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
