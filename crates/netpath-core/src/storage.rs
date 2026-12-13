//! SQLite WAL-backed persistence store for sessions, flows, packets, DNS/TLS/HTTP evidence,
//! processes, audit logs, and validated application settings.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::Value;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::correlator::CorrelatedOutput;
use crate::model::{
    AdapterCaptureStats, AppSettings, AuditLogEntry, CaptureMode, CaptureSession, Confidence,
    CoreError, Direction, DnsEvent, FlowEvidence, FlowRecord, HttpRequest, PacketRecord,
    PrivacyMode, ProcessRecord, SensorHealth, TlsSession,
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

/// Thread-safe SQLite WAL persistence store for all Stage 1 endpoint network evidence.
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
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
        })
    }

    /// Opens an isolated in-memory SQLite database for headless unit/integration tests.
    pub fn open_in_memory() -> Result<Self, CoreError> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        configure_and_migrate(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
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

    /// Deletes all captured/imported session telemetry while preserving settings and audit logs.
    pub fn reset_session_data(&self) -> Result<(), CoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;
        tx.execute_batch(
            "DELETE FROM http_requests;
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
}
