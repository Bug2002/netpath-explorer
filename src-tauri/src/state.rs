//! Application state, background IP Helper poller, Named Pipe capture orchestration,
//! and PCAP/TShark handlers for the Tauri v2 desktop host.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netpath_core::{
    build_anon_traces, build_data_leak_incidents, build_topology_graph, capture_dir_stats,
    compute_blast_radius as core_compute_blast_radius, detect_external_ids_availability,
    detect_tshark_path, detect_trace_divergence, discover_lan_state, dissect_frame,
    enrich_online_rdap_ripestat, evaluate_arp_conflict, evaluate_detection, evaluate_sysmon_event,
    import_pcap_file, inspect_packet_with_tshark_with_override, is_public_routable,
    list_local_ips_and_macs, list_simulation_scenarios as core_list_simulation_scenarios,
    parse_anonymizer_list_file, parse_file_access_log, parse_inventory_file,
    parse_suricata_eve_file, parse_zeek_log_file, poll_interface_counters,
    poll_snmp_target as core_poll_snmp_target, poll_sockets_and_processes,
    query_ripe_atlas_for_target, read_packet_bytes, run_dual_outage_check,
    run_simulation_scenario as core_run_simulation_scenario, run_suricata_on_pcap,
    run_zeek_on_pcap, sanitize_frame_for_disk, send_incident_webhook, server_perform_handshake,
    strip_windows_verbatim_prefix, submarine_cables, sync_readonly_integration, traceroute_target,
    write_frame, zeroize_string, AdapterCaptureConfig, AdapterCaptureStats, AdapterInfo,
    AlertFilter, AlertRecord, AlertSeverity, AlertStatus, AnonTraceReport, AnonymizerEntry,
    AnonymizerKind, AppSettings, ArpConflictTracker, AuditLogEntry, BlastRadiusSummary,
    CaptureMode, CaptureSession, Confidence, CoreError, DataLeakIncident, DecodedLayers,
    DetectionInput, DetectionRule, DeviceInterface, EnrichmentEngine, ExternalIdsAvailability,
    FileAccessEvent, FlowCorrelator, FlowEvidence, FlowFilter, FlowRecord, GeoRecord, HostBaseline,
    IdsImportResult, IncidentEventKind, IncidentRecord, IncidentStatus, IncidentTimelineEvent,
    IntegrationConfig, IntegrationSyncResult, InterfaceThroughput, InventoryAsset,
    L2DiscoveryEvent, LanDiscoverySnapshot, LayerField, LeakReportFilter, LinkType,
    OutageCheckResult, OutageHealthStatus, PacketFilter, PacketReadResult, PacketRecord,
    PcapngRingWriter, PipeControl, PipeEvent, ProcessRecord, ProcessTalker, ProtocolLayer,
    RemoteTalker, RouteTrace, SensorHealth, SimulationRunResult, SimulationScenarioInfo,
    SnmpPollResult, SnmpTargetConfig, SocketSnapshot, SqliteStore, Stage5Input,
    StorageHealthReport, SubmarineCable, SysmonEvent, SysmonEventKind, ThroughputBucket, TopologyBuildInput, TopologyGraph,
    TracerouteConfig, RULE_ARP_MAC_FLIP, RULE_SYSMON_CORRELATION,
};
use serde::{Deserialize, Serialize};
use tauri::Emitter;
use tokio::io::WriteHalf;
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex, Semaphore};
use uuid::Uuid;

#[cfg(windows)]
use netpath_core::read_frame;
#[cfg(windows)]
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

const APP_DATA_DIR_NAME: &str = "NetpathExplorer";
const DB_FILE_NAME: &str = "netpath.db";
const CAPTURES_DIR_NAME: &str = "captures";
const POLLER_INTERVAL: Duration = Duration::from_millis(500);
const BATCH_FLUSH_INTERVAL: Duration = Duration::from_millis(250);
const BATCH_MAX_SIZE: usize = 500;
const STATS_EMIT_MIN_INTERVAL: Duration = Duration::from_millis(250);
const NIC_RATE_HISTORY_CAP: usize = 120;
const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_CONTROL_TIMEOUT: Duration = Duration::from_secs(1);
const STOP_GRACE_TIMEOUT: Duration = Duration::from_millis(2500);
const LIST_ADAPTERS_TIMEOUT: Duration = Duration::from_secs(5);
const PIPE_EVENT_CHANNEL_CAPACITY: usize = 4096;
const MAX_ACTIVE_PROBE_TASKS: usize = 8;

/// Complete dashboard snapshot returned to the Live Network Monitor and Top Status Rail.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HostDashboardSnapshot {
    pub session: Option<CaptureSession>,
    pub total_flows: u64,
    pub total_packets: u64,
    pub evicted_packets: u64,
    pub total_bytes: u64,
    pub throughput_series: Vec<ThroughputBucket>,
    pub top_processes: Vec<ProcessTalker>,
    pub top_remotes: Vec<RemoteTalker>,
    pub sensor_stats: SensorHealth,
    pub interface_throughputs: Vec<InterfaceThroughput>,
    pub live_socket_count: usize,
    pub live_process_count: usize,
    pub packets_per_sec: f64,
    pub mbps: f64,
}

/// Throttled (`<= 4 Hz`) live stats payload emitted on Tauri event `"capture://stats"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaptureStatsEvent {
    pub session_id: Option<String>,
    pub sensor_stats: SensorHealth,
    pub interface_throughputs: Vec<InterfaceThroughput>,
    pub throughput_series: Vec<ThroughputBucket>,
    pub total_flows: u64,
    pub total_packets: u64,
    pub evicted_packets: u64,
    pub total_bytes: u64,
    pub live_socket_count: usize,
    pub live_process_count: usize,
    pub packets_per_sec: f64,
    pub mbps: f64,
}

/// Error payload emitted on Tauri event `"capture://error"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureErrorEvent {
    pub message: String,
    pub fatal: bool,
}

/// Complete Packet Inspector payload combining metadata, decoded protocol tree, and disk byte read result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketDetail {
    pub packet: PacketRecord,
    pub layers: DecodedLayers,
    pub raw_bytes: PacketReadResult,
}

struct TelemetryCache {
    sockets: Vec<SocketSnapshot>,
    processes: Vec<ProcessRecord>,
    if_throughputs: Vec<InterfaceThroughput>,
    prev_if_counters: HashMap<u64, (u64, u64, i64)>,
    nic_rate_history: VecDeque<ThroughputBucket>,
    ip_helper_status: String,
    nic_mbps: f64,
    sockets_tx: watch::Sender<(Vec<SocketSnapshot>, Vec<ProcessRecord>)>,
    cached_adapters: Vec<AdapterInfo>,
}

struct LiveCaptureMetrics {
    active_session_id: Option<String>,
    elevated_worker: bool,
    sysmon_status: String,
    adapters: Vec<AdapterCaptureStats>,
    sysmon_dropped: u64,
    last_error: Option<String>,
    total_frames_ingested: u64,
    total_bytes_ingested: u64,
    last_rate_sample_at: Option<Instant>,
    last_rate_frames: u64,
    last_rate_bytes: u64,
    packets_per_sec: f64,
    mbps: f64,
    session_sysmon_dropped: HashMap<String, u64>,
    poller_started: bool,
    last_stats_emit: Option<Instant>,
}

impl Default for LiveCaptureMetrics {
    fn default() -> Self {
        Self {
            active_session_id: None,
            elevated_worker: false,
            sysmon_status: String::new(),
            adapters: Vec::new(),
            sysmon_dropped: 0,
            last_error: None,
            total_frames_ingested: 0,
            total_bytes_ingested: 0,
            last_rate_sample_at: None,
            last_rate_frames: 0,
            last_rate_bytes: 0,
            packets_per_sec: 0.0,
            mbps: 0.0,
            session_sysmon_dropped: HashMap::new(),
            poller_started: false,
            last_stats_emit: None,
        }
    }
}

#[cfg(windows)]
type PlatformPipeWrite = WriteHalf<NamedPipeServer>;
#[cfg(not(windows))]
type PlatformPipeWrite = tokio::io::Sink;

struct ActiveCaptureHandle {
    pipe_write: Option<PlatformPipeWrite>,
    force_stop_tx: Option<oneshot::Sender<()>>,
    ingest_task: tokio::task::JoinHandle<Option<CaptureSession>>,
}

struct AppStateInner {
    base_dir: PathBuf,
    captures_dir: PathBuf,
    store: SqliteStore,
    os_user: String,
    host_elevated: bool,
    telemetry: Mutex<TelemetryCache>,
    live_metrics: Mutex<LiveCaptureMetrics>,
    capture_lifecycle: AsyncMutex<Option<ActiveCaptureHandle>>,
    arp_tracker: Mutex<ArpConflictTracker>,
    latest_lan: Mutex<Option<LanDiscoverySnapshot>>,
    enrichment_engine: Mutex<(Option<String>, Arc<EnrichmentEngine>)>,
    active_probe_semaphore: Arc<Semaphore>,
}

/// Shared Tauri application state managing SQLite persistence, live telemetry, and elevated capture IPC.
#[derive(Clone)]
pub struct AppState {
    inner: Arc<AppStateInner>,
}

impl AppState {
    /// Initializes production application state under `%LOCALAPPDATA%\NetpathExplorer`.
    pub fn open_default() -> Result<Self, CoreError> {
        let base = std::env::var_os("LOCALAPPDATA")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(APP_DATA_DIR_NAME);
        Self::open_in_dir(&base)
    }

    /// Initializes an isolated `AppState` rooted at `dir` (for tests and sandboxed runs).
    pub fn new_in_temp_dir(dir: &Path) -> Result<Self, CoreError> {
        Self::open_in_dir(dir)
    }

    fn open_in_dir(dir: &Path) -> Result<Self, CoreError> {
        let normalized_dir = strip_windows_verbatim_prefix(dir.to_path_buf());
        fs::create_dir_all(&normalized_dir)?;
        let captures_dir = normalized_dir.join(CAPTURES_DIR_NAME);
        fs::create_dir_all(&captures_dir)?;

        let db_path = normalized_dir.join(DB_FILE_NAME);
        let store = SqliteStore::open(&db_path)?;
        let init_settings = store.get_settings().unwrap_or_default();
        let initial_geo_dir = init_settings.geoip_dir.clone();
        let initial_engine = Arc::new(EnrichmentEngine::new(
            initial_geo_dir.as_deref().map(PathBuf::from),
        ));
        let os_user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "unknown".to_string());
        let host_elevated = is_current_process_elevated();
        let (sockets_tx, _sockets_rx) = watch::channel((Vec::new(), Vec::new()));

        let state = Self {
            inner: Arc::new(AppStateInner {
                base_dir: normalized_dir,
                captures_dir,
                store,
                os_user,
                host_elevated,
                telemetry: Mutex::new(TelemetryCache {
                    sockets: Vec::new(),
                    processes: Vec::new(),
                    if_throughputs: Vec::new(),
                    prev_if_counters: HashMap::new(),
                    nic_rate_history: VecDeque::with_capacity(NIC_RATE_HISTORY_CAP),
                    ip_helper_status: "Standby".to_string(),
                    nic_mbps: 0.0,
                    sockets_tx,
                    cached_adapters: Vec::new(),
                }),
                live_metrics: Mutex::new(LiveCaptureMetrics::default()),
                capture_lifecycle: AsyncMutex::new(None),
                arp_tracker: Mutex::new(ArpConflictTracker::new()),
                latest_lan: Mutex::new(None),
                enrichment_engine: Mutex::new((initial_geo_dir, initial_engine)),
                active_probe_semaphore: Arc::new(Semaphore::new(MAX_ACTIVE_PROBE_TASKS)),
            }),
        };

        state.refresh_telemetry_sync();
        Ok(state)
    }

    /// Starts the background 500 ms IP Helper poller and throttled (`<= 4 Hz`) `capture://stats` emitter.
    pub fn start_background_poller(&self, app_handle: Option<tauri::AppHandle>) {
        {
            let mut guard = match self.inner.live_metrics.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            if guard.poller_started {
                return;
            }
            guard.poller_started = true;
        }

        let state = self.clone();
        let fut = async move {
            let mut ticker = tokio::time::interval(POLLER_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            let mut tick_count: u64 = 0;

            loop {
                ticker.tick().await;
                let poll_state = state.clone();
                let tick_idx = tick_count;
                tick_count = tick_count.wrapping_add(1);
                let _ = tokio::task::spawn_blocking(move || {
                    poll_state.refresh_telemetry_sync();
                    if tick_idx.is_multiple_of(20) {
                        let _ = poll_state.discover_lan();
                    }
                })
                .await;

                state.update_live_capture_rates();
                state.emit_stats_if_allowed(app_handle.as_ref(), false);
            }
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        } else {
            tauri::async_runtime::spawn(fut);
        }
    }

    /// Polls Windows IP Helper sockets, processes, and `GetIfTable2` counters synchronously.
    pub fn refresh_telemetry_sync(&self) {
        let sock_res = poll_sockets_and_processes();
        let if_res = poll_interface_counters();

        let mut cache = match self.inner.telemetry.lock() {
            Ok(g) => g,
            Err(_) => return,
        };

        let mut status_errors = Vec::new();
        match sock_res {
            Ok((sockets, processes)) => {
                cache.sockets = sockets.clone();
                cache.processes = processes.clone();
                let _ = cache.sockets_tx.send((sockets, processes));
            }
            Err(err) => status_errors.push(err.to_string()),
        }

        match if_res {
            Ok(mut ifaces) => {
                let mut total_rx_delta = 0u64;
                let mut total_tx_delta = 0u64;
                let mut total_rx_rate = 0.0f64;
                let mut total_tx_rate = 0.0f64;
                let mut saw_delta = false;
                let mut min_prev_ts: Option<i64> = None;
                let mut max_curr_ts: Option<i64> = None;

                for iface in &mut ifaces {
                    if let Some(&(prev_rx, prev_tx, prev_ts)) =
                        cache.prev_if_counters.get(&iface.interface_luid)
                    {
                        if iface.observed_at_ns > prev_ts
                            && iface.rx_bytes_total >= prev_rx
                            && iface.tx_bytes_total >= prev_tx
                        {
                            let dt_secs =
                                (iface.observed_at_ns - prev_ts) as f64 / 1_000_000_000.0;
                            let rx_delta = iface.rx_bytes_total - prev_rx;
                            let tx_delta = iface.tx_bytes_total - prev_tx;
                            let rx_rate = rx_delta as f64 / dt_secs;
                            let tx_rate = tx_delta as f64 / dt_secs;
                            iface.rx_bytes_per_sec = Some(rx_rate);
                            iface.tx_bytes_per_sec = Some(tx_rate);

                            total_rx_delta = total_rx_delta.saturating_add(rx_delta);
                            total_tx_delta = total_tx_delta.saturating_add(tx_delta);
                            total_rx_rate += rx_rate;
                            total_tx_rate += tx_rate;
                            saw_delta = true;
                            min_prev_ts = Some(min_prev_ts.map_or(prev_ts, |m| m.min(prev_ts)));
                            max_curr_ts = Some(
                                max_curr_ts
                                    .map_or(iface.observed_at_ns, |m| m.max(iface.observed_at_ns)),
                            );
                        }
                    }

                    cache.prev_if_counters.insert(
                        iface.interface_luid,
                        (
                            iface.rx_bytes_total,
                            iface.tx_bytes_total,
                            iface.observed_at_ns,
                        ),
                    );
                }

                if saw_delta {
                    cache.nic_mbps = (total_rx_rate + total_tx_rate) * 8.0 / 1_000_000.0;
                    if let (Some(b_start), Some(b_end)) = (min_prev_ts, max_curr_ts) {
                        if cache.nic_rate_history.len() >= NIC_RATE_HISTORY_CAP {
                            cache.nic_rate_history.pop_front();
                        }
                        cache.nic_rate_history.push_back(ThroughputBucket {
                            bucket_start_ns: b_start,
                            bucket_end_ns: b_end,
                            ingress_bytes: total_rx_delta,
                            egress_bytes: total_tx_delta,
                            other_bytes: 0,
                            packet_count: 0,
                        });
                    }
                }

                cache.if_throughputs = ifaces;
            }
            Err(err) => status_errors.push(err.to_string()),
        }

        cache.ip_helper_status = if status_errors.is_empty() {
            "Active".to_string()
        } else {
            format!("Degraded — {}", status_errors.join("; "))
        };
    }

    fn update_live_capture_rates(&self) {
        let mut metrics = match self.inner.live_metrics.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if metrics.active_session_id.is_none() {
            metrics.packets_per_sec = 0.0;
            metrics.mbps = 0.0;
            metrics.last_rate_sample_at = None;
            return;
        }

        let now = Instant::now();
        let cur_frames = metrics.total_frames_ingested;
        let cur_bytes = metrics.total_bytes_ingested;

        if let Some(prev_at) = metrics.last_rate_sample_at {
            let dt = now.duration_since(prev_at).as_secs_f64();
            if dt > 0.05 {
                let df = cur_frames.saturating_sub(metrics.last_rate_frames);
                let db = cur_bytes.saturating_sub(metrics.last_rate_bytes);
                metrics.packets_per_sec = df as f64 / dt;
                metrics.mbps = (db as f64 * 8.0 / dt) / 1_000_000.0;
                metrics.last_rate_sample_at = Some(now);
                metrics.last_rate_frames = cur_frames;
                metrics.last_rate_bytes = cur_bytes;
            }
        } else {
            metrics.last_rate_sample_at = Some(now);
            metrics.last_rate_frames = cur_frames;
            metrics.last_rate_bytes = cur_bytes;
        }
    }

    fn emit_stats_if_allowed(&self, app_handle: Option<&tauri::AppHandle>, force: bool) {
        let Some(app) = app_handle else {
            return;
        };
        {
            let mut metrics = match self.inner.live_metrics.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            let now = Instant::now();
            if !force {
                if let Some(last) = metrics.last_stats_emit {
                    if now.duration_since(last) < STATS_EMIT_MIN_INTERVAL {
                        return;
                    }
                }
            }
            metrics.last_stats_emit = Some(now);
        }

        if let Ok(snap) = self.get_dashboard_snapshot(None) {
            let payload = CaptureStatsEvent {
                session_id: snap.session.as_ref().map(|s| s.session_id.clone()),
                sensor_stats: snap.sensor_stats,
                interface_throughputs: snap.interface_throughputs,
                throughput_series: snap.throughput_series,
                total_flows: snap.total_flows,
                total_packets: snap.total_packets,
                evicted_packets: snap.evicted_packets,
                total_bytes: snap.total_bytes,
                live_socket_count: snap.live_socket_count,
                live_process_count: snap.live_process_count,
                packets_per_sec: snap.packets_per_sec,
                mbps: snap.mbps,
            };
            let _ = app.emit("capture://stats", payload);
        }
    }

    /// Computes the full dashboard snapshot combining SQLite session metrics, live IP Helper data,
    /// ring-buffer disk usage, TShark availability, and honest Sysmon/Npcap sensor health.
    pub fn get_dashboard_snapshot(
        &self,
        session_id: Option<&str>,
    ) -> Result<HostDashboardSnapshot, CoreError> {
        let live_state = self
            .inner
            .live_metrics
            .lock()
            .map_err(|_| CoreError::Platform("Live metrics mutex poisoned".to_string()))?;
        let active_sid = live_state.active_session_id.clone();
        let active_elevated_worker = live_state.elevated_worker;
        let active_sysmon_status = live_state.sysmon_status.clone();
        let active_adapters = live_state.adapters.clone();
        let active_sysmon_dropped = live_state.sysmon_dropped;
        let live_pps = live_state.packets_per_sec;
        let live_mbps = live_state.mbps;
        let session_sysmon_drops = live_state.session_sysmon_dropped.clone();
        drop(live_state);

        let effective_sid = session_id.map(str::to_string).or(active_sid.clone());
        let mut base = self
            .inner
            .store
            .get_dashboard_snapshot(effective_sid.as_deref())?;

        let settings = self.inner.store.get_settings()?;
        let tshark_path = detect_tshark_path(
            settings
                .tshark_path_override
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(Path::new),
        );
        let (ring_used, ring_segments) = capture_dir_stats(&self.inner.captures_dir)?;
        let ring_cap = settings
            .pcap_segment_max_bytes
            .saturating_mul(u64::from(settings.pcap_max_segments));

        let telemetry_guard = self
            .inner
            .telemetry
            .lock()
            .map_err(|_| CoreError::Platform("Telemetry mutex poisoned".to_string()))?;
        let interface_throughputs = telemetry_guard.if_throughputs.clone();
        let live_socket_count = telemetry_guard.sockets.len();
        let live_process_count = telemetry_guard.processes.len();
        let ip_helper_status = telemetry_guard.ip_helper_status.clone();
        let nic_rate_history: Vec<ThroughputBucket> =
            telemetry_guard.nic_rate_history.iter().cloned().collect();
        let nic_mbps = telemetry_guard.nic_mbps;
        drop(telemetry_guard);

        let is_live_active = active_sid.is_some();
        let viewing_pcap_import = !is_live_active
            && base
                .session
                .as_ref()
                .is_some_and(|s| s.mode == CaptureMode::PcapImport);

        let capture_mode = if is_live_active {
            CaptureMode::LiveNpcap
        } else if viewing_pcap_import {
            CaptureMode::PcapImport
        } else {
            CaptureMode::SocketOnly
        };

        let npcap_status = if is_live_active {
            "Active".to_string()
        } else if viewing_pcap_import {
            "Idle (PCAP Import)".to_string()
        } else {
            "Idle".to_string()
        };

        let sysmon_status = if is_live_active && !active_sysmon_status.is_empty() {
            active_sysmon_status
        } else {
            idle_sysmon_status(self.inner.host_elevated)
        };

        let adapters = if is_live_active && !active_adapters.is_empty() {
            active_adapters
        } else {
            base.session
                .as_ref()
                .map(|s| s.adapters.clone())
                .unwrap_or_default()
        };

        let extra_sysmon_dropped = if is_live_active {
            active_sysmon_dropped
        } else {
            base.session
                .as_ref()
                .and_then(|s| session_sysmon_drops.get(&s.session_id).copied())
                .unwrap_or(0)
        };

        let packets_received_total = adapters.iter().map(|a| a.packets_received).sum();
        let packets_dropped_total = adapters.iter().map(|a| a.packets_dropped).sum();
        let if_dropped_total = adapters.iter().map(|a| a.if_dropped).sum();
        let channel_dropped_total = adapters
            .iter()
            .map(|a| a.channel_dropped)
            .sum::<u64>()
            .saturating_add(extra_sysmon_dropped);

        let throughput_series = if capture_mode == CaptureMode::SocketOnly
            && base.throughput_series.is_empty()
        {
            nic_rate_history
        } else {
            base.throughput_series
        };

        base.sensor_stats = SensorHealth {
            capture_mode,
            is_elevated: self.inner.host_elevated || (is_live_active && active_elevated_worker),
            npcap_status,
            ip_helper_status,
            sysmon_status,
            tshark_available: tshark_path.is_some(),
            tshark_path: tshark_path.map(|p| p.to_string_lossy().into_owned()),
            ring_buffer_bytes_used: ring_used,
            ring_buffer_bytes_cap: ring_cap,
            ring_buffer_segments: ring_segments,
            packets_received_total,
            packets_dropped_total,
            if_dropped_total,
            channel_dropped_total,
            adapters,
        };

        let (packets_per_sec, mbps) = if is_live_active {
            (live_pps, live_mbps)
        } else {
            (0.0, nic_mbps)
        };

        Ok(HostDashboardSnapshot {
            session: base.session,
            total_flows: base.total_flows,
            total_packets: base.total_packets,
            evicted_packets: base.evicted_packets,
            total_bytes: base.total_bytes,
            throughput_series,
            top_processes: base.top_processes,
            top_remotes: base.top_remotes,
            sensor_stats: base.sensor_stats,
            interface_throughputs,
            live_socket_count,
            live_process_count,
            packets_per_sec,
            mbps,
        })
    }

    /// Lists all persisted capture sessions ordered newest first.
    pub fn list_sessions(&self) -> Result<Vec<CaptureSession>, CoreError> {
        self.inner.store.list_sessions()
    }

    /// Returns the latest in-memory Windows IP Helper live socket snapshot.
    pub fn list_live_sockets(&self) -> Vec<SocketSnapshot> {
        self.inner
            .telemetry
            .lock()
            .map(|g| g.sockets.clone())
            .unwrap_or_default()
    }

    /// Lists flows matching optional `session_id` and `filter`.
    pub fn list_flows(
        &self,
        session_id: Option<&str>,
        filter: &FlowFilter,
    ) -> Result<Vec<FlowRecord>, CoreError> {
        self.inner.store.list_flows(session_id, filter)
    }

    /// Retrieves full forensic evidence (process lineage, DNS, TLS, HTTP, missing notes) for a flow.
    pub fn get_flow_evidence(&self, flow_id: &str) -> Result<FlowEvidence, CoreError> {
        self.inner
            .store
            .get_flow_evidence(flow_id)?
            .ok_or_else(|| CoreError::Parse(format!("Flow '{flow_id}' not found")))
    }

    /// Lists packet metadata rows matching optional `session_id` and `filter`.
    pub fn list_packets(
        &self,
        session_id: Option<&str>,
        filter: &PacketFilter,
    ) -> Result<Vec<PacketRecord>, CoreError> {
        self.inner.store.list_packets(session_id, filter)
    }

    /// Fetches packet metadata, dissected protocol layers, and verified/privacy-sanitized disk bytes.
    pub fn get_packet_detail(&self, packet_id: &str) -> Result<PacketDetail, CoreError> {
        let packet = self
            .inner
            .store
            .get_packet_by_id(packet_id)?
            .ok_or_else(|| CoreError::Parse(format!("Packet '{packet_id}' not found")))?;
        let session = self
            .inner
            .store
            .get_session(&packet.session_id)?
            .ok_or_else(|| {
                CoreError::Database(format!("Parent session '{}' missing", packet.session_id))
            })?;

        let raw_bytes = read_packet_bytes(&packet, &session);
        let link_type = resolve_packet_link_type(&packet, &session);

        let layers = match &raw_bytes {
            PacketReadResult::Available { bytes, .. } => {
                let mut decoded = dissect_frame(link_type, bytes, &[], &[]).layers;
                if decoded.app_protocol.is_none() {
                    decoded.app_protocol = packet.app_protocol.clone();
                }
                decoded
            }
            PacketReadResult::Evicted | PacketReadResult::SourceMissingOrModified => {
                synthesize_metadata_layers(&packet, &raw_bytes)
            }
        };

        Ok(PacketDetail {
            packet,
            layers,
            raw_bytes,
        })
    }

    /// Runs optional on-demand `tshark.exe` CLI deep decoding for a non-evicted packet.
    pub fn deep_decode_packet_tshark(
        &self,
        packet_id: &str,
    ) -> Result<serde_json::Value, CoreError> {
        let packet = self
            .inner
            .store
            .get_packet_by_id(packet_id)?
            .ok_or_else(|| CoreError::Parse(format!("Packet '{packet_id}' not found")))?;
        if packet.raw_evicted {
            return Err(CoreError::RawBytesEvicted(packet.pcap_file));
        }

        let session = self
            .inner
            .store
            .get_session(&packet.session_id)?
            .ok_or_else(|| {
                CoreError::Database(format!("Parent session '{}' missing", packet.session_id))
            })?;
        let settings = self.inner.store.get_settings()?;
        let tshark_override = settings
            .tshark_path_override
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(Path::new);

        let (expected_sha, expected_len) = if session.mode == CaptureMode::PcapImport {
            (
                session.source_file_sha256.as_deref(),
                session.source_file_len,
            )
        } else {
            (None, None)
        };

        inspect_packet_with_tshark_with_override(
            Path::new(&packet.pcap_file),
            packet.pcap_packet_index,
            expected_sha,
            expected_len,
            tshark_override,
        )
    }

    /// Batch-imports a `.pcap` or `.pcapng` capture file enforcing current privacy settings.
    pub fn import_pcap(&self, path: &Path) -> Result<CaptureSession, CoreError> {
        if path.as_os_str().is_empty() {
            return Err(CoreError::InvalidConfig(
                "Capture file path cannot be empty".to_string(),
            ));
        }
        let settings = self.inner.store.get_settings()?;
        let session = import_pcap_file(
            path,
            &self.inner.store,
            settings.privacy_mode,
            &self.inner.os_user,
        )?;
        let _ = self.run_detection_scan(Some(&session.session_id));
        Ok(session)
    }

    /// Enumerates Npcap capture adapters by running `netpath-capture --list-adapters` with `CREATE_NO_WINDOW`.
    pub fn list_adapters(&self) -> Result<Vec<AdapterInfo>, CoreError> {
        let capture_exe = locate_capture_binary()?;
        let mut cmd = Command::new(&capture_exe);
        cmd.arg("--list-adapters")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;
            cmd.creation_flags(CREATE_NO_WINDOW.0);
        }

        let output = run_subprocess_with_timeout(cmd, LIST_ADAPTERS_TIMEOUT, "netpath-capture")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CoreError::Capture(format!(
                "netpath-capture --list-adapters failed ({}): {}",
                output.status,
                if stderr.is_empty() {
                    "no stderr output"
                } else {
                    &stderr
                }
            )));
        }

        let adapters: Vec<AdapterInfo> = serde_json::from_slice(&output.stdout)?;
        if let Ok(mut cache) = self.inner.telemetry.lock() {
            cache.cached_adapters = adapters.clone();
        }
        Ok(adapters)
    }

    /// Launches the elevated `netpath-capture.exe` worker (via UAC `ShellExecuteW("runas")` when
    /// unprivileged, or direct `Command::spawn` when already elevated) over an authenticated Named Pipe.
    pub async fn start_capture(
        &self,
        adapters: Vec<AdapterCaptureConfig>,
        app_handle: Option<tauri::AppHandle>,
    ) -> Result<CaptureSession, CoreError> {
        let capture_exe = locate_capture_binary()?;
        let token_dir = self.inner.base_dir.clone();
        let host_elevated = self.inner.host_elevated;

        self.start_capture_internal(adapters, app_handle, move |pipe_name, token| async move {
            let mut token_guard = write_restricted_token_file(&token_dir, &token)?;
            let launch_res = launch_capture_worker(
                &capture_exe,
                &pipe_name,
                token_guard.path(),
                host_elevated,
            );
            if let Err(err) = launch_res {
                token_guard.wipe_and_delete();
                return Err(err);
            }
            // Worker deletes the token file upon reading; keep path for rollback cleanup if connect fails.
            Ok(Some(token_guard))
        })
        .await
    }

    /// Starts live capture using a caller-supplied pipe client launcher (for Named Pipe integration tests).
    pub async fn start_capture_with_launcher<F, Fut>(
        &self,
        adapters: Vec<AdapterCaptureConfig>,
        launcher: F,
    ) -> Result<CaptureSession, CoreError>
    where
        F: FnOnce(String, String) -> Fut,
        Fut: std::future::Future<Output = Result<(), CoreError>>,
    {
        self.start_capture_internal(adapters, None, move |pipe_name, token| async move {
            launcher(pipe_name, token).await?;
            Ok(None)
        })
        .await
    }

    async fn start_capture_internal<F, Fut>(
        &self,
        adapters: Vec<AdapterCaptureConfig>,
        app_handle: Option<tauri::AppHandle>,
        launcher: F,
    ) -> Result<CaptureSession, CoreError>
    where
        F: FnOnce(String, String) -> Fut,
        Fut: std::future::Future<Output = Result<Option<TokenFileGuard>, CoreError>>,
    {
        #[cfg(not(windows))]
        {
            let _ = (adapters, app_handle, launcher);
            return Err(CoreError::Platform(
                "Live Npcap Named Pipe capture is only supported on Windows".to_string(),
            ));
        }

        #[cfg(windows)]
        {
            if adapters.is_empty() {
                return Err(CoreError::InvalidConfig(
                    "At least one Npcap adapter must be selected to start capture".to_string(),
                ));
            }
            for cfg in &adapters {
                if cfg.id.trim().is_empty() {
                    return Err(CoreError::InvalidConfig(
                        "Adapter ID cannot be empty".to_string(),
                    ));
                }
                if !cfg.link_type.is_supported() {
                    return Err(CoreError::InvalidConfig(format!(
                        "Unsupported link type {:?} for adapter '{}'",
                        cfg.link_type, cfg.name
                    )));
                }
            }

            let mut lifecycle = self.inner.capture_lifecycle.lock().await;
            if let Some(existing) = lifecycle.as_ref() {
                if !existing.ingest_task.is_finished() {
                    return Err(CoreError::Capture(
                        "Live capture is already active".to_string(),
                    ));
                }
            }
            if let Some(finished) = lifecycle.take() {
                let _ = finished.ingest_task.await;
            }

            let settings = self.inner.store.get_settings()?;
            let global_bpf = settings
                .global_bpf_filter
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);

            let effective_adapters: Vec<AdapterCaptureConfig> = adapters
                .into_iter()
                .map(|mut cfg| {
                    let has_local = cfg
                        .bpf_filter
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty());
                    if !has_local {
                        cfg.bpf_filter = global_bpf.clone();
                    }
                    cfg
                })
                .collect();

            let pipe_nonce = &Uuid::new_v4().simple().to_string()[..12];
            let pipe_name = format!(r"\\.\pipe\netpath-capture-{}-{pipe_nonce}", std::process::id());
            let mut token = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());

            let mut server = ServerOptions::new()
                .first_pipe_instance(true)
                .max_instances(1)
                .pipe_mode(PipeMode::Byte)
                .create(&pipe_name)?;

            let mut token_guard = match launcher(pipe_name.clone(), token.clone()).await {
                Ok(guard) => guard,
                Err(err) => {
                    zeroize_string(&mut token);
                    return Err(err);
                }
            };

            let connect_res = tokio::time::timeout(PIPE_CONNECT_TIMEOUT, server.connect()).await;
            match connect_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    zeroize_string(&mut token);
                    if let Some(ref mut g) = token_guard {
                        g.wipe_and_delete();
                    }
                    return Err(CoreError::Io(err));
                }
                Err(_) => {
                    zeroize_string(&mut token);
                    if let Some(ref mut g) = token_guard {
                        g.wipe_and_delete();
                    }
                    return Err(CoreError::Capture(
                        "Timed out waiting for capture worker to connect to Named Pipe".to_string(),
                    ));
                }
            }

            let handshake_res = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                server_perform_handshake(
                    &mut server,
                    &token,
                    effective_adapters.clone(),
                    settings.in_ram_snaplen,
                    true,
                ),
            )
            .await;
            zeroize_string(&mut token);
            if let Some(ref mut g) = token_guard {
                g.wipe_and_delete();
            }

            match handshake_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(CoreError::AuthFailed(
                        "Named Pipe handshake with capture worker timed out".to_string(),
                    ));
                }
            }

            let (mut pipe_read, pipe_write) = tokio::io::split(server);
            let (event_tx, mut event_rx) =
                mpsc::channel::<Result<PipeEvent, String>>(PIPE_EVENT_CHANNEL_CAPACITY);
            let reader_handle = tokio::spawn(async move {
                loop {
                    match read_frame::<_, PipeEvent>(&mut pipe_read).await {
                        Ok(Some(ev)) => {
                            if event_tx.send(Ok(ev)).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(err) => {
                            let _ = event_tx.send(Err(err.to_string())).await;
                            break;
                        }
                    }
                }
            });

            let (sysmon_status, started_adapters) =
                match wait_for_pipe_ready(&mut event_rx, app_handle.as_ref()).await {
                    Ok(ready) => ready,
                    Err(err) => {
                        reader_handle.abort();
                        let _ = reader_handle.await;
                        return Err(err);
                    }
                };

            let session_id = Uuid::new_v4().to_string();
            let initial_stats = build_initial_adapter_stats(&effective_adapters, &started_adapters);
            let session = CaptureSession {
                session_id: session_id.clone(),
                mode: CaptureMode::LiveNpcap,
                adapters: initial_stats.clone(),
                privacy_mode: settings.privacy_mode,
                source_file_path: None,
                source_file_sha256: None,
                source_file_len: None,
                started_at_ns: now_ns(),
                ended_at_ns: None,
            };

            let mut ring_writer = PcapngRingWriter::new(
                &self.inner.captures_dir,
                settings.pcap_segment_max_bytes,
                settings.pcap_max_segments,
            )?;
            let registered_adapters = register_ring_interfaces(
                &mut ring_writer,
                &effective_adapters,
                &started_adapters,
            )?;

            self.inner.store.upsert_session(&session)?;
            self.inner.store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user: self.inner.os_user.clone(),
                action: "start_capture".to_string(),
                details_json: serde_json::json!({
                    "session_id": session_id,
                    "adapters": effective_adapters.iter().map(|a| &a.name).collect::<Vec<_>>(),
                    "privacy_mode": settings.privacy_mode,
                    "sysmon_status": sysmon_status,
                }),
            })?;

            let (initial_sockets, initial_processes, sockets_rx) = {
                let cache = self
                    .inner
                    .telemetry
                    .lock()
                    .map_err(|_| CoreError::Platform("Telemetry mutex poisoned".to_string()))?;
                (
                    cache.sockets.clone(),
                    cache.processes.clone(),
                    cache.sockets_tx.subscribe(),
                )
            };

            {
                let mut metrics = self.inner.live_metrics.lock().map_err(|_| {
                    CoreError::Platform("Live metrics mutex poisoned".to_string())
                })?;
                metrics.active_session_id = Some(session_id.clone());
                metrics.elevated_worker = true;
                metrics.sysmon_status = sysmon_status;
                metrics.adapters = initial_stats;
                metrics.sysmon_dropped = 0;
                metrics.last_error = None;
                metrics.total_frames_ingested = 0;
                metrics.total_bytes_ingested = 0;
                metrics.last_rate_sample_at = Some(Instant::now());
                metrics.last_rate_frames = 0;
                metrics.last_rate_bytes = 0;
                metrics.packets_per_sec = 0.0;
                metrics.mbps = 0.0;
            }

            let (force_stop_tx, force_stop_rx) = oneshot::channel();
            let state_clone = self.clone();
            let session_clone = session.clone();
            let app_clone = app_handle.clone();

            let ingest_task = tokio::spawn(async move {
                state_clone
                    .run_live_ingestion_loop(
                        session_clone,
                        settings,
                        ring_writer,
                        registered_adapters,
                        initial_sockets,
                        initial_processes,
                        sockets_rx,
                        event_rx,
                        reader_handle,
                        force_stop_rx,
                        app_clone,
                    )
                    .await
            });

            *lifecycle = Some(ActiveCaptureHandle {
                pipe_write: Some(pipe_write),
                force_stop_tx: Some(force_stop_tx),
                ingest_task,
            });
            drop(lifecycle);

            self.emit_stats_if_allowed(app_handle.as_ref(), true);
            Ok(session)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_live_ingestion_loop(
        &self,
        mut session: CaptureSession,
        settings: AppSettings,
        mut ring_writer: PcapngRingWriter,
        registered_adapters: RegisteredAdapterMap,
        initial_sockets: Vec<SocketSnapshot>,
        initial_processes: Vec<ProcessRecord>,
        mut sockets_rx: watch::Receiver<(Vec<SocketSnapshot>, Vec<ProcessRecord>)>,
        mut event_rx: mpsc::Receiver<Result<PipeEvent, String>>,
        reader_handle: tokio::task::JoinHandle<()>,
        mut force_stop_rx: oneshot::Receiver<()>,
        app_handle: Option<tauri::AppHandle>,
    ) -> Option<CaptureSession> {
        let (local_ips, local_macs) = list_local_ips_and_macs().unwrap_or_default();
        let mut correlator = FlowCorrelator::new(session.session_id.clone(), settings.privacy_mode);
        correlator.update_sockets(&initial_sockets, &initial_processes);

        let mut latest_procs_by_pid: HashMap<u32, ProcessRecord> = initial_processes
            .into_iter()
            .map(|p| (p.pid, p))
            .collect();
        let mut persisted_iphelper_pids: std::collections::HashSet<u32> =
            std::collections::HashSet::new();

        let mut pending_batch = Vec::with_capacity(BATCH_MAX_SIZE);
        let mut pending_processes = Vec::new();
        let mut flush_interval = tokio::time::interval(BATCH_FLUSH_INTERVAL);
        flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        flush_interval.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = &mut force_stop_rx => {
                    break;
                }
                changed = sockets_rx.changed() => {
                    if changed.is_ok() {
                        let (socks, procs) = sockets_rx.borrow().clone();
                        correlator.update_sockets(&socks, &procs);
                        latest_procs_by_pid.clear();
                        for proc_rec in procs {
                            latest_procs_by_pid.insert(proc_rec.pid, proc_rec);
                        }
                    }
                }
                _ = flush_interval.tick() => {
                    self.flush_live_batch(
                        &mut pending_batch,
                        &mut pending_processes,
                        &[],
                        settings.max_packet_rows,
                    );
                    self.update_live_capture_rates();
                    self.emit_stats_if_allowed(app_handle.as_ref(), false);
                }
                maybe_msg = event_rx.recv() => {
                    match maybe_msg {
                        Some(Ok(ev)) => {
                            let should_stop = self.handle_pipe_event(
                                ev,
                                &mut session,
                                &settings,
                                &mut ring_writer,
                                &registered_adapters,
                                &local_ips,
                                &local_macs,
                                &mut correlator,
                                &latest_procs_by_pid,
                                &mut persisted_iphelper_pids,
                                &mut pending_batch,
                                &mut pending_processes,
                                app_handle.as_ref(),
                            );
                            if should_stop {
                                break;
                            }
                        }
                        Some(Err(err_msg)) => {
                            self.record_and_emit_error(app_handle.as_ref(), err_msg, true);
                            break;
                        }
                        None => {
                            // Worker closed the Named Pipe cleanly after final stats.
                            break;
                        }
                    }
                }
            }
        }

        while let Ok(item) = event_rx.try_recv() {
            if let Ok(ev) = item {
                let _ = self.handle_pipe_event(
                    ev,
                    &mut session,
                    &settings,
                    &mut ring_writer,
                    &registered_adapters,
                    &local_ips,
                    &local_macs,
                    &mut correlator,
                    &latest_procs_by_pid,
                    &mut persisted_iphelper_pids,
                    &mut pending_batch,
                    &mut pending_processes,
                    app_handle.as_ref(),
                );
            }
        }

        reader_handle.abort();
        let _ = reader_handle.await;

        let _ = ring_writer.flush();
        self.flush_live_batch(
            &mut pending_batch,
            &mut pending_processes,
            &[],
            settings.max_packet_rows,
        );

        session.ended_at_ns = Some(now_ns());
        let (final_sysmon_dropped, final_adapters) = {
            let mut metrics = self
                .inner
                .live_metrics
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let drops = metrics.sysmon_dropped;
            let adapters = if !metrics.adapters.is_empty() {
                metrics.adapters.clone()
            } else {
                session.adapters.clone()
            };
            metrics
                .session_sysmon_dropped
                .insert(session.session_id.clone(), drops);
            metrics.active_session_id = None;
            metrics.elevated_worker = false;
            metrics.sysmon_status.clear();
            metrics.packets_per_sec = 0.0;
            metrics.mbps = 0.0;
            (drops, adapters)
        };
        session.adapters = final_adapters;

        let _ = self.inner.store.upsert_session(&session);
        let _ = self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "stop_capture".to_string(),
            details_json: serde_json::json!({
                "session_id": session.session_id,
                "sysmon_dropped": final_sysmon_dropped,
                "adapters": session.adapters,
            }),
        });

        self.emit_stats_if_allowed(app_handle.as_ref(), true);
        Some(session)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_pipe_event(
        &self,
        event: PipeEvent,
        session: &mut CaptureSession,
        settings: &AppSettings,
        ring_writer: &mut PcapngRingWriter,
        registered_adapters: &RegisteredAdapterMap,
        local_ips: &[IpAddr],
        local_macs: &[String],
        correlator: &mut FlowCorrelator,
        latest_procs_by_pid: &HashMap<u32, ProcessRecord>,
        persisted_iphelper_pids: &mut std::collections::HashSet<u32>,
        pending_batch: &mut Vec<netpath_core::CorrelatedOutput>,
        pending_processes: &mut Vec<ProcessRecord>,
        app_handle: Option<&tauri::AppHandle>,
    ) -> bool {
        match event {
            PipeEvent::Ready {
                sysmon_status,
                started_adapters,
            } => {
                if let Ok(mut metrics) = self.inner.live_metrics.lock() {
                    metrics.sysmon_status = sysmon_status;
                    if !started_adapters.is_empty() {
                        metrics.adapters =
                            merge_started_adapter_stats(&metrics.adapters, &started_adapters);
                    }
                }
                false
            }
            PipeEvent::RawFrame {
                timestamp_ns,
                adapter_id,
                adapter_name,
                link_type,
                orig_len,
                raw_bytes,
            } => {
                let target = registered_adapters
                    .by_id
                    .get(&adapter_id)
                    .or_else(|| registered_adapters.by_name.get(&adapter_name));

                let Some(reg) = target else {
                    self.record_and_emit_error(
                        app_handle,
                        format!("Received frame for unregistered adapter '{adapter_name}' ({adapter_id})"),
                        false,
                    );
                    return false;
                };

                let effective_link = if link_type.is_supported() {
                    link_type
                } else {
                    reg.link_type
                };
                let frame = dissect_frame(effective_link, &raw_bytes, local_ips, local_macs);
                let disk_bytes = sanitize_frame_for_disk(
                    &raw_bytes,
                    frame.l4_end_offset,
                    settings.privacy_mode,
                );

                match ring_writer.write_packet(reg.iface_idx, timestamp_ns, orig_len, &disk_bytes) {
                    Ok(outcome) => {
                        let correlated = correlator.ingest_packet(
                            &reg.adapter_name,
                            timestamp_ns,
                            orig_len,
                            raw_bytes.len() as u32,
                            &frame,
                            &outcome.file_path,
                            outcome.packet_index,
                            disk_bytes.len() as u32,
                            "npcap",
                        );
                        if let Some(ref flow) = correlated.flow {
                            if let Some(pid) = flow.process_id {
                                queue_process_lineage_for_session(
                                    &session.session_id,
                                    pid,
                                    latest_procs_by_pid,
                                    persisted_iphelper_pids,
                                    pending_processes,
                                );
                            }
                        }
                        pending_batch.push(correlated);

                        if let Ok(mut metrics) = self.inner.live_metrics.lock() {
                            metrics.total_frames_ingested =
                                metrics.total_frames_ingested.saturating_add(1);
                            metrics.total_bytes_ingested = metrics
                                .total_bytes_ingested
                                .saturating_add(u64::from(orig_len));
                        }

                        // Always flush pending batch BEFORE marking evicted segments in SQLite!
                        if !outcome.evicted_files.is_empty()
                            || pending_batch.len() >= BATCH_MAX_SIZE
                        {
                            self.flush_live_batch(
                                pending_batch,
                                pending_processes,
                                &outcome.evicted_files,
                                settings.max_packet_rows,
                            );
                        }
                    }
                    Err(err) => {
                        self.record_and_emit_error(
                            app_handle,
                            format!("Ring-buffer write failed: {err}"),
                            false,
                        );
                    }
                }
                false
            }
            PipeEvent::AdapterStats {
                stats,
                sysmon_dropped,
            } => {
                session.adapters = stats.clone();
                if let Ok(mut metrics) = self.inner.live_metrics.lock() {
                    metrics.adapters = stats;
                    metrics.sysmon_dropped = sysmon_dropped;
                }
                let _ = self.inner.store.upsert_session(session);
                self.update_live_capture_rates();
                self.emit_stats_if_allowed(app_handle, false);
                false
            }
            PipeEvent::Sysmon(sys_ev) => {
                let _ = self.ingest_sysmon_alert(&sys_ev, Some(&session.session_id));
                if sys_ev.kind == SysmonEventKind::NetworkConnect {
                    if let Some(info) = sys_ev.to_connect_info() {
                        correlator.ingest_sysmon_connect(info);
                    }
                }
                if let Some(pid) = sys_ev.pid {
                    let proc_name = sys_ev
                        .image
                        .as_deref()
                        .and_then(|p| Path::new(p).file_name())
                        .map(|n| n.to_string_lossy().into_owned());
                    pending_processes.push(ProcessRecord {
                        record_id: Uuid::new_v4().to_string(),
                        session_id: session.session_id.clone(),
                        pid,
                        parent_pid: sys_ev.parent_pid,
                        exe_path: sys_ev.image,
                        name: proc_name,
                        username: sys_ev.user,
                        first_seen_ns: sys_ev.timestamp_ns,
                        last_seen_ns: sys_ev.timestamp_ns,
                        source: "sysmon".to_string(),
                        confidence: Confidence::Exact,
                    });
                }
                false
            }
            PipeEvent::Error { message, fatal } => {
                self.record_and_emit_error(app_handle, message, fatal);
                fatal
            }
        }
    }

    fn flush_live_batch(
        &self,
        pending_batch: &mut Vec<netpath_core::CorrelatedOutput>,
        pending_processes: &mut Vec<ProcessRecord>,
        evicted_files: &[String],
        max_packet_rows: u64,
    ) {
        let had_packets = !pending_batch.is_empty();
        if had_packets || !pending_processes.is_empty() {
            let _ = self.inner.store.flush_batch(pending_batch, pending_processes);
            pending_batch.clear();
            pending_processes.clear();
        }

        for evicted_path in evicted_files {
            let _ = self
                .inner
                .store
                .evict_pcap_file(evicted_path, &self.inner.os_user);
        }

        if had_packets {
            let _ = self.inner.store.enforce_packet_row_cap(max_packet_rows);
        }
    }

    fn record_and_emit_error(
        &self,
        app_handle: Option<&tauri::AppHandle>,
        message: String,
        fatal: bool,
    ) {
        if let Ok(mut metrics) = self.inner.live_metrics.lock() {
            metrics.last_error = Some(message.clone());
        }
        if let Some(app) = app_handle {
            let _ = app.emit("capture://error", CaptureErrorEvent { message, fatal });
        }
    }

    /// Gracefully stops any active live capture by sending `PipeControl::Stop` and draining IPC.
    pub async fn stop_capture(&self) -> Result<Option<CaptureSession>, CoreError> {
        let mut lifecycle = self.inner.capture_lifecycle.lock().await;
        let Some(mut handle) = lifecycle.take() else {
            return Ok(None);
        };

        if let Some(mut pipe_write) = handle.pipe_write.take() {
            let _ = tokio::time::timeout(
                STOP_CONTROL_TIMEOUT,
                write_frame(&mut pipe_write, &PipeControl::Stop),
            )
            .await;

            // Keep write half alive while worker finishes sending final stats; drop on timeout.
            match tokio::time::timeout(STOP_GRACE_TIMEOUT, &mut handle.ingest_task).await {
                Ok(join_res) => {
                    drop(pipe_write);
                    return Ok(join_res.ok().flatten());
                }
                Err(_) => {
                    drop(pipe_write);
                }
            }
        }

        if let Some(tx) = handle.force_stop_tx.take() {
            let _ = tx.send(());
        }

        let session = match tokio::time::timeout(STOP_GRACE_TIMEOUT, handle.ingest_task).await {
            Ok(join_res) => join_res.ok().flatten(),
            Err(_) => None,
        };
        Ok(session)
    }

    /// Lists audit log entries ordered newest first.
    pub fn list_audit_logs(&self, limit: Option<u32>) -> Result<Vec<AuditLogEntry>, CoreError> {
        self.inner.store.list_audit_logs(limit)
    }

    /// Reads persisted application settings.
    pub fn get_settings(&self) -> Result<AppSettings, CoreError> {
        self.inner.store.get_settings()
    }

    /// Validates, persists, and audits updated application settings.
    pub fn update_settings(&self, settings: AppSettings) -> Result<AppSettings, CoreError> {
        let prev = self.inner.store.get_settings()?;
        self.inner.store.save_settings(&settings)?;
        if prev.geoip_dir != settings.geoip_dir {
            if let Ok(mut guard) = self.inner.enrichment_engine.lock() {
                let updated_engine = Arc::new(EnrichmentEngine::new(
                    settings.geoip_dir.as_deref().map(PathBuf::from),
                ));
                *guard = (settings.geoip_dir.clone(), updated_engine);
            }
        }

        let privacy_changed = prev.privacy_mode != settings.privacy_mode;
        let action = if privacy_changed {
            "toggle_privacy"
        } else {
            "update_settings"
        };

        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: action.to_string(),
            details_json: serde_json::json!({
                "privacy_mode": settings.privacy_mode,
                "previous_privacy_mode": prev.privacy_mode,
                "pcap_segment_max_bytes": settings.pcap_segment_max_bytes,
                "pcap_max_segments": settings.pcap_max_segments,
                "max_packet_rows": settings.max_packet_rows,
                "in_ram_snaplen": settings.in_ram_snaplen,
                "record_socket_history": settings.record_socket_history,
                "online_enrichment_opt_in": settings.online_enrichment_opt_in,
                "geoip_dir": settings.geoip_dir,
                "traceroute_max_hops": settings.traceroute_max_hops,
                "traceroute_timeout_ms": settings.traceroute_timeout_ms,
            }),
        })?;

        Ok(settings)
    }

    /// Clears SQLite session/flow/packet data and deletes PCAPNG ring-buffer files when idle.
    pub async fn reset_session_data(&self) -> Result<(), CoreError> {
        let mut lifecycle = self.inner.capture_lifecycle.lock().await;
        if let Some(existing) = lifecycle.as_ref() {
            if !existing.ingest_task.is_finished() {
                return Err(CoreError::Capture(
                    "Cannot reset session data while live capture is active — stop capture first"
                        .to_string(),
                ));
            }
        }
        if let Some(finished) = lifecycle.take() {
            let _ = finished.ingest_task.await;
        }

        if self.inner.captures_dir.exists() {
            for entry in fs::read_dir(&self.inner.captures_dir)? {
                let path = entry?.path();
                if path.is_file()
                    && path
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("pcapng"))
                {
                    fs::remove_file(&path)?;
                }
            }
        }

        self.inner.store.reset_session_data()?;
        if let Ok(mut tracker) = self.inner.arp_tracker.lock() {
            *tracker = ArpConflictTracker::new();
        }
        if let Ok(mut lan) = self.inner.latest_lan.lock() {
            *lan = None;
        }
        if let Ok(mut metrics) = self.inner.live_metrics.lock() {
            metrics.session_sysmon_dropped.clear();
            metrics.adapters.clear();
            metrics.sysmon_dropped = 0;
        }

        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "reset_session_data".to_string(),
            details_json: serde_json::json!({
                "captures_dir": self.inner.captures_dir.to_string_lossy(),
            }),
        })?;

        Ok(())
    }

    fn current_enrichment_engine(&self, geoip_dir: Option<&str>) -> Arc<EnrichmentEngine> {
        if let Ok(mut guard) = self.inner.enrichment_engine.lock() {
            if guard.0.as_deref() == geoip_dir {
                return Arc::clone(&guard.1);
            }
            let next = Arc::new(EnrichmentEngine::new(geoip_dir.map(PathBuf::from)));
            *guard = (geoip_dir.map(str::to_string), Arc::clone(&next));
            return next;
        }
        Arc::new(EnrichmentEngine::new(geoip_dir.map(PathBuf::from)))
    }

    /// Discovers local gateways, ARP/NDP neighbors, and newly observed MAC conflicts.
    pub fn discover_lan(&self) -> Result<LanDiscoverySnapshot, CoreError> {
        let mut snapshot = discover_lan_state()?;
        let new_conflicts = if let Ok(mut tracker) = self.inner.arp_tracker.lock() {
            tracker.detect_conflicts(&snapshot.neighbors, snapshot.observed_at_ns)
        } else {
            Vec::new()
        };

        for conflict in &new_conflicts {
            self.inner.store.append_arp_conflict(conflict)?;
            let arp_enabled = self
                .inner
                .store
                .rule_enabled_map()
                .ok()
                .and_then(|m| m.get(RULE_ARP_MAC_FLIP).copied())
                .unwrap_or(true);
            if let Some(alert) = evaluate_arp_conflict(conflict, arp_enabled) {
                let _ = self.inner.store.upsert_alerts(&[alert]);
            }
            self.inner.store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user: self.inner.os_user.clone(),
                action: "arp_conflict_detected".to_string(),
                details_json: serde_json::json!({
                    "conflict_id": conflict.conflict_id,
                    "interface_alias": conflict.interface_alias,
                    "ip_address": conflict.ip_address,
                    "previous_mac": conflict.previous_mac,
                    "observed_mac": conflict.observed_mac,
                }),
            })?;
        }

        snapshot.arp_conflicts = self.inner.store.list_arp_conflicts(Some(50))?;
        if let Ok(mut latest) = self.inner.latest_lan.lock() {
            *latest = Some(snapshot.clone());
        }
        Ok(snapshot)
    }

    /// Executes an active ICMP/ICMPv6 traceroute + optional TCP reachability probe.
    pub async fn trace_route(
        &self,
        target: String,
        tcp_port: Option<u16>,
        session_id: Option<String>,
        flow_id: Option<String>,
    ) -> Result<RouteTrace, CoreError> {
        let trimmed = target.trim().to_string();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "Target IP or hostname cannot be empty".to_string(),
            ));
        }

        let _permit = self
            .inner
            .active_probe_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| CoreError::Platform(format!("Probe concurrency semaphore closed: {e}")))?;

        let settings = self.inner.store.get_settings()?;
        let engine = self.current_enrichment_engine(settings.geoip_dir.as_deref());
        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();

        tokio::task::spawn_blocking(move || {
            let (target_ip, target_host) = if let Ok(ip) = trimmed.parse::<IpAddr>() {
                (ip, None)
            } else {
                let port = tcp_port.unwrap_or(0);
                let mut addrs = (trimmed.as_str(), port)
                    .to_socket_addrs()
                    .map_err(|e| {
                        CoreError::InvalidConfig(format!(
                            "Could not resolve target hostname '{trimmed}': {e}"
                        ))
                    })?;
                let first = addrs.next().ok_or_else(|| {
                    CoreError::InvalidConfig(format!(
                        "No IP addresses resolved for hostname '{trimmed}'"
                    ))
                })?;
                (first.ip(), Some(trimmed.clone()))
            };

            let cfg = TracerouteConfig {
                max_hops: settings.traceroute_max_hops,
                timeout_ms: settings.traceroute_timeout_ms,
                tcp_probe_port: tcp_port,
                ..TracerouteConfig::default()
            };
            let trace =
                traceroute_target(target_ip, target_host, session_id, flow_id, &cfg, &engine)?;
            store.save_route_trace(&trace)?;
            store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user,
                action: "trace_route".to_string(),
                details_json: serde_json::json!({
                    "trace_id": trace.trace_id,
                    "target_ip": trace.target_ip,
                    "target_host": trace.target_host,
                    "tcp_probe_port": trace.tcp_probe_port,
                    "tcp_reachable": trace.tcp_reachable,
                    "reached_target": trace.reached_target,
                    "hop_count": trace.hops.len(),
                }),
            })?;
            Ok(trace)
        })
        .await
        .map_err(|e| CoreError::Platform(format!("Traceroute worker failed: {e}")))?
    }

    /// Lists recent persisted route traces ordered newest-first.
    pub fn list_route_traces(&self, limit: Option<u32>) -> Result<Vec<RouteTrace>, CoreError> {
        self.inner.store.list_route_traces(limit)
    }

    /// Fetches a single route trace and its ordered hops by ID.
    pub fn get_route_trace(&self, trace_id: &str) -> Result<Option<RouteTrace>, CoreError> {
        self.inner.store.get_route_trace(trace_id)
    }

    /// Enriches a public IP using RDAP + RIPEstat when explicit opt-in is enabled.
    pub async fn enrich_ip_online(&self, ip: String) -> Result<GeoRecord, CoreError> {
        let ip_addr: IpAddr = ip
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidConfig(format!("Invalid IP address '{ip}'")))?;

        let _permit = self
            .inner
            .active_probe_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| CoreError::Platform(format!("Probe concurrency semaphore closed: {e}")))?;

        let settings = self.inner.store.get_settings()?;
        if !settings.online_enrichment_opt_in {
            return Err(CoreError::InvalidConfig(
                "Online RDAP/RIPEstat enrichment is disabled — enable opt-in in Settings first"
                    .to_string(),
            ));
        }
        if !is_public_routable(ip_addr) {
            return Err(CoreError::InvalidConfig(format!(
                "Refusing external online lookup for non-routable IP {ip_addr}"
            )));
        }

        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();
        tokio::task::spawn_blocking(move || {
            let (geo, rdns) = enrich_online_rdap_ripestat(ip_addr, None, None)?;
            store.upsert_geo_record(&geo)?;
            store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user,
                action: "online_lookup".to_string(),
                details_json: serde_json::json!({
                    "provider": "rdap+ripestat",
                    "ip": geo.ip,
                    "rdns": rdns,
                    "asn": geo.asn,
                    "country": geo.country,
                    "source": geo.source,
                }),
            })?;
            Ok(geo)
        })
        .await
        .map_err(|e| CoreError::Platform(format!("Online enrichment task failed: {e}")))?
    }

    /// Queries external RIPE Atlas traceroute measurements when explicit opt-in is enabled.
    pub async fn query_ripe_atlas(
        &self,
        target_ip: String,
        local_trace_id: Option<String>,
    ) -> Result<Vec<RouteTrace>, CoreError> {
        let ip_addr: IpAddr = target_ip
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidConfig(format!("Invalid IP address '{target_ip}'")))?;

        let _permit = self
            .inner
            .active_probe_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| CoreError::Platform(format!("Probe concurrency semaphore closed: {e}")))?;

        let settings = self.inner.store.get_settings()?;
        if !settings.online_enrichment_opt_in {
            return Err(CoreError::InvalidConfig(
                "Online RIPE Atlas queries are disabled — enable opt-in in Settings first"
                    .to_string(),
            ));
        }
        if !is_public_routable(ip_addr) {
            return Err(CoreError::InvalidConfig(format!(
                "Refusing external RIPE Atlas query for non-routable IP {ip_addr}"
            )));
        }

        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();
        tokio::task::spawn_blocking(move || {
            let mut traces = query_ripe_atlas_for_target(
                ip_addr,
                None,
                settings.ripe_atlas_api_key.as_deref(),
            )?;
            let local_opt = match local_trace_id.as_deref() {
                Some(id) => store.get_route_trace(id)?,
                None => None,
            };

            for atlas_trace in &mut traces {
                if let Some(local) = local_opt.as_ref() {
                    let (diverged, note) = detect_trace_divergence(local, atlas_trace);
                    atlas_trace.asymmetric_divergence = diverged;
                    atlas_trace.divergence_note = note;
                }
                store.save_route_trace(atlas_trace)?;
            }

            store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user,
                action: "online_lookup".to_string(),
                details_json: serde_json::json!({
                    "provider": "ripe_atlas",
                    "target_ip": ip_addr.to_string(),
                    "local_trace_id": local_trace_id,
                    "measurements_found": traces.len(),
                    "any_divergence": traces.iter().any(|t| t.asymmetric_divergence),
                }),
            })?;
            Ok(traces)
        })
        .await
        .map_err(|e| CoreError::Platform(format!("RIPE Atlas query task failed: {e}")))?
    }

    /// Synthesizes the multi-layer Physical/Network/Service topology graph from observed evidence.
    pub fn get_topology(&self, session_id: Option<&str>) -> Result<TopologyGraph, CoreError> {
        let lan_cached = self
            .inner
            .latest_lan
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let lan = match lan_cached {
            Some(snapshot) => Some(snapshot),
            None => self.discover_lan().ok(),
        };

        let adapters = self.snapshot_adapters_for_topology();
        let traces = self.inner.store.list_route_traces(Some(20))?;
        let flows = self.inner.store.list_flows(
            session_id,
            &FlowFilter {
                limit: Some(150),
                ..Default::default()
            },
        )?;
        let geo_records = self.inner.store.list_geo_records()?;
        let geo_by_ip: HashMap<String, GeoRecord> = geo_records
            .into_iter()
            .map(|g| (g.ip.clone(), g))
            .collect();
        let l2_discoveries = self.inner.store.list_l2_discoveries(session_id)?;
        let snmp_devices = self.inner.store.list_snmp_devices()?;
        let device_interfaces = self.inner.store.list_device_interfaces(None)?;
        let inventory_assets = self.inner.store.list_inventory_assets()?;
        let arp_conflicts = self.inner.store.list_arp_conflicts(Some(50))?;
        let hostname = std::env::var("COMPUTERNAME").ok();

        let graph = build_topology_graph(&TopologyBuildInput {
            adapters: &adapters,
            lan: lan.as_ref(),
            traces: &traces,
            flows: &flows,
            geo_by_ip: &geo_by_ip,
            arp_conflicts: &arp_conflicts,
            l2_discoveries: &l2_discoveries,
            snmp_devices: &snmp_devices,
            device_interfaces: &device_interfaces,
            inventory_assets: &inventory_assets,
            hostname: hostname.as_deref(),
        });
        self.inner
            .store
            .replace_topology_snapshot(&graph.devices, &graph.links)?;
        Ok(graph)
    }

    fn snapshot_adapters_for_topology(&self) -> Vec<AdapterInfo> {
        let (cached, if_throughputs) = match self.inner.telemetry.lock() {
            Ok(cache) => (cache.cached_adapters.clone(), cache.if_throughputs.clone()),
            Err(_) => (Vec::new(), Vec::new()),
        };
        if !cached.is_empty() {
            return cached;
        }
        let (ips, macs) = list_local_ips_and_macs().unwrap_or_default();
        let ip_strings: Vec<String> = ips.into_iter().map(|ip| ip.to_string()).collect();
        let first_mac = macs.into_iter().next();

        if if_throughputs.is_empty() {
            return vec![AdapterInfo {
                id: "local-nic-0".to_string(),
                name: "Primary Interface".to_string(),
                description: None,
                link_type: LinkType::Ethernet,
                raw_link_type: 1,
                supported: true,
                is_loopback: false,
                is_up: true,
                mac_address: first_mac,
                ip_addresses: ip_strings,
            }];
        }

        if_throughputs
            .into_iter()
            .enumerate()
            .map(|(idx, iface)| AdapterInfo {
                id: format!("if-{}", iface.interface_luid),
                name: iface.alias.clone(),
                description: iface.description.clone(),
                link_type: LinkType::Ethernet,
                raw_link_type: 1,
                supported: true,
                is_loopback: iface.alias.to_ascii_lowercase().contains("loopback"),
                is_up: iface.oper_status.eq_ignore_ascii_case("Up"),
                mac_address: if idx == 0 { first_mac.clone() } else { None },
                ip_addresses: if idx == 0 {
                    ip_strings.clone()
                } else {
                    Vec::new()
                },
            })
            .collect()
    }

    /// Returns embedded estimated submarine cable paths for map/UI overlays.
    pub fn get_submarine_cables(&self) -> Vec<SubmarineCable> {
        submarine_cables().to_vec()
    }

    /// Lists passive LLDP/CDP discovery events optionally filtered by `session_id`.
    pub fn list_l2_discoveries(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<L2DiscoveryEvent>, CoreError> {
        self.inner.store.list_l2_discoveries(session_id)
    }

    /// Saves or updates an explicit SNMPv2c target (masking credentials in audit logs).
    pub fn save_snmp_target(
        &self,
        mut target: SnmpTargetConfig,
    ) -> Result<SnmpTargetConfig, CoreError> {
        target.host = target.host.trim().to_string();
        if target.host.is_empty() {
            return Err(CoreError::InvalidConfig(
                "SNMP target host cannot be empty".to_string(),
            ));
        }
        if target.port == 0 {
            return Err(CoreError::InvalidConfig(
                "SNMP UDP port must be between 1 and 65535".to_string(),
            ));
        }
        if target.community.is_empty() {
            return Err(CoreError::InvalidConfig(
                "SNMP community string cannot be empty".to_string(),
            ));
        }
        if target.target_id.trim().is_empty() {
            target.target_id = Uuid::new_v4().to_string();
        }
        target.timeout_ms = target.timeout_ms.clamp(100, 10_000);

        self.inner.store.save_snmp_target(&target)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "snmp_target_saved".to_string(),
            details_json: serde_json::json!({
                "target_id": target.target_id,
                "host": target.host,
                "port": target.port,
                "label": target.label,
                "enabled": target.enabled,
                "community_masked": "***",
            }),
        })?;

        Ok(target)
    }

    /// Lists all configured SNMPv2c targets.
    pub fn list_snmp_targets(&self) -> Result<Vec<SnmpTargetConfig>, CoreError> {
        self.inner.store.list_snmp_targets()
    }

    /// Deletes an SNMPv2c target by ID.
    pub fn delete_snmp_target(&self, target_id: &str) -> Result<(), CoreError> {
        self.inner.store.delete_snmp_target(target_id)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "snmp_target_deleted".to_string(),
            details_json: serde_json::json!({
                "target_id": target_id,
            }),
        })?;
        Ok(())
    }

    /// Polls an explicitly configured SNMPv2c target and records device interfaces and status.
    pub async fn poll_snmp_target(&self, target_id: String) -> Result<SnmpPollResult, CoreError> {
        let _permit = self
            .inner
            .active_probe_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| CoreError::Platform(format!("Probe concurrency semaphore closed: {e}")))?;

        let target = self
            .inner
            .store
            .get_snmp_target(&target_id)?
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!("Unknown SNMP target '{target_id}'"))
            })?;
        if !target.enabled {
            return Err(CoreError::InvalidConfig(format!(
                "SNMP target '{}' is currently disabled",
                target.host
            )));
        }

        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();
        tokio::task::spawn_blocking(move || {
            let res = core_poll_snmp_target(&target)?;
            store.record_snmp_poll_result(&res)?;
            store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user,
                action: "snmp_poll".to_string(),
                details_json: serde_json::json!({
                    "target_id": res.target_id,
                    "host": target.host,
                    "port": target.port,
                    "device_name": res.device.name,
                    "interfaces_polled": res.interfaces.len(),
                    "lldp_neighbors": res.lldp_neighbors.len(),
                    "community_masked": "***",
                }),
            })?;
            Ok(res)
        })
        .await
        .map_err(|e| CoreError::Platform(format!("SNMP poll worker failed: {e}")))?
    }

    /// Imports a local CSV or JSON asset inventory manifest.
    pub fn import_inventory_file(&self, path: &Path) -> Result<Vec<InventoryAsset>, CoreError> {
        let assets = parse_inventory_file(path)?;
        self.inner.store.replace_inventory_assets(&assets)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "inventory_import".to_string(),
            details_json: serde_json::json!({
                "path": path.to_string_lossy(),
                "asset_count": assets.len(),
            }),
        })?;
        Ok(assets)
    }

    /// Lists persisted CMDB / asset inventory records.
    pub fn list_inventory_assets(&self) -> Result<Vec<InventoryAsset>, CoreError> {
        self.inner.store.list_inventory_assets()
    }

    /// Lists polled `IF-MIB` interfaces for `device_id`.
    pub fn list_device_interfaces(&self, device_id: &str) -> Result<Vec<DeviceInterface>, CoreError> {
        self.inner.store.list_device_interfaces(Some(device_id))
    }

    /// Evaluates a single Sysmon event and persists any resulting alert.
    pub fn ingest_sysmon_alert(
        &self,
        sys_ev: &SysmonEvent,
        session_id: Option<&str>,
    ) -> Result<Option<AlertRecord>, CoreError> {
        let enabled = self
            .inner
            .store
            .rule_enabled_map()?
            .get(RULE_SYSMON_CORRELATION)
            .copied()
            .unwrap_or(true);
        let Some(alert) = evaluate_sysmon_event(sys_ev, session_id, enabled) else {
            return Ok(None);
        };
        self.inner
            .store
            .upsert_alerts(std::slice::from_ref(&alert))?;
        Ok(Some(alert))
    }

    /// Queries persisted Stage 4 security alerts.
    pub fn list_alerts(&self, filter: Option<AlertFilter>) -> Result<Vec<AlertRecord>, CoreError> {
        self.inner.store.list_alerts(&filter.unwrap_or_default())
    }

    /// Updates an alert's triage status and optional analyst note, recording an audit entry.
    pub fn update_alert_status(
        &self,
        alert_id: &str,
        status: AlertStatus,
        analyst_note: Option<&str>,
    ) -> Result<AlertRecord, CoreError> {
        let updated = self
            .inner
            .store
            .update_alert_status(alert_id, status, analyst_note, now_ns())?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "alert_status_updated".to_string(),
            details_json: serde_json::json!({
                "alert_id": updated.alert_id,
                "rule_id": updated.rule_id,
                "status": updated.status,
                "has_note": updated.analyst_note.is_some(),
            }),
        })?;
        Ok(updated)
    }

    /// Evaluates built-in native & behavioral rules over persisted telemetry and updates baselines.
    pub fn run_detection_scan(&self, session_id: Option<&str>) -> Result<Vec<AlertRecord>, CoreError> {
        let flows = self.inner.store.list_flows(
            session_id,
            &FlowFilter {
                limit: Some(5_000),
                ..Default::default()
            },
        )?;
        let dns_events = self.inner.store.list_dns_events(session_id, Some(5_000))?;
        let tls_sessions = self.inner.store.list_tls_sessions(session_id, Some(5_000))?;
        let http_requests = self.inner.store.list_http_requests(session_id, Some(5_000))?;
        let arp_conflicts = self.inner.store.list_arp_conflicts(Some(500))?;
        let existing_baselines = self.inner.store.list_host_baselines()?;
        let rule_enabled = self.inner.store.rule_enabled_map()?;

        let out = evaluate_detection(&DetectionInput {
            session_id,
            flows: &flows,
            dns_events: &dns_events,
            tls_sessions: &tls_sessions,
            http_requests: &http_requests,
            arp_conflicts: &arp_conflicts,
            sysmon_events: &[],
            existing_baselines: &existing_baselines,
            rule_enabled: &rule_enabled,
            now_ns: now_ns(),
        });

        self.inner
            .store
            .upsert_host_baselines(&out.updated_baselines)?;
        let count = self.inner.store.upsert_alerts(&out.alerts)?;

        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "detection_scan".to_string(),
            details_json: serde_json::json!({
                "session_id": session_id,
                "flows_scanned": flows.len(),
                "dns_scanned": dns_events.len(),
                "alerts_upserted": count,
            }),
        })?;

        self.inner.store.list_alerts(&AlertFilter {
            session_id: session_id.map(str::to_string),
            limit: Some(500),
            ..Default::default()
        })
    }

    /// Lists all built-in detection rules merged with persisted enable/disable overrides.
    pub fn list_detection_rules(&self) -> Result<Vec<DetectionRule>, CoreError> {
        self.inner.store.list_detection_rules()
    }

    /// Enables or disables a built-in detection rule and writes an audit record.
    pub fn set_detection_rule_enabled(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> Result<DetectionRule, CoreError> {
        let rule = self
            .inner
            .store
            .set_rule_enabled(rule_id, enabled, now_ns())?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "detection_rule_toggled".to_string(),
            details_json: serde_json::json!({
                "rule_id": rule.rule_id,
                "enabled": rule.enabled,
            }),
        })?;
        Ok(rule)
    }

    /// Reports current availability of optional external Suricata and Zeek executables.
    pub fn get_ids_availability(&self) -> Result<ExternalIdsAvailability, CoreError> {
        let settings = self.inner.store.get_settings()?;
        Ok(detect_external_ids_availability(
            settings.suricata_path_override.as_deref(),
            settings.zeek_path_override.as_deref(),
        ))
    }

    /// Imports alerts from a local Suricata `eve.json` or Zeek log (`notice`, `dns`, `ssl`).
    pub fn import_ids_log_file(
        &self,
        path: &Path,
        engine: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<IdsImportResult, CoreError> {
        if !path.is_file() {
            return Err(CoreError::InvalidConfig(format!(
                "IDS log file not found: {}",
                path.display()
            )));
        }
        let chosen = engine
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| detect_ids_log_format(path));

        let res = match chosen.as_str() {
            "suricata" => parse_suricata_eve_file(path, session_id)?,
            "zeek" => parse_zeek_log_file(path, session_id)?,
            other => {
                return Err(CoreError::InvalidConfig(format!(
                    "Unsupported IDS log engine '{other}' (expected 'suricata' or 'zeek')"
                )));
            }
        };

        self.inner.store.upsert_alerts(&res.alerts)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "ids_log_import".to_string(),
            details_json: serde_json::json!({
                "engine": chosen,
                "path": path.to_string_lossy(),
                "alerts_imported": res.alerts_imported,
                "skipped_lines": res.skipped_lines,
                "session_id": session_id,
            }),
        })?;
        Ok(res)
    }

    /// Runs optional external Suricata or Zeek CLI analysis over a session's PCAP file.
    pub async fn run_external_ids_on_session(
        &self,
        engine: String,
        session_id: String,
    ) -> Result<IdsImportResult, CoreError> {
        let settings = self.inner.store.get_settings()?;
        let session = self
            .inner
            .store
            .get_session(&session_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Session '{session_id}' not found")))?;
        let pcap_path = session
            .source_file_path
            .as_deref()
            .map(PathBuf::from)
            .ok_or_else(|| {
                CoreError::InvalidConfig(
                    "Selected session has no imported PCAP source file path".to_string(),
                )
            })?;

        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();
        let engine_norm = engine.trim().to_ascii_lowercase();
        let sid_clone = session_id.clone();

        tokio::task::spawn_blocking(move || {
            let res = match engine_norm.as_str() {
                "suricata" => run_suricata_on_pcap(
                    &pcap_path,
                    Some(&sid_clone),
                    settings.suricata_path_override.as_deref(),
                    settings.suricata_rules_path.as_deref(),
                    None,
                )?,
                "zeek" => run_zeek_on_pcap(
                    &pcap_path,
                    Some(&sid_clone),
                    settings.zeek_path_override.as_deref(),
                    None,
                )?,
                other => {
                    return Err(CoreError::InvalidConfig(format!(
                        "Unsupported external IDS engine '{other}'"
                    )));
                }
            };
            store.upsert_alerts(&res.alerts)?;
            store.append_audit(&AuditLogEntry {
                audit_id: Uuid::new_v4().to_string(),
                timestamp_ns: now_ns(),
                os_user,
                action: "external_ids_scan".to_string(),
                details_json: serde_json::json!({
                    "engine": engine_norm,
                    "session_id": sid_clone,
                    "alerts_imported": res.alerts_imported,
                    "skipped_lines": res.skipped_lines,
                }),
            })?;
            Ok(res)
        })
        .await
        .map_err(|e| CoreError::Platform(format!("External IDS task failed: {e}")))?
    }

    /// Lists learned per-host outbound traffic baselines.
    pub fn list_host_baselines(&self) -> Result<Vec<HostBaseline>, CoreError> {
        self.inner.store.list_host_baselines()
    }

    /// Imports an offline Tor exit / VPN / proxy IP or CIDR list into SQLite.
    pub fn import_anonymizer_list(
        &self,
        path: &Path,
        default_kind: Option<AnonymizerKind>,
    ) -> Result<Vec<AnonymizerEntry>, CoreError> {
        let entries = parse_anonymizer_list_file(path, default_kind)?;
        self.inner.store.replace_anonymizer_entries(&entries)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "anonymizer_list_import".to_string(),
            details_json: serde_json::json!({
                "path": path.to_string_lossy(),
                "entries_imported": entries.len(),
            }),
        })?;
        Ok(entries)
    }

    /// Lists imported anonymizer / Tor exit / VPN list entries.
    pub fn list_anonymizer_entries(&self) -> Result<Vec<AnonymizerEntry>, CoreError> {
        self.inner.store.list_anonymizer_entries()
    }

    /// Imports local CSV/JSON file-access / Sysmon Event 11 metadata events.
    pub fn import_file_access_log(&self, path: &Path) -> Result<Vec<FileAccessEvent>, CoreError> {
        let events = parse_file_access_log(path)?;
        self.inner.store.append_file_access_events(&events)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "file_access_import".to_string(),
            details_json: serde_json::json!({
                "path": path.to_string_lossy(),
                "events_imported": events.len(),
            }),
        })?;
        Ok(events)
    }

    /// Lists imported file-access metadata events.
    pub fn list_file_access_events(
        &self,
        limit: Option<u32>,
    ) -> Result<Vec<FileAccessEvent>, CoreError> {
        self.inner.store.list_file_access_events(limit)
    }

    /// Computes multi-hop ANON TRACE visibility reports (never claims false deanonymization).
    pub fn list_anon_traces(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<AnonTraceReport>, CoreError> {
        let flows = self.inner.store.list_flows(
            session_id,
            &FlowFilter {
                limit: Some(5_000),
                ..Default::default()
            },
        )?;
        let dns_events = self.inner.store.list_dns_events(session_id, Some(5_000))?;
        let processes = self.inner.store.list_processes(session_id)?;
        let geo_by_ip: HashMap<String, GeoRecord> = self
            .inner
            .store
            .list_geo_records()?
            .into_iter()
            .map(|g| (g.ip.clone(), g))
            .collect();
        let baselines = self.inner.store.list_host_baselines()?;
        let anonymizer_entries = self.inner.store.list_anonymizer_entries()?;
        let file_events = self.inner.store.list_file_access_events(Some(2_000))?;

        Ok(build_anon_traces(&Stage5Input {
            flows: &flows,
            dns_events: &dns_events,
            processes: &processes,
            geo_by_ip: &geo_by_ip,
            baselines: &baselines,
            anonymizer_entries: &anonymizer_entries,
            file_events: &file_events,
        }))
    }

    /// Computes ranked data-leak / large outbound transfer incidents correlated with file metadata.
    pub fn list_data_leak_incidents(
        &self,
        filter: Option<LeakReportFilter>,
    ) -> Result<Vec<DataLeakIncident>, CoreError> {
        let sid = filter.as_ref().and_then(|f| f.session_id.as_deref());
        let flows = self.inner.store.list_flows(
            sid,
            &FlowFilter {
                limit: Some(5_000),
                ..Default::default()
            },
        )?;
        let dns_events = self.inner.store.list_dns_events(sid, Some(5_000))?;
        let processes = self.inner.store.list_processes(sid)?;
        let geo_by_ip: HashMap<String, GeoRecord> = self
            .inner
            .store
            .list_geo_records()?
            .into_iter()
            .map(|g| (g.ip.clone(), g))
            .collect();
        let baselines = self.inner.store.list_host_baselines()?;
        let anonymizer_entries = self.inner.store.list_anonymizer_entries()?;
        let file_events = self.inner.store.list_file_access_events(Some(2_000))?;

        Ok(build_data_leak_incidents(
            &Stage5Input {
                flows: &flows,
                dns_events: &dns_events,
                processes: &processes,
                geo_by_ip: &geo_by_ip,
                baselines: &baselines,
                anonymizer_entries: &anonymizer_entries,
                file_events: &file_events,
            },
            filter.as_ref(),
        ))
    }

    /// Lists all tracked incidents with chronological replay timelines.
    pub fn list_incidents(&self) -> Result<Vec<IncidentRecord>, CoreError> {
        self.inner.store.list_incidents()
    }

    /// Creates a new incident and attaches a topology-derived blast radius when `target_ip` matches a device.
    pub fn create_incident(
        &self,
        title: String,
        summary: String,
        severity: AlertSeverity,
        target_ip: Option<String>,
        linked_alert_id: Option<String>,
    ) -> Result<IncidentRecord, CoreError> {
        let trimmed_title = title.trim().to_string();
        if trimmed_title.is_empty() {
            return Err(CoreError::InvalidConfig(
                "Incident title cannot be empty".to_string(),
            ));
        }
        let ts = now_ns();
        let id = Uuid::new_v4().to_string();
        let target = target_ip
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let blast_radius = target.as_deref().and_then(|ip| {
            self.get_topology(None)
                .ok()
                .and_then(|graph| core_compute_blast_radius(ip, &graph))
        });
        let affected_device_ids = blast_radius
            .as_ref()
            .map(|b| vec![b.root_device_id.clone()])
            .unwrap_or_default();

        let incident = IncidentRecord {
            incident_id: id.clone(),
            title: trimmed_title.clone(),
            summary: summary.trim().to_string(),
            severity,
            status: IncidentStatus::Open,
            target_ip: target,
            affected_device_ids,
            affected_flow_ids: Vec::new(),
            linked_alert_ids: linked_alert_id.into_iter().collect(),
            commit_refs: Vec::new(),
            external_refs: Vec::new(),
            postmortem_note: None,
            blast_radius,
            created_at_ns: ts,
            updated_at_ns: ts,
            resolved_at_ns: None,
            timeline: vec![IncidentTimelineEvent {
                event_id: Uuid::new_v4().to_string(),
                incident_id: id,
                timestamp_ns: ts,
                kind: IncidentEventKind::Detected,
                actor: self.inner.os_user.clone(),
                message: format!("Incident created: {trimmed_title}"),
                reference_id: None,
            }],
        };
        self.inner.store.upsert_incident(&incident)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: ts,
            os_user: self.inner.os_user.clone(),
            action: "incident_created".to_string(),
            details_json: serde_json::json!({
                "incident_id": incident.incident_id,
                "severity": incident.severity,
                "target_ip": incident.target_ip,
            }),
        })?;
        Ok(incident)
    }

    /// Transitions an incident lifecycle state and records a timeline event.
    pub fn update_incident_status(
        &self,
        incident_id: &str,
        status: IncidentStatus,
        note: Option<&str>,
    ) -> Result<IncidentRecord, CoreError> {
        let mut inc = self
            .inner
            .store
            .get_incident(incident_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Incident '{incident_id}' not found")))?;
        let ts = now_ns();
        inc.status = status;
        inc.updated_at_ns = ts;
        if status == IncidentStatus::Resolved {
            inc.resolved_at_ns = Some(ts);
        }
        let kind = if status == IncidentStatus::Resolved {
            IncidentEventKind::Recovered
        } else if status == IncidentStatus::Acknowledged {
            IncidentEventKind::Acknowledged
        } else {
            IncidentEventKind::StatusChange
        };
        let msg = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Status changed to {status:?}"));
        inc.timeline.push(IncidentTimelineEvent {
            event_id: Uuid::new_v4().to_string(),
            incident_id: inc.incident_id.clone(),
            timestamp_ns: ts,
            kind,
            actor: self.inner.os_user.clone(),
            message: msg,
            reference_id: None,
        });
        self.inner.store.upsert_incident(&inc)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: ts,
            os_user: self.inner.os_user.clone(),
            action: "incident_status_updated".to_string(),
            details_json: serde_json::json!({
                "incident_id": inc.incident_id,
                "status": inc.status,
            }),
        })?;
        Ok(inc)
    }

    /// Appends a timeline note/step to an existing incident.
    pub fn add_incident_note(
        &self,
        incident_id: &str,
        message: &str,
        kind: Option<IncidentEventKind>,
        reference_id: Option<&str>,
    ) -> Result<IncidentRecord, CoreError> {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "Timeline note cannot be empty".to_string(),
            ));
        }
        let mut inc = self
            .inner
            .store
            .get_incident(incident_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Incident '{incident_id}' not found")))?;
        let ts = now_ns();
        inc.updated_at_ns = ts;
        inc.timeline.push(IncidentTimelineEvent {
            event_id: Uuid::new_v4().to_string(),
            incident_id: inc.incident_id.clone(),
            timestamp_ns: ts,
            kind: kind.unwrap_or(IncidentEventKind::Note),
            actor: self.inner.os_user.clone(),
            message: trimmed.to_string(),
            reference_id: reference_id.map(str::to_string),
        });
        self.inner.store.upsert_incident(&inc)?;
        Ok(inc)
    }

    /// Saves a postmortem note and records a postmortem entry in the replay timeline.
    pub fn save_incident_postmortem(
        &self,
        incident_id: &str,
        postmortem_note: &str,
    ) -> Result<IncidentRecord, CoreError> {
        let mut inc = self
            .inner
            .store
            .get_incident(incident_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Incident '{incident_id}' not found")))?;
        let ts = now_ns();
        let trimmed = postmortem_note.trim();
        inc.postmortem_note = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        inc.updated_at_ns = ts;
        inc.timeline.push(IncidentTimelineEvent {
            event_id: Uuid::new_v4().to_string(),
            incident_id: inc.incident_id.clone(),
            timestamp_ns: ts,
            kind: IncidentEventKind::Postmortem,
            actor: self.inner.os_user.clone(),
            message: "Postmortem updated.".to_string(),
            reference_id: None,
        });
        self.inner.store.upsert_incident(&inc)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: ts,
            os_user: self.inner.os_user.clone(),
            action: "incident_postmortem_saved".to_string(),
            details_json: serde_json::json!({ "incident_id": inc.incident_id }),
        })?;
        Ok(inc)
    }

    /// Executes a dual ICMP + TCP outage confirmation probe, opening an incident when degraded/unreachable.
    pub async fn check_target_outage(
        &self,
        target_ip: String,
        tcp_port: Option<u16>,
    ) -> Result<OutageCheckResult, CoreError> {
        let parsed: IpAddr = target_ip
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidConfig(format!("Invalid IP address '{target_ip}'")))?;
        let settings = self.inner.store.get_settings()?;
        let timeout_ms = settings.traceroute_timeout_ms.min(2_500);
        let st = self.clone();
        let result = tokio::task::spawn_blocking(move || run_dual_outage_check(parsed, tcp_port, timeout_ms))
            .await
            .map_err(|e| CoreError::Platform(format!("Outage check task failed: {e}")))??;

        if matches!(
            result.status,
            OutageHealthStatus::Unreachable | OutageHealthStatus::Degraded
        ) {
            let sev = if result.status == OutageHealthStatus::Unreachable {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Medium
            };
            let title = format!("Outage Alert: {}", result.target_ip);
            let _ = st.create_incident(
                title,
                result.diagnosis.clone(),
                sev,
                Some(result.target_ip.clone()),
                None,
            );
        }
        st.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: st.inner.os_user.clone(),
            action: "outage_check".to_string(),
            details_json: serde_json::json!({
                "target_ip": result.target_ip,
                "tcp_port": result.tcp_port,
                "status": result.status,
                "icmp_reachable": result.icmp_reachable,
                "tcp_reachable": result.tcp_reachable,
            }),
        })?;
        Ok(result)
    }

    /// Computes downstream topology blast radius for a device ID, IP, or name.
    pub fn compute_blast_radius(
        &self,
        device_id_or_ip: &str,
    ) -> Result<Option<BlastRadiusSummary>, CoreError> {
        let graph = self.get_topology(None)?;
        Ok(core_compute_blast_radius(device_id_or_ip, &graph))
    }

    /// Saves an explicit opt-in integration config while masking tokens/webhook URLs in audit logs.
    pub fn save_integration(
        &self,
        mut cfg: IntegrationConfig,
    ) -> Result<IntegrationConfig, CoreError> {
        cfg.name = cfg.name.trim().to_string();
        if cfg.name.is_empty() {
            return Err(CoreError::InvalidConfig(
                "Integration name cannot be empty".to_string(),
            ));
        }
        if cfg.integration_id.trim().is_empty() {
            cfg.integration_id = Uuid::new_v4().to_string();
        }
        self.inner.store.save_integration(&cfg)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "integration_saved".to_string(),
            details_json: serde_json::json!({
                "integration_id": cfg.integration_id,
                "kind": cfg.kind,
                "name": cfg.name,
                "read_only": cfg.read_only,
                "secret_masked": "***",
            }),
        })?;
        Ok(cfg)
    }

    /// Lists configured opt-in integrations.
    pub fn list_integrations(&self) -> Result<Vec<IntegrationConfig>, CoreError> {
        self.inner.store.list_integrations()
    }

    /// Deletes a configured integration.
    pub fn delete_integration(&self, integration_id: &str) -> Result<(), CoreError> {
        self.inner.store.delete_integration(integration_id)?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "integration_deleted".to_string(),
            details_json: serde_json::json!({ "integration_id": integration_id }),
        })?;
        Ok(())
    }

    /// Runs an explicit read-only sync against GitHub, PagerDuty, or Jira and optionally links results to an incident.
    pub async fn sync_integration(
        &self,
        integration_id: String,
        incident_id: Option<String>,
    ) -> Result<IntegrationSyncResult, CoreError> {
        let cfg = self
            .inner
            .store
            .get_integration(&integration_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Integration '{integration_id}' not found")))?;
        let store = self.inner.store.clone();
        let os_user = self.inner.os_user.clone();
        let cfg_clone = cfg.clone();
        let res = tokio::task::spawn_blocking(move || sync_readonly_integration(&cfg_clone))
            .await
            .map_err(|e| CoreError::Platform(format!("Integration sync task failed: {e}")))??;

        store.update_integration_sync_status(&cfg.integration_id, res.synced_at_ns, &res.summary)?;
        if let Some(inc_id) = incident_id.as_deref() {
            if let Some(mut inc) = store.get_incident(inc_id)? {
                for c in &res.commits {
                    if !inc.commit_refs.iter().any(|existing| existing.sha == c.sha) {
                        inc.commit_refs.push(c.clone());
                    }
                }
                for r in &res.external_refs {
                    if !inc.external_refs.contains(r) {
                        inc.external_refs.push(r.clone());
                    }
                }
                inc.updated_at_ns = res.synced_at_ns;
                inc.timeline.push(IncidentTimelineEvent {
                    event_id: Uuid::new_v4().to_string(),
                    incident_id: inc.incident_id.clone(),
                    timestamp_ns: res.synced_at_ns,
                    kind: if !res.commits.is_empty() {
                        IncidentEventKind::CommitLink
                    } else {
                        IncidentEventKind::IntegrationSync
                    },
                    actor: cfg.name.clone(),
                    message: res.summary.clone(),
                    reference_id: Some(cfg.integration_id.clone()),
                });
                store.upsert_incident(&inc)?;
            }
        }
        store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: res.synced_at_ns,
            os_user,
            action: "integration_sync".to_string(),
            details_json: serde_json::json!({
                "integration_id": cfg.integration_id,
                "kind": cfg.kind,
                "items_fetched": res.items_fetched,
                "incident_id": incident_id,
                "secret_masked": "***",
            }),
        })?;
        Ok(res)
    }

    /// Explicitly exports an incident summary to a configured Slack/Teams webhook URL.
    pub async fn export_incident_webhook(
        &self,
        integration_id: String,
        incident_id: String,
    ) -> Result<String, CoreError> {
        let cfg = self
            .inner
            .store
            .get_integration(&integration_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Integration '{integration_id}' not found")))?;
        let inc = self
            .inner
            .store
            .get_incident(&incident_id)?
            .ok_or_else(|| CoreError::InvalidConfig(format!("Incident '{incident_id}' not found")))?;
        let cfg_clone = cfg.clone();
        let inc_clone = inc.clone();
        let msg = tokio::task::spawn_blocking(move || send_incident_webhook(&cfg_clone, &inc_clone))
            .await
            .map_err(|e| CoreError::Platform(format!("Webhook export task failed: {e}")))??;

        let ts = now_ns();
        self.inner
            .store
            .update_integration_sync_status(&cfg.integration_id, ts, &msg)?;
        let _ = self.add_incident_note(
            &inc.incident_id,
            &msg,
            Some(IncidentEventKind::IntegrationSync),
            Some(&cfg.integration_id),
        );
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: ts,
            os_user: self.inner.os_user.clone(),
            action: "incident_webhook_export".to_string(),
            details_json: serde_json::json!({
                "integration_id": cfg.integration_id,
                "incident_id": inc.incident_id,
                "secret_masked": "***",
            }),
        })?;
        Ok(msg)
    }

    /// Lists available isolated Stage 7 Academy sandbox scenarios.
    pub fn list_simulation_scenarios(&self) -> Vec<SimulationScenarioInfo> {
        core_list_simulation_scenarios()
    }

    /// Executes an isolated sandbox scenario in memory without writing to live SQLite telemetry tables.
    pub fn run_simulation_scenario(
        &self,
        scenario_id: &str,
    ) -> Result<SimulationRunResult, CoreError> {
        core_run_simulation_scenario(scenario_id)
    }

    /// Reports SQLite schema version, integrity check outcome, file/WAL sizes, and core row counts.
    pub fn check_storage_health(&self) -> Result<StorageHealthReport, CoreError> {
        self.inner.store.check_health()
    }

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE); VACUUM;` and logs the maintenance action to `audit_logs`.
    pub fn optimize_database(&self) -> Result<StorageHealthReport, CoreError> {
        let report = self.inner.store.optimize_database()?;
        self.inner.store.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: self.inner.os_user.clone(),
            action: "database_optimized".to_string(),
            details_json: serde_json::json!({
                "schema_version": report.schema_version,
                "integrity_ok": report.integrity_ok,
                "db_size_bytes": report.db_size_bytes,
                "wal_size_bytes": report.wal_size_bytes,
            }),
        })?;
        Ok(report)
    }
}

fn detect_ids_log_format(path: &Path) -> String {
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if fname.contains("eve") || fname.contains("suricata") {
        return "suricata".to_string();
    }
    if fname.contains("notice") || fname.contains("zeek") || fname.ends_with(".log") {
        if let Ok(text) = fs::read_to_string(path) {
            let first = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
            if first.contains("\"event_type\"") && first.contains("\"alert\"") {
                return "suricata".to_string();
            }
        }
        return "zeek".to_string();
    }
    if let Ok(text) = fs::read_to_string(path) {
        if text.contains("\"event_type\"") {
            return "suricata".to_string();
        }
    }
    "zeek".to_string()
}

struct RegisteredLiveAdapter {
    iface_idx: u32,
    adapter_name: String,
    link_type: LinkType,
}

struct RegisteredAdapterMap {
    by_id: HashMap<String, RegisteredLiveAdapter>,
    by_name: HashMap<String, RegisteredLiveAdapter>,
}

fn queue_process_lineage_for_session(
    session_id: &str,
    pid: u32,
    latest_procs_by_pid: &HashMap<u32, ProcessRecord>,
    persisted_pids: &mut std::collections::HashSet<u32>,
    pending_processes: &mut Vec<ProcessRecord>,
) {
    if persisted_pids.insert(pid) {
        if let Some(proc_rec) = latest_procs_by_pid.get(&pid) {
            let mut copy = proc_rec.clone();
            copy.session_id = session_id.to_string();
            pending_processes.push(copy.clone());
            if let Some(ppid) = copy.parent_pid {
                if persisted_pids.insert(ppid) {
                    if let Some(parent_rec) = latest_procs_by_pid.get(&ppid) {
                        let mut parent_copy = parent_rec.clone();
                        parent_copy.session_id = session_id.to_string();
                        pending_processes.push(parent_copy);
                    }
                }
            }
        }
    }
}

fn register_ring_interfaces(
    ring_writer: &mut PcapngRingWriter,
    configured: &[AdapterCaptureConfig],
    started: &[AdapterInfo],
) -> Result<RegisteredAdapterMap, CoreError> {
    let mut by_id = HashMap::new();
    let mut by_name = HashMap::new();

    if !started.is_empty() {
        for info in started {
            if !info.link_type.is_supported() {
                continue;
            }
            let iface_idx = ring_writer.register_interface(&info.name, info.link_type)?;
            by_id.insert(
                info.id.clone(),
                RegisteredLiveAdapter {
                    iface_idx,
                    adapter_name: info.name.clone(),
                    link_type: info.link_type,
                },
            );
            by_name.insert(
                info.name.clone(),
                RegisteredLiveAdapter {
                    iface_idx,
                    adapter_name: info.name.clone(),
                    link_type: info.link_type,
                },
            );
        }
    }

    for cfg in configured {
        if by_id.contains_key(&cfg.id) || !cfg.link_type.is_supported() {
            continue;
        }
        let iface_idx = ring_writer.register_interface(&cfg.name, cfg.link_type)?;
        by_id.insert(
            cfg.id.clone(),
            RegisteredLiveAdapter {
                iface_idx,
                adapter_name: cfg.name.clone(),
                link_type: cfg.link_type,
            },
        );
        by_name
            .entry(cfg.name.clone())
            .or_insert(RegisteredLiveAdapter {
                iface_idx,
                adapter_name: cfg.name.clone(),
                link_type: cfg.link_type,
            });
    }

    Ok(RegisteredAdapterMap { by_id, by_name })
}

fn build_initial_adapter_stats(
    configured: &[AdapterCaptureConfig],
    started: &[AdapterInfo],
) -> Vec<AdapterCaptureStats> {
    let by_id: HashMap<&str, &AdapterInfo> =
        started.iter().map(|a| (a.id.as_str(), a)).collect();
    configured
        .iter()
        .map(|cfg| {
            let info = by_id.get(cfg.id.as_str()).copied();
            AdapterCaptureStats {
                adapter_id: cfg.id.clone(),
                adapter_name: info.map_or_else(|| cfg.name.clone(), |i| i.name.clone()),
                link_type: info.map_or(cfg.link_type, |i| i.link_type),
                bpf_filter: cfg.bpf_filter.clone(),
                packets_received: 0,
                packets_dropped: 0,
                if_dropped: 0,
                channel_dropped: 0,
                bytes_received: 0,
                last_error: None,
            }
        })
        .collect()
}

fn merge_started_adapter_stats(
    current: &[AdapterCaptureStats],
    started: &[AdapterInfo],
) -> Vec<AdapterCaptureStats> {
    let by_id: HashMap<&str, &AdapterInfo> =
        started.iter().map(|a| (a.id.as_str(), a)).collect();
    current
        .iter()
        .cloned()
        .map(|mut s| {
            if let Some(info) = by_id.get(s.adapter_id.as_str()) {
                s.adapter_name = info.name.clone();
                s.link_type = info.link_type;
            }
            s
        })
        .collect()
}

#[cfg(windows)]
async fn wait_for_pipe_ready(
    event_rx: &mut mpsc::Receiver<Result<PipeEvent, String>>,
    app_handle: Option<&tauri::AppHandle>,
) -> Result<(String, Vec<AdapterInfo>), CoreError> {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(CoreError::Capture(
                "Timed out waiting for capture worker Ready event".to_string(),
            ));
        }
        let remaining = deadline.duration_since(now);
        match tokio::time::timeout(remaining, event_rx.recv()).await {
            Ok(Some(Ok(PipeEvent::Ready {
                sysmon_status,
                started_adapters,
            }))) => return Ok((sysmon_status, started_adapters)),
            Ok(Some(Ok(PipeEvent::Error { message, fatal }))) => {
                if let Some(app) = app_handle {
                    let _ = app.emit(
                        "capture://error",
                        CaptureErrorEvent {
                            message: message.clone(),
                            fatal,
                        },
                    );
                }
                if fatal {
                    return Err(CoreError::Capture(message));
                }
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(err_msg))) => return Err(CoreError::Capture(err_msg)),
            Ok(None) => {
                return Err(CoreError::Capture(
                    "Capture worker closed Named Pipe before reporting Ready".to_string(),
                ));
            }
            Err(_) => {
                return Err(CoreError::Capture(
                    "Timed out waiting for capture worker Ready event".to_string(),
                ));
            }
        }
    }
}

fn resolve_packet_link_type(packet: &PacketRecord, session: &CaptureSession) -> LinkType {
    if let Some(adapter) = session
        .adapters
        .iter()
        .find(|a| a.adapter_name == packet.interface_name && a.link_type.is_supported())
    {
        return adapter.link_type;
    }
    if packet.src_mac.is_some() || packet.dst_mac.is_some() {
        return LinkType::Ethernet;
    }
    if session.adapters.len() == 1 && session.adapters[0].link_type.is_supported() {
        return session.adapters[0].link_type;
    }
    if packet
        .interface_name
        .to_ascii_lowercase()
        .contains("loopback")
    {
        return LinkType::Null;
    }
    LinkType::RawIp
}

fn synthesize_metadata_layers(
    packet: &PacketRecord,
    raw_bytes: &PacketReadResult,
) -> DecodedLayers {
    let mut layers = Vec::new();
    if packet.src_mac.is_some() || packet.dst_mac.is_some() {
        layers.push(ProtocolLayer {
            layer_name: "Ethernet II (metadata)".to_string(),
            summary: format!(
                "{} -> {}",
                packet.src_mac.as_deref().unwrap_or("Unknown"),
                packet.dst_mac.as_deref().unwrap_or("Unknown")
            ),
            byte_range: None,
            fields: vec![
                LayerField {
                    name: "Source MAC".to_string(),
                    value: packet
                        .src_mac
                        .clone()
                        .unwrap_or_else(|| "Unknown".to_string()),
                },
                LayerField {
                    name: "Destination MAC".to_string(),
                    value: packet
                        .dst_mac
                        .clone()
                        .unwrap_or_else(|| "Unknown".to_string()),
                },
            ],
        });
    }

    let l3_protocol = packet.src_ip.as_deref().map(|ip| {
        if ip.contains(':') {
            "IPv6".to_string()
        } else {
            "IPv4".to_string()
        }
    });
    if let Some(ref l3_name) = l3_protocol {
        layers.push(ProtocolLayer {
            layer_name: format!("{l3_name} (metadata)"),
            summary: format!(
                "{} -> {}",
                packet.src_ip.as_deref().unwrap_or("Unknown"),
                packet.dst_ip.as_deref().unwrap_or("Unknown")
            ),
            byte_range: None,
            fields: vec![
                LayerField {
                    name: "Source IP".to_string(),
                    value: packet
                        .src_ip
                        .clone()
                        .unwrap_or_else(|| "Unknown".to_string()),
                },
                LayerField {
                    name: "Destination IP".to_string(),
                    value: packet
                        .dst_ip
                        .clone()
                        .unwrap_or_else(|| "Unknown".to_string()),
                },
            ],
        });
    }

    let mut l4_fields = Vec::new();
    if let Some(sp) = packet.src_port {
        l4_fields.push(LayerField {
            name: "Source Port".to_string(),
            value: sp.to_string(),
        });
    }
    if let Some(dp) = packet.dst_port {
        l4_fields.push(LayerField {
            name: "Destination Port".to_string(),
            value: dp.to_string(),
        });
    }
    if let Some(flags) = packet.tcp_flags {
        l4_fields.push(LayerField {
            name: "TCP Flags".to_string(),
            value: format!("0x{flags:03x}"),
        });
    }
    layers.push(ProtocolLayer {
        layer_name: format!("{} (metadata)", packet.l4_protocol),
        summary: packet.summary.clone(),
        byte_range: None,
        fields: l4_fields,
    });

    let note = match raw_bytes {
        PacketReadResult::Evicted => "Raw bytes evicted by ring buffer retention",
        PacketReadResult::SourceMissingOrModified => "Source PCAP missing or modified",
        PacketReadResult::Available { .. } => "Available",
    };
    layers.push(ProtocolLayer {
        layer_name: "Storage Status".to_string(),
        summary: note.to_string(),
        byte_range: None,
        fields: vec![LayerField {
            name: "PCAP File".to_string(),
            value: packet.pcap_file.clone(),
        }],
    });

    DecodedLayers {
        l2_protocol: (packet.src_mac.is_some() || packet.dst_mac.is_some())
            .then(|| "Ethernet II".to_string()),
        l3_protocol,
        l4_protocol: Some(packet.l4_protocol.clone()),
        app_protocol: packet.app_protocol.clone(),
        l2_end_offset: 0,
        l3_end_offset: 0,
        l4_end_offset: 0,
        layers,
    }
}

struct TokenFileGuard {
    path: PathBuf,
}

impl TokenFileGuard {
    fn path(&self) -> &Path {
        &self.path
    }

    fn wipe_and_delete(&mut self) {
        wipe_and_delete_file(&self.path);
    }
}

impl Drop for TokenFileGuard {
    fn drop(&mut self) {
        wipe_and_delete_file(&self.path);
    }
}

fn write_restricted_token_file(dir: &Path, token: &str) -> Result<TokenFileGuard, CoreError> {
    fs::create_dir_all(dir)?;
    let path = dir.join(format!(".cap_tok_{}.key", Uuid::new_v4().simple()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(token.as_bytes())?;
    file.flush()?;
    Ok(TokenFileGuard { path })
}

fn wipe_and_delete_file(path: &Path) {
    let len = match fs::metadata(path) {
        Ok(m) => m.len() as usize,
        Err(err) if err.kind() == ErrorKind::NotFound => return,
        Err(_) => 0,
    };
    if len > 0 {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let zeros = vec![0u8; len.min(4096)];
            let mut rem = len;
            while rem > 0 {
                let chunk = rem.min(zeros.len());
                if file.write_all(&zeros[..chunk]).is_err() {
                    break;
                }
                rem -= chunk;
            }
            let _ = file.flush();
        }
    }
    let _ = fs::remove_file(path);
}

fn locate_capture_binary() -> Result<PathBuf, CoreError> {
    let exe_name = if cfg!(windows) {
        "netpath-capture.exe"
    } else {
        "netpath-capture"
    };

    let mut candidates = Vec::new();
    if let Ok(current) = std::env::current_exe() {
        let current = strip_windows_verbatim_prefix(current);
        if let Some(dir) = current.parent() {
            candidates.push(dir.join(exe_name));
            candidates.push(dir.join("binaries").join(exe_name));
            if let Some(parent) = dir.parent() {
                // Covers `target/<profile>/deps/<test_exe>` during `cargo test`.
                candidates.push(parent.join(exe_name));
            }
        }
    }

    if let Some(manifest_dir) = option_env!("CARGO_MANIFEST_DIR") {
        let root = Path::new(manifest_dir).join("..");
        candidates.push(root.join("target").join("debug").join(exe_name));
        candidates.push(root.join("target").join("release").join(exe_name));
        candidates.push(Path::new(manifest_dir).join("binaries").join(exe_name));
    }

    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("target").join("debug").join(exe_name));
        candidates.push(cwd.join("target").join("release").join(exe_name));
        candidates.push(cwd.join("src-tauri").join("binaries").join(exe_name));
    }

    for candidate in &candidates {
        if candidate.is_file() {
            return Ok(strip_windows_verbatim_prefix(candidate.clone()));
        }
    }

    Err(CoreError::ExternalToolUnavailable(format!(
        "Capture worker binary '{exe_name}' not found — build it with `cargo build --bin netpath-capture`"
    )))
}

fn launch_capture_worker(
    capture_exe: &Path,
    pipe_name: &str,
    token_path: &Path,
    host_elevated: bool,
) -> Result<(), CoreError> {
    #[cfg(windows)]
    {
        let exe_clean = strip_windows_verbatim_prefix(capture_exe.to_path_buf());
        let tok_clean = strip_windows_verbatim_prefix(token_path.to_path_buf());

        if host_elevated {
            use std::os::windows::process::CommandExt;
            use windows::Win32::System::Threading::CREATE_NO_WINDOW;

            let mut cmd = Command::new(&exe_clean);
            cmd.arg("--pipe")
                .arg(pipe_name)
                .arg("--token-file")
                .arg(&tok_clean)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW.0);
            cmd.spawn().map_err(|e| {
                CoreError::Capture(format!("Failed to spawn capture worker: {e}"))
            })?;
            return Ok(());
        }

        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

        let op_w = to_wide_null("runas");
        let file_w = to_wide_null(&exe_clean.to_string_lossy());
        let params = format!(
            "--pipe \"{}\" --token-file \"{}\"",
            pipe_name,
            tok_clean.to_string_lossy()
        );
        let params_w = to_wide_null(&params);
        let dir_w = exe_clean
            .parent()
            .map(|p| to_wide_null(&p.to_string_lossy()));

        // SAFETY: All UTF-16 pointers remain valid and null-terminated for the duration of `ShellExecuteW`.
        let hinst = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(op_w.as_ptr()),
                PCWSTR(file_w.as_ptr()),
                PCWSTR(params_w.as_ptr()),
                dir_w.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
                SW_HIDE,
            )
        };
        let code = hinst.0 as isize;
        if code <= 32 {
            let msg = match code {
                5 => "UAC elevation was cancelled or denied by user".to_string(),
                2 | 3 => format!(
                    "Capture worker executable not found at '{}'",
                    exe_clean.display()
                ),
                _ => format!(
                    "Failed to launch elevated capture worker (ShellExecuteW error code {code})"
                ),
            };
            return Err(CoreError::Capture(msg));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let _ = (capture_exe, pipe_name, token_path, host_elevated);
        Err(CoreError::Platform(
            "Elevated capture worker launch is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn run_subprocess_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    label: &str,
) -> Result<Output, CoreError> {
    let mut child = cmd
        .spawn()
        .map_err(|e| CoreError::Capture(format!("Failed spawning {label}: {e}")))?;

    let stdout_reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(CoreError::ExternalToolTimeout(format!(
                        "{label} timed out after {timeout:?}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                drop(stdout_reader);
                drop(stderr_reader);
                return Err(CoreError::Capture(format!(
                    "Failed waiting for {label}: {err}"
                )));
            }
        }
    };

    let stdout = stdout_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn idle_sysmon_status(host_elevated: bool) -> String {
    if host_elevated {
        "Standby (Administrator — starts with Live Capture)".to_string()
    } else {
        "Unavailable — requires Administrator".to_string()
    }
}

fn is_current_process_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        use windows::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token_handle = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token_handle` receives an owned token handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) }
            .is_err()
        {
            return false;
        }

        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        // SAFETY: `elevation` buffer has exact size of `TOKEN_ELEVATION` and `token_handle` is valid.
        let ok = unsafe {
            GetTokenInformation(
                token_handle,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        }
        .is_ok();

        // SAFETY: `token_handle` was opened by `OpenProcessToken` and is closed once here.
        unsafe {
            let _ = CloseHandle(token_handle);
        }
        ok && elevation.TokenIsElevated != 0
    }

    #[cfg(not(windows))]
    {
        false
    }
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::Duration;

    use netpath_core::{
        client_perform_handshake, read_frame, write_frame, AdapterCaptureStats, CaptureMode,
        Confidence, LinkType, PipeControl, PipeEvent, PrivacyMode, SysmonEvent, SysmonEventKind,
    };
    use uuid::Uuid;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn fixture_pcapng() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("fixtures")
            .join("pcap")
            .join("sample_web_tls_retransmit.pcapng")
    }

    fn build_eth_ipv4_tcp_payload(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_ip_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = Vec::with_capacity(14 + total_ip_len as usize);
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
        pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        pkt.extend_from_slice(&0x0800u16.to_be_bytes());
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_ip_len.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);
        pkt.extend_from_slice(&src_port.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.push(0x50);
        pkt.push(0x18);
        pkt.extend_from_slice(&65535u16.to_be_bytes());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(payload);
        pkt
    }

    #[test]
    fn import_pcap_populates_flows_packets_evidence_and_audit_log() {
        let tmp = TempDirGuard::new("netpath_tauri_import");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        let fixture = fixture_pcapng();
        let session = state.import_pcap(&fixture).expect("import fixture pcapng");
        assert_eq!(session.mode, CaptureMode::PcapImport);
        assert_eq!(session.privacy_mode, PrivacyMode::MetadataFirst);

        let sessions = state.list_sessions().expect("list sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, session.session_id);

        let flows = state
            .list_flows(Some(&session.session_id), &FlowFilter::default())
            .expect("list flows");
        assert!(
            flows.len() >= 4,
            "expected DNS + TLS + HTTP + Loopback flows, got {}",
            flows.len()
        );

        let tls_flow = flows
            .iter()
            .find(|f| f.tls_sni.as_deref() == Some("pq.example.org"))
            .expect("expected TLS flow with pq.example.org SNI");
        let evidence = state
            .get_flow_evidence(&tls_flow.flow_id)
            .expect("get flow evidence");
        assert_eq!(evidence.tls_sessions.len(), 2);
        assert!(!evidence.dns_events.is_empty());
        assert!(!evidence.missing_evidence_notes.is_empty());

        let packets = state
            .list_packets(Some(&session.session_id), &PacketFilter::default())
            .expect("list packets");
        assert_eq!(packets.len(), 12);

        let http_req_pkt = packets
            .iter()
            .find(|p| p.app_protocol.as_deref() == Some("HTTP") && p.stored_len < p.orig_len)
            .expect("expected HTTP packet truncated by MetadataFirst");
        let detail = state
            .get_packet_detail(&http_req_pkt.packet_id)
            .expect("get packet detail");
        assert_eq!(detail.packet.packet_id, http_req_pkt.packet_id);
        assert_eq!(detail.layers.l4_protocol.as_deref(), Some("TCP"));
        match detail.raw_bytes {
            PacketReadResult::Available {
                bytes,
                orig_len,
                stored_len,
                truncated_by_privacy,
            } => {
                assert!(truncated_by_privacy);
                assert!(stored_len < orig_len);
                assert_eq!(bytes.len(), stored_len as usize);
            }
            other => panic!("expected PacketReadResult::Available, got {other:?}"),
        }

        let first_pkt = &packets[0];
        let tshark_json = state
            .deep_decode_packet_tshark(&first_pkt.packet_id)
            .expect("tshark decode frame 1");
        assert_eq!(tshark_json["source"], "tshark_cli");
        assert_eq!(tshark_json["frame_number"], 1);

        let audits = state.list_audit_logs(None).expect("list audit logs");
        assert!(
            audits.iter().any(|a| a.action == "import_pcap"),
            "expected import_pcap entry in audit_logs: {audits:?}"
        );
    }

    #[test]
    fn get_dashboard_snapshot_when_idle_reports_honest_sensor_health_and_if_table() {
        let tmp = TempDirGuard::new("netpath_tauri_idle");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        let snap = state
            .get_dashboard_snapshot(None)
            .expect("get idle dashboard snapshot");
        assert!(snap.session.is_none());
        assert_eq!(snap.sensor_stats.capture_mode, CaptureMode::SocketOnly);
        assert_eq!(snap.sensor_stats.npcap_status, "Idle");
        assert!(
            !snap.interface_throughputs.is_empty(),
            "expected GetIfTable2 interface throughputs when idle"
        );
        assert!(
            snap.interface_throughputs
                .iter()
                .all(|iface| iface.source == "iphelper_if_table")
        );
        assert!(snap.top_processes.is_empty());
        assert!(snap.top_remotes.is_empty());

        if !snap.sensor_stats.is_elevated {
            assert_eq!(
                snap.sensor_stats.sysmon_status,
                "Unavailable — requires Administrator"
            );
        } else {
            assert!(!snap.sensor_stats.sysmon_status.is_empty());
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn live_pipe_ingestion_batches_flushes_before_eviction_and_updates_stats() {
        use tokio::net::windows::named_pipe::ClientOptions;
        use tokio::sync::mpsc;

        let tmp = TempDirGuard::new("netpath_tauri_live_pipe");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        let mut settings = state.get_settings().expect("get default settings");
        settings.pcap_segment_max_bytes = 512;
        settings.pcap_max_segments = 2;
        settings.privacy_mode = PrivacyMode::FullPayload;
        state.update_settings(settings).expect("update test settings");

        let adapters = vec![AdapterCaptureConfig {
            id: r"\Device\NPF_{TEST-WIFI}".to_string(),
            name: "Wi-Fi".to_string(),
            link_type: LinkType::Ethernet,
            bpf_filter: None,
            promiscuous: false,
        }];

        let (client_done_tx, client_done_rx) = tokio::sync::oneshot::channel::<()>();

        let session = state
            .start_capture_with_launcher(adapters.clone(), move |pipe_name, token| async move {
                tokio::spawn(async move {
                    let mut client = ClientOptions::new()
                        .open(&pipe_name)
                        .expect("mock client connect to named pipe");
                    let _handshake = client_perform_handshake(&mut client, &token)
                        .await
                        .expect("mock client handshake");

                    let (mut c_read, mut c_write) = tokio::io::split(client);
                    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PipeControl>(4);
                    let reader_task = tokio::spawn(async move {
                        while let Ok(Some(ctrl)) = read_frame::<_, PipeControl>(&mut c_read).await {
                            let _ = ctrl_tx.send(ctrl).await;
                        }
                    });

                    write_frame(
                        &mut c_write,
                        &PipeEvent::Ready {
                            sysmon_status: "Active".to_string(),
                            started_adapters: vec![AdapterInfo {
                                id: r"\Device\NPF_{TEST-WIFI}".to_string(),
                                name: "Wi-Fi".to_string(),
                                description: Some("Mock Wi-Fi".to_string()),
                                link_type: LinkType::Ethernet,
                                raw_link_type: 1,
                                supported: true,
                                is_loopback: false,
                                is_up: true,
                                mac_address: Some("aa:bb:cc:dd:ee:01".to_string()),
                                ip_addresses: vec!["10.0.0.2".to_string()],
                            }],
                        },
                    )
                    .await
                    .expect("send Ready");

                    let base_ns = 1_765_560_100_000_000_000i64;
                    write_frame(
                        &mut c_write,
                        &PipeEvent::Sysmon(SysmonEvent {
                            event_id: 3,
                            kind: SysmonEventKind::NetworkConnect,
                            timestamp_ns: base_ns,
                            pid: Some(4242),
                            parent_pid: None,
                            image: Some(r"C:\Tools\curl.exe".to_string()),
                            parent_image: None,
                            user: Some("Lab".to_string()),
                            protocol: Some("TCP".to_string()),
                            src_ip: Some("10.0.0.2".to_string()),
                            src_port: Some(55100),
                            dst_ip: Some("93.184.216.34".to_string()),
                            dst_port: Some(443),
                            query_name: None,
                            query_status: None,
                            query_results: Vec::new(),
                        }),
                    )
                    .await
                    .expect("send Sysmon NetworkConnect");

                    let payload = vec![0x41u8; 220];
                    for idx in 0..10u32 {
                        let raw = build_eth_ipv4_tcp_payload(
                            [10, 0, 0, 2],
                            [93, 184, 216, 34],
                            55100,
                            443,
                            1000 + idx * 220,
                            &payload,
                        );
                        write_frame(
                            &mut c_write,
                            &PipeEvent::RawFrame {
                                timestamp_ns: base_ns + i64::from(idx) * 1_000_000,
                                adapter_id: r"\Device\NPF_{TEST-WIFI}".to_string(),
                                adapter_name: "Wi-Fi".to_string(),
                                link_type: LinkType::Ethernet,
                                orig_len: raw.len() as u32,
                                raw_bytes: raw,
                            },
                        )
                        .await
                        .expect("send RawFrame");
                    }

                    write_frame(
                        &mut c_write,
                        &PipeEvent::AdapterStats {
                            stats: vec![AdapterCaptureStats {
                                adapter_id: r"\Device\NPF_{TEST-WIFI}".to_string(),
                                adapter_name: "Wi-Fi".to_string(),
                                link_type: LinkType::Ethernet,
                                bpf_filter: None,
                                packets_received: 10,
                                packets_dropped: 1,
                                if_dropped: 0,
                                channel_dropped: 2,
                                bytes_received: 2740,
                                last_error: None,
                            }],
                            sysmon_dropped: 3,
                        },
                    )
                    .await
                    .expect("send AdapterStats");

                    let ctrl = tokio::time::timeout(Duration::from_secs(5), ctrl_rx.recv())
                        .await
                        .expect("wait for PipeControl::Stop")
                        .expect("PipeControl::Stop value");
                    assert_eq!(ctrl, PipeControl::Stop);

                    drop(c_write);
                    reader_task.abort();
                    let _ = reader_task.await;
                    let _ = client_done_tx.send(());
                });
                Ok(())
            })
            .await
            .expect("start_capture_with_launcher");

        assert_eq!(session.mode, CaptureMode::LiveNpcap);

        let mut ingested = false;
        for _ in 0..60 {
            let snap = state
                .get_dashboard_snapshot(Some(&session.session_id))
                .expect("dashboard snapshot");
            if snap.total_packets >= 10 && snap.sensor_stats.channel_dropped_total == 5 {
                ingested = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ingested, "timed out waiting for live pipe frames and stats");

        let snap = state
            .get_dashboard_snapshot(Some(&session.session_id))
            .expect("snapshot before stop");
        assert_eq!(snap.sensor_stats.capture_mode, CaptureMode::LiveNpcap);
        assert_eq!(snap.sensor_stats.sysmon_status, "Active");
        assert_eq!(snap.sensor_stats.channel_dropped_total, 5);
        assert_eq!(snap.sensor_stats.packets_dropped_total, 1);
        assert!(snap.evicted_packets > 0, "expected ring buffer eviction");

        let flows = state
            .list_flows(Some(&session.session_id), &FlowFilter::default())
            .expect("list live flows");
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].process_id, Some(4242));
        assert_eq!(flows[0].process_name.as_deref(), Some("curl.exe"));
        assert_eq!(flows[0].attribution_source.as_deref(), Some("sysmon"));
        assert_eq!(flows[0].attribution_confidence, Confidence::Exact);

        let packets = state
            .list_packets(Some(&session.session_id), &PacketFilter::default())
            .expect("list live packets");
        assert_eq!(packets.len(), 10);
        let evicted_pkt = packets
            .iter()
            .find(|p| p.raw_evicted)
            .expect("expected flush-before-evict to mark old segment packets raw_evicted");
        let retained_pkt = packets
            .iter()
            .find(|p| !p.raw_evicted)
            .expect("expected latest packets to remain retained");

        assert!(matches!(
            state
                .get_packet_detail(&evicted_pkt.packet_id)
                .expect("evicted detail")
                .raw_bytes,
            PacketReadResult::Evicted
        ));
        assert!(matches!(
            state
                .get_packet_detail(&retained_pkt.packet_id)
                .expect("retained detail")
                .raw_bytes,
            PacketReadResult::Available { .. }
        ));

        let stopped = state
            .stop_capture()
            .await
            .expect("stop_capture")
            .expect("stopped session returned");
        assert!(stopped.ended_at_ns.is_some());
        tokio::time::timeout(Duration::from_secs(3), client_done_rx)
            .await
            .expect("mock client exited cleanly")
            .expect("client done channel");

        let post_stop_snap = state
            .get_dashboard_snapshot(None)
            .expect("snapshot after stop");
        assert_eq!(
            post_stop_snap.sensor_stats.capture_mode,
            CaptureMode::SocketOnly
        );
        assert_eq!(post_stop_snap.sensor_stats.npcap_status, "Idle");
        assert_eq!(post_stop_snap.sensor_stats.channel_dropped_total, 5);

        let audits = state.list_audit_logs(None).expect("audit logs");
        assert!(audits.iter().any(|a| a.action == "start_capture"));
        assert!(audits.iter().any(|a| a.action == "ring_buffer_evict"));
        assert!(audits.iter().any(|a| a.action == "stop_capture"));
    }

    #[tokio::test]
    async fn capture_validation_settings_audit_and_reset_guard_behave_honestly() {
        let tmp = TempDirGuard::new("netpath_tauri_guards");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        // stop_capture when idle is a clean no-op.
        assert!(state.stop_capture().await.expect("idle stop").is_none());

        // Reject empty adapters and unsupported DLT before creating pipe/launching worker.
        let empty_err = state
            .start_capture_with_launcher(Vec::new(), |_, _| async { Ok(()) })
            .await
            .expect_err("empty adapters must fail");
        assert!(matches!(empty_err, CoreError::InvalidConfig(_)));

        let bad_dlt_err = state
            .start_capture_with_launcher(
                vec![AdapterCaptureConfig {
                    id: "bad-iface".to_string(),
                    name: "Bad".to_string(),
                    link_type: LinkType::Unsupported,
                    bpf_filter: None,
                    promiscuous: false,
                }],
                |_, _| async { Ok(()) },
            )
            .await
            .expect_err("unsupported link type must fail");
        assert!(matches!(bad_dlt_err, CoreError::InvalidConfig(_)));

        // Privacy toggle persists and logs toggle_privacy audit entry.
        let mut settings = state.get_settings().expect("default settings");
        assert_eq!(settings.privacy_mode, PrivacyMode::MetadataFirst);
        settings.privacy_mode = PrivacyMode::FullPayload;
        state
            .update_settings(settings.clone())
            .expect("toggle privacy");
        assert_eq!(
            state.get_settings().expect("re-read settings").privacy_mode,
            PrivacyMode::FullPayload
        );
        let audits = state.list_audit_logs(None).expect("audit logs");
        assert!(audits.iter().any(|a| a.action == "toggle_privacy"));

        // Second refresh computes GetIfTable2 rate deltas cleanly.
        tokio::time::sleep(Duration::from_millis(60)).await;
        state.refresh_telemetry_sync();
        let snap = state
            .get_dashboard_snapshot(None)
            .expect("dashboard after second telemetry poll");
        assert!(
            snap.interface_throughputs
                .iter()
                .any(|i| i.rx_bytes_per_sec.is_some() && i.tx_bytes_per_sec.is_some()),
            "expected GetIfTable2 rate deltas after consecutive polls"
        );

        // Import fixture then reset_session_data clears sessions/flows/packets while keeping settings & audits.
        state
            .import_pcap(&fixture_pcapng())
            .expect("import fixture before reset");
        assert_eq!(state.list_sessions().expect("sessions").len(), 1);
        state
            .reset_session_data()
            .await
            .expect("reset session data when idle");
        assert!(state.list_sessions().expect("sessions cleared").is_empty());
        assert_eq!(
            state.get_settings().expect("settings preserved").privacy_mode,
            PrivacyMode::FullPayload
        );
        let post_reset_audits = state.list_audit_logs(None).expect("audit logs preserved");
        assert!(post_reset_audits
            .iter()
            .any(|a| a.action == "reset_session_data"));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn duplicate_start_capture_and_reset_during_live_capture_are_rejected() {
        use tokio::net::windows::named_pipe::ClientOptions;

        let tmp = TempDirGuard::new("netpath_tauri_active_guards");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        let adapters = vec![AdapterCaptureConfig {
            id: r"\Device\NPF_{GUARD-TEST}".to_string(),
            name: "Wi-Fi".to_string(),
            link_type: LinkType::Ethernet,
            bpf_filter: None,
            promiscuous: false,
        }];

        let _sess = state
            .start_capture_with_launcher(adapters.clone(), |pipe_name, token| async move {
                tokio::spawn(async move {
                    let mut client = ClientOptions::new().open(&pipe_name).unwrap();
                    let _ = client_perform_handshake(&mut client, &token).await.unwrap();
                    write_frame(
                        &mut client,
                        &PipeEvent::Ready {
                            sysmon_status: "Unavailable — requires Administrator".to_string(),
                            started_adapters: Vec::new(),
                        },
                    )
                    .await
                    .unwrap();
                    let _ctrl: Option<PipeControl> = read_frame(&mut client).await.unwrap();
                });
                Ok(())
            })
            .await
            .expect("start initial capture");

        let dup_err = state
            .start_capture_with_launcher(adapters, |_, _| async { Ok(()) })
            .await
            .expect_err("duplicate start_capture must fail");
        assert!(matches!(dup_err, CoreError::Capture(_)));

        let reset_err = state
            .reset_session_data()
            .await
            .expect_err("reset_session_data must fail while capture is active");
        assert!(matches!(reset_err, CoreError::Capture(_)));

        state.stop_capture().await.expect("stop capture cleanly");
    }

    #[tokio::test]
    async fn stage2_lan_discovery_loopback_trace_and_online_opt_in_guard() {
        use std::net::TcpListener;

        let tmp = TempDirGuard::new("netpath_tauri_stage2");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        let lan = state.discover_lan().expect("unprivileged LAN discovery");
        assert_eq!(lan.source, "iphelper");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let port = listener.local_addr().unwrap().port();

        let trace = state
            .trace_route("127.0.0.1".to_string(), Some(port), None, None)
            .await
            .expect("loopback trace_route succeeds");
        assert!(trace.reached_target);
        assert_eq!(trace.tcp_reachable, Some(true));
        assert_eq!(trace.tcp_probe_port, Some(port));

        let listed = state.list_route_traces(None).expect("list traces");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].trace_id, trace.trace_id);
        let fetched = state
            .get_route_trace(&trace.trace_id)
            .expect("get trace")
            .expect("trace present");
        assert_eq!(fetched.hops.len(), trace.hops.len());

        let opt_in_err = state
            .enrich_ip_online("1.1.1.1".to_string())
            .await
            .expect_err("online enrichment must fail when opt-in is false");
        assert!(matches!(opt_in_err, CoreError::InvalidConfig(_)));

        let atlas_opt_in_err = state
            .query_ripe_atlas("1.1.1.1".to_string(), None)
            .await
            .expect_err("RIPE Atlas query must fail when opt-in is false");
        assert!(matches!(atlas_opt_in_err, CoreError::InvalidConfig(_)));

        let mut settings = state.get_settings().expect("get settings");
        settings.online_enrichment_opt_in = true;
        state.update_settings(settings).expect("enable opt-in");

        let priv_err = state
            .enrich_ip_online("192.168.1.1".to_string())
            .await
            .expect_err("private IP must be rejected even with opt-in enabled");
        assert!(matches!(priv_err, CoreError::InvalidConfig(_)));

        let priv_atlas_err = state
            .query_ripe_atlas("10.0.0.1".to_string(), None)
            .await
            .expect_err("private IP must be rejected from RIPE Atlas");
        assert!(matches!(priv_atlas_err, CoreError::InvalidConfig(_)));

        let topology = state.get_topology(None).expect("get topology");
        assert!(!topology.devices.is_empty());
        assert!(!topology.links.is_empty());
        assert!(topology.active_traces.len() == 1);

        let cables = state.get_submarine_cables();
        assert!(cables.len() >= 10);

        let audits = state.list_audit_logs(None).expect("list audit logs");
        assert!(audits.iter().any(|a| a.action == "trace_route"));
    }

    #[tokio::test]
    async fn stage3_pcap_lldp_loopback_snmp_masking_and_cmdb_import() {
        use std::net::UdpSocket;
        use std::sync::atomic::{AtomicBool, Ordering};

        let tmp = TempDirGuard::new("netpath_tauri_stage3");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("init AppState");

        // 1. Import raw classic PCAP containing a real Ethernet LLDP frame (0x88cc)
        let lldp_frame = [
            0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e, // LLDP multicast dst
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Switch src MAC
            0x88, 0xcc, // EtherType LLDP
            0x02, 0x07, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // Chassis ID MAC (1 + 6 = 7 bytes)
            0x04, 0x06, 0x05, b'G', b'i', b'1', b'/', b'1', // Port ID Gi1/1 (1 + 5 = 6 bytes)
            0x06, 0x02, 0x00, 0x78, // TTL 120
            0x0a, 0x09, b'l', b'a', b'b', b'-', b's', b'w', b'-', b'0', b'1', // System Name
            0x0e, 0x04, 0x00, 0x04, 0x00, 0x04, // Capabilities: Bridge
            0x10, 0x0c, 0x05, 0x01, 127, 0, 0, 1, 0x02, 0, 0, 0, 1, 0x00, // Mgmt IP 127.0.0.1
            0x00, 0x00, // End
        ];
        let mut pcap_bytes = Vec::new();
        pcap_bytes.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        pcap_bytes.extend_from_slice(&2u16.to_le_bytes());
        pcap_bytes.extend_from_slice(&4u16.to_le_bytes());
        pcap_bytes.extend_from_slice(&0i32.to_le_bytes());
        pcap_bytes.extend_from_slice(&0u32.to_le_bytes());
        pcap_bytes.extend_from_slice(&65535u32.to_le_bytes());
        pcap_bytes.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
        pcap_bytes.extend_from_slice(&1700000000u32.to_le_bytes());
        pcap_bytes.extend_from_slice(&0u32.to_le_bytes());
        pcap_bytes.extend_from_slice(&(lldp_frame.len() as u32).to_le_bytes());
        pcap_bytes.extend_from_slice(&(lldp_frame.len() as u32).to_le_bytes());
        pcap_bytes.extend_from_slice(&lldp_frame);

        let pcap_path = tmp.path().join("lldp_sample.pcap");
        fs::write(&pcap_path, &pcap_bytes).unwrap();
        let sess = state.import_pcap(&pcap_path).expect("import LLDP pcap");
        let l2_list = state
            .list_l2_discoveries(Some(&sess.session_id))
            .expect("list L2 discoveries");
        assert_eq!(l2_list.len(), 1);
        assert_eq!(l2_list[0].system_name.as_deref(), Some("lab-sw-01"));

        // 2. Save SNMP target with secret community & verify loopback poll + masked audit logs
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
        let snmp_port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let agent = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_bg.load(Ordering::Acquire) {
                let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                // Echo minimal valid SNMPv2c Response matching incoming request-id & EndOfMibView on GetNext.
                if let Some((rid_off, pdu_tag_off)) = find_req_offsets(&buf[..n]) {
                    let is_get = buf[pdu_tag_off] == 0xa0;
                    let rid_bytes = &buf[rid_off..];
                    let rid_len = rid_bytes[1] as usize;
                    let req_id_slice = &rid_bytes[..2 + rid_len];
                    let comm_len = buf[6] as usize;
                    let comm_tlv = &buf[5..7 + comm_len];
                    // Pick OID inside varbind
                    let oid_pos = pdu_tag_off + 2 + 2 + rid_len + 6 + 4;
                    let oid_len = buf[oid_pos + 1] as usize;
                    let oid_tlv = &buf[oid_pos..oid_pos + 2 + oid_len];
                    let val_tlv: &[u8] = if is_get {
                        &[0x04, 0x09, b'l', b'a', b'b', b'-', b's', b'w', b'-', b'0', b'1']
                    } else {
                        &[0x82, 0x00] // EndOfMibView
                    };
                    let mut vb = Vec::new();
                    vb.extend_from_slice(oid_tlv);
                    vb.extend_from_slice(val_tlv);
                    let mut vb_wrap = vec![0x30, vb.len() as u8];
                    vb_wrap.extend(vb);
                    let mut vbl = vec![0x30, vb_wrap.len() as u8];
                    vbl.extend(vb_wrap);
                    let mut pdu = Vec::new();
                    pdu.extend_from_slice(req_id_slice);
                    pdu.extend_from_slice(&[0x02, 0x01, 0x00, 0x02, 0x01, 0x00]);
                    pdu.extend(vbl);
                    let mut pdu_wrap = vec![0xa2, pdu.len() as u8];
                    pdu_wrap.extend(pdu);
                    let mut msg = vec![0x02, 0x01, 0x01];
                    msg.extend_from_slice(comm_tlv);
                    msg.extend(pdu_wrap);
                    let mut out = vec![0x30, msg.len() as u8];
                    out.extend(msg);
                    let _ = sock.send_to(&out, peer);
                }
            }
        });

        let secret_comm = "top_secret_v2c_phrase";
        let saved = state
            .save_snmp_target(SnmpTargetConfig {
                target_id: String::new(),
                host: "127.0.0.1".to_string(),
                port: snmp_port,
                community: secret_comm.to_string(),
                label: Some("Lab Switch".to_string()),
                enabled: true,
                timeout_ms: 800,
                last_polled_ns: None,
                last_status: None,
            })
            .expect("save SNMP target");
        assert!(!saved.target_id.is_empty());

        let poll_res = state
            .poll_snmp_target(saved.target_id.clone())
            .await
            .expect("SNMP poll succeeds against loopback agent");
        stop.store(true, Ordering::Release);
        let _ = agent.join();
        assert_eq!(poll_res.device.name.as_deref(), Some("lab-sw-01"));

        // 3. Import CMDB CSV inventory & check merged Topology + secret audit hygiene
        let csv_path = tmp.path().join("cmdb.csv");
        fs::write(
            &csv_path,
            "hostname,ip,mac,type,vendor,model,serial,site,rack\n\
             lab-sw-01,127.0.0.1,00:11:22:33:44:55,switch,Cisco,C9300,SN-LAB-1,HQ,R9\n",
        )
        .unwrap();
        let imported = state
            .import_inventory_file(&csv_path)
            .expect("import CMDB CSV");
        assert_eq!(imported.len(), 1);
        assert_eq!(state.list_inventory_assets().unwrap().len(), 1);

        let topo = state.get_topology(Some(&sess.session_id)).expect("get Stage 3 topology");
        let sw = topo
            .devices
            .iter()
            .find(|d| d.name.as_deref() == Some("lab-sw-01"))
            .expect("merged switch node present");
        assert_eq!(sw.serial_number.as_deref(), Some("SN-LAB-1"));

        let audits = state.list_audit_logs(None).expect("audit logs");
        for a in &audits {
            assert!(
                !a.details_json.to_string().contains(secret_comm),
                "SNMP community leaked into audit log: {:?}",
                a
            );
        }
        assert!(audits.iter().any(|a| a.action == "snmp_target_saved"));
        assert!(audits.iter().any(|a| a.action == "snmp_poll"));
        assert!(audits.iter().any(|a| a.action == "inventory_import"));
    }

    fn find_req_offsets(pkt: &[u8]) -> Option<(usize, usize)> {
        if pkt.len() < 16 || pkt[0] != 0x30 || pkt[5] != 0x04 {
            return None;
        }
        let comm_len = pkt[6] as usize;
        let pdu_off = 7 + comm_len;
        if pdu_off + 2 >= pkt.len() {
            return None;
        }
        let rid_off = pdu_off + 2;
        Some((rid_off, pdu_off))
    }

    #[tokio::test]
    async fn stage4_pcap_scan_sysmon_correlation_feedback_and_ids_import() {
        let tmp = TempDirGuard::new("netpath_tauri_stage4");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("open state");

        // 1. Seed a session with a suspicious internal SMB flow & run detection scan.
        let sess_id = Uuid::new_v4().to_string();
        let sess = CaptureSession {
            session_id: sess_id.clone(),
            mode: CaptureMode::PcapImport,
            adapters: vec![],
            privacy_mode: netpath_core::PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000,
            ended_at_ns: Some(2_000),
        };
        state.inner.store.upsert_session(&sess).unwrap();

        let flow = FlowRecord {
            flow_id: "flow-s4-1".to_string(),
            session_id: sess_id.clone(),
            interface_name: "Ethernet".to_string(),
            protocol: "TCP".to_string(),
            src_ip: "10.0.0.12".to_string(),
            dst_ip: "10.0.0.22".to_string(),
            src_port: 51111,
            dst_port: 445,
            start_ns: 1_000_000,
            end_ns: 2_000_000,
            bytes_tx: 400,
            bytes_rx: 200,
            packet_count: 5,
            retransmits: 0,
            handshake_rtt_ms: None,
            tcp_state: None,
            process_id: Some(9001),
            process_name: Some("cmd.exe".to_string()),
            attribution_source: Some("iphelper".to_string()),
            attribution_confidence: Confidence::Exact,
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: None,
        };
        let pkt = PacketRecord {
            packet_id: "pkt-s4-1".to_string(),
            session_id: sess_id.clone(),
            flow_id: Some(flow.flow_id.clone()),
            pcap_file: "test.pcap".to_string(),
            pcap_packet_index: 0,
            raw_evicted: false,
            timestamp_ns: 1_000_000,
            interface_name: "Ethernet".to_string(),
            direction: netpath_core::Direction::Egress,
            src_mac: None,
            dst_mac: None,
            src_ip: Some(flow.src_ip.clone()),
            dst_ip: Some(flow.dst_ip.clone()),
            src_port: Some(flow.src_port),
            dst_port: Some(flow.dst_port),
            l4_protocol: "TCP".to_string(),
            app_protocol: Some("SMB".to_string()),
            orig_len: 64,
            captured_in_ram_len: 64,
            stored_len: 54,
            tcp_flags: None,
            seq_num: None,
            ack_num: None,
            payload_sha256: None,
            summary: "SMB SYN".to_string(),
            source: "pcap_import".to_string(),
            confidence: Confidence::Exact,
        };
        state
            .inner
            .store
            .flush_batch(
                &[netpath_core::CorrelatedOutput {
                    packet: pkt,
                    flow: Some(flow),
                    dns_event: None,
                    tls_session: None,
                    http_request: None,
                    l2_discovery: None,
                }],
                &[],
            )
            .unwrap();

        let scanned = state.run_detection_scan(Some(&sess_id)).unwrap();
        assert!(scanned.iter().any(|a| a.rule_id == "nx-lateral-movement"));
        assert!(!state.list_host_baselines().unwrap().is_empty());

        // 2. Sysmon Event 3 triggers persisted alert with PID & executable name.
        let sys_ev = SysmonEvent {
            event_id: 3,
            kind: SysmonEventKind::NetworkConnect,
            timestamp_ns: 5_000_000,
            pid: Some(4567),
            parent_pid: None,
            image: Some(r"C:\Temp\dropper.exe".to_string()),
            parent_image: None,
            user: Some("Lab".to_string()),
            protocol: Some("TCP".to_string()),
            src_ip: Some("10.0.0.12".to_string()),
            src_port: Some(55000),
            dst_ip: Some("203.0.113.9".to_string()),
            dst_port: Some(4444),
            query_name: None,
            query_status: None,
            query_results: vec![],
        };
        let sys_alert = state
            .ingest_sysmon_alert(&sys_ev, Some(&sess_id))
            .unwrap()
            .expect("sysmon alert emitted");
        assert_eq!(sys_alert.process_id, Some(4567));
        assert_eq!(sys_alert.process_name.as_deref(), Some("dropper.exe"));

        // 3. Analyst marks alert Benign and re-running scan preserves status & note.
        let updated = state
            .update_alert_status(&sys_alert.alert_id, AlertStatus::Benign, Some("Authorized lab"))
            .unwrap();
        assert_eq!(updated.status, AlertStatus::Benign);
        assert_eq!(updated.analyst_note.as_deref(), Some("Authorized lab"));

        // 4. Import Suricata eve.json fixture cleanly.
        let eve_path = tmp.path().join("eve.json");
        fs::write(
            &eve_path,
            "{\"timestamp\":\"2026-12-14T10:00:00.000000+0000\",\"event_type\":\"alert\",\"src_ip\":\"10.0.0.12\",\"dest_ip\":\"198.51.100.2\",\"dest_port\":80,\"proto\":\"TCP\",\"alert\":{\"signature\":\"ET TEST Alert\",\"signature_id\":900001,\"category\":\"Test\",\"severity\":1}}\n",
        )
        .unwrap();
        let imp = state
            .import_ids_log_file(&eve_path, Some("suricata"), Some(&sess_id))
            .unwrap();
        assert_eq!(imp.alerts_imported, 1);

        // 5. Missing external IDS binary fails honestly with ExternalToolUnavailable.
        let mut settings = state.get_settings().unwrap();
        settings.suricata_path_override = Some(r"C:\nonexistent\suricata.exe".to_string());
        let dummy_pcap = tmp.path().join("sample.pcap");
        fs::write(&dummy_pcap, b"").unwrap();
        state.update_settings(settings).unwrap();
        let mut sess_with_pcap = sess.clone();
        sess_with_pcap.source_file_path = Some(dummy_pcap.to_string_lossy().into_owned());
        state.inner.store.upsert_session(&sess_with_pcap).unwrap();
        let err = state
            .run_external_ids_on_session("suricata".to_string(), sess_id.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::ExternalToolUnavailable(_)));

        // Audit trail covers scan, status update, and IDS log import.
        let audits = state.list_audit_logs(None).unwrap();
        assert!(audits.iter().any(|a| a.action == "detection_scan"));
        assert!(audits.iter().any(|a| a.action == "alert_status_updated"));
        assert!(audits.iter().any(|a| a.action == "ids_log_import"));
    }

    #[test]
    fn stage5_anon_trace_tor_list_and_file_correlation_workflow() {
        let tmp = TempDirGuard::new("netpath_tauri_stage5");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("open state");

        let sess_id = Uuid::new_v4().to_string();
        let sess = CaptureSession {
            session_id: sess_id.clone(),
            mode: CaptureMode::PcapImport,
            adapters: vec![],
            privacy_mode: netpath_core::PrivacyMode::MetadataFirst,
            source_file_path: None,
            source_file_sha256: None,
            source_file_len: None,
            started_at_ns: 1_000,
            ended_at_ns: Some(2_000),
        };
        state.inner.store.upsert_session(&sess).unwrap();

        let flow = FlowRecord {
            flow_id: "flow-s5-tor".to_string(),
            session_id: sess_id.clone(),
            interface_name: "Ethernet".to_string(),
            protocol: "TCP".to_string(),
            src_ip: "10.0.0.5".to_string(),
            dst_ip: "198.51.100.77".to_string(),
            src_port: 54000,
            dst_port: 443,
            start_ns: 10_000_000_000,
            end_ns: 12_000_000_000,
            bytes_tx: 500_000,
            bytes_rx: 2_000,
            packet_count: 20,
            retransmits: 0,
            handshake_rtt_ms: None,
            tcp_state: None,
            process_id: Some(3333),
            process_name: Some("curl.exe".to_string()),
            attribution_source: Some("iphelper".to_string()),
            attribution_confidence: Confidence::Exact,
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: None,
        };
        let pkt = PacketRecord {
            packet_id: "pkt-s5-1".to_string(),
            session_id: sess_id.clone(),
            flow_id: Some(flow.flow_id.clone()),
            pcap_file: "s5.pcap".to_string(),
            pcap_packet_index: 0,
            raw_evicted: false,
            timestamp_ns: 10_000_000_000,
            interface_name: "Ethernet".to_string(),
            direction: netpath_core::Direction::Egress,
            src_mac: None,
            dst_mac: None,
            src_ip: Some(flow.src_ip.clone()),
            dst_ip: Some(flow.dst_ip.clone()),
            src_port: Some(flow.src_port),
            dst_port: Some(flow.dst_port),
            l4_protocol: "TCP".to_string(),
            app_protocol: None,
            orig_len: 100,
            captured_in_ram_len: 100,
            stored_len: 54,
            tcp_flags: None,
            seq_num: None,
            ack_num: None,
            payload_sha256: None,
            summary: "TLS".to_string(),
            source: "pcap_import".to_string(),
            confidence: Confidence::Exact,
        };
        state
            .inner
            .store
            .flush_batch(
                &[netpath_core::CorrelatedOutput {
                    packet: pkt,
                    flow: Some(flow),
                    dns_event: None,
                    tls_session: None,
                    http_request: None,
                    l2_discovery: None,
                }],
                &[],
            )
            .unwrap();

        let tor_list = tmp.path().join("tor.txt");
        fs::write(&tor_list, "ExitAddress 198.51.100.77 2026-12-14\n").unwrap();
        assert_eq!(state.import_anonymizer_list(&tor_list, None).unwrap().len(), 1);

        let file_log = tmp.path().join("files.csv");
        fs::write(
            &file_log,
            "timestamp_ns,pid,process_name,file_path,action,size_bytes,sha256\n\
             9500000000,3333,curl.exe,C:\\Data\\dump.tar,read,490000,ffeedd\n",
        )
        .unwrap();
        assert_eq!(state.import_file_access_log(&file_log).unwrap().len(), 1);

        let traces = state.list_anon_traces(Some(&sess_id)).unwrap();
        assert_eq!(traces.len(), 1);
        assert_eq!(traces[0].detected_kind, AnonymizerKind::TorExit);
        assert!(traces[0].hops.iter().any(|h| h.is_opaque));

        let incidents = state.list_data_leak_incidents(None).unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].correlated_files.len(), 1);
        assert_eq!(incidents[0].anonymizer_kind, AnonymizerKind::TorExit);

        let audits = state.list_audit_logs(None).unwrap();
        assert!(audits.iter().any(|a| a.action == "anonymizer_list_import"));
        assert!(audits.iter().any(|a| a.action == "file_access_import"));
    }

    #[tokio::test]
    async fn stage6_outage_check_incident_timeline_blast_radius_and_masked_integration_sync() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let tmp = TempDirGuard::new("netpath_tauri_stage6");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("open state");

        let inc = state
            .create_incident(
                "Core Switch Latency".to_string(),
                "Elevated packet loss observed".to_string(),
                AlertSeverity::High,
                Some("127.0.0.1".to_string()),
                None,
            )
            .unwrap();
        assert_eq!(inc.timeline.len(), 1);

        let inc = state
            .update_incident_status(&inc.incident_id, IncidentStatus::Investigating, Some("Checking uplink"))
            .unwrap();
        assert_eq!(inc.status, IncidentStatus::Investigating);
        assert_eq!(inc.timeline.len(), 2);

        let inc = state
            .save_incident_postmortem(&inc.incident_id, "Replaced faulty optic")
            .unwrap();
        assert_eq!(inc.postmortem_note.as_deref(), Some("Replaced faulty optic"));

        // Loopback read-only GitHub sync + secret masking audit check.
        let secret = "ghp_DO_NOT_LEAK_IN_AUDIT";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf);
                let body = r#"[{"sha":"deadbeef1234","commit":{"message":"Patch route","author":{"name":"Bob","date":"2026-12-14T12:00:00Z"}}}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let saved = state
            .save_integration(IntegrationConfig {
                integration_id: String::new(),
                kind: netpath_core::IntegrationKind::Github,
                name: "Infra Repo".to_string(),
                base_url: Some(format!("http://{addr}")),
                project_or_repo: Some("org/infra".to_string()),
                token_or_webhook: secret.to_string(),
                enabled: true,
                read_only: true,
                last_sync_ns: None,
                last_status: None,
            })
            .unwrap();
        let sync = state
            .sync_integration(saved.integration_id, Some(inc.incident_id.clone()))
            .await
            .unwrap();
        let _ = srv.join();
        assert_eq!(sync.items_fetched, 1);

        let reloaded = state.inner.store.get_incident(&inc.incident_id).unwrap().unwrap();
        assert_eq!(reloaded.commit_refs.len(), 1);

        let audits = state.list_audit_logs(None).unwrap();
        for a in &audits {
            assert!(!a.details_json.to_string().contains(secret));
        }
        assert!(audits.iter().any(|a| a.action == "integration_saved"));
        assert!(audits.iter().any(|a| a.action == "integration_sync"));
    }

    #[test]
    fn stage7_simulation_runs_without_polluting_live_sqlite_tables() {
        let tmp = TempDirGuard::new("netpath_tauri_stage7");
        let state = AppState::new_in_temp_dir(tmp.path()).expect("open state");

        assert_eq!(state.list_simulation_scenarios().len(), 5);
        let sim = state.run_simulation_scenario("arp_spoof").expect("run sandbox");
        assert!(sim.sandbox_only);
        assert!(!sim.alerts.is_empty());

        // Live SQLite database remains strictly untouched.
        assert!(state.list_alerts(None).unwrap().is_empty());
        assert!(state.list_sessions().unwrap().is_empty());
    }
}
