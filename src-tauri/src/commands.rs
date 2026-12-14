//! Typed Tauri IPC commands exposed to the React frontend.

use std::path::PathBuf;

use netpath_core::{
    AdapterCaptureConfig, AdapterInfo, AlertFilter, AlertRecord, AlertSeverity, AlertStatus,
    AnonTraceReport, AnonymizerEntry, AnonymizerKind, AppSettings, AuditLogEntry,
    BlastRadiusSummary, CaptureSession, CoreError, DataLeakIncident, DetectionRule,
    DeviceInterface, ExternalIdsAvailability, FileAccessEvent, FlowEvidence, FlowFilter,
    FlowRecord, GeoRecord, HostBaseline, IdsImportResult, IncidentEventKind, IncidentRecord,
    IncidentStatus, IntegrationConfig, IntegrationSyncResult, InventoryAsset, L2DiscoveryEvent,
    LanDiscoverySnapshot, LeakReportFilter, OutageCheckResult, PacketFilter, PacketRecord,
    RouteTrace, SimulationRunResult, SimulationScenarioInfo, SnmpPollResult, SnmpTargetConfig,
    SocketSnapshot, StorageHealthReport, SubmarineCable, TopologyGraph,
};
use tauri::{AppHandle, State};

use crate::state::{AppState, HostDashboardSnapshot, PacketDetail};

fn err_str(err: CoreError) -> String {
    err.to_string()
}

async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, CoreError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("Background task join failed: {e}"))?
        .map_err(err_str)
}

#[tauri::command]
pub async fn get_dashboard_snapshot(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<HostDashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_dashboard_snapshot(session_id.as_deref())).await
}

#[tauri::command]
pub async fn list_sessions(state: State<'_, AppState>) -> Result<Vec<CaptureSession>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_sessions()).await
}

#[tauri::command]
pub async fn list_live_sockets(state: State<'_, AppState>) -> Result<Vec<SocketSnapshot>, String> {
    Ok(state.list_live_sockets())
}

#[tauri::command]
pub async fn list_flows(
    state: State<'_, AppState>,
    session_id: Option<String>,
    filter: FlowFilter,
) -> Result<Vec<FlowRecord>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_flows(session_id.as_deref(), &filter)).await
}

#[tauri::command]
pub async fn get_flow_evidence(
    state: State<'_, AppState>,
    flow_id: String,
) -> Result<FlowEvidence, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_flow_evidence(&flow_id)).await
}

#[tauri::command]
pub async fn list_packets(
    state: State<'_, AppState>,
    session_id: Option<String>,
    filter: PacketFilter,
) -> Result<Vec<PacketRecord>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_packets(session_id.as_deref(), &filter)).await
}

#[tauri::command]
pub async fn get_packet_detail(
    state: State<'_, AppState>,
    packet_id: String,
) -> Result<PacketDetail, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_packet_detail(&packet_id)).await
}

#[tauri::command]
pub async fn deep_decode_packet_tshark(
    state: State<'_, AppState>,
    packet_id: String,
) -> Result<serde_json::Value, String> {
    let st = state.inner().clone();
    run_blocking(move || st.deep_decode_packet_tshark(&packet_id)).await
}

#[tauri::command]
pub async fn import_pcap(
    state: State<'_, AppState>,
    path: String,
) -> Result<CaptureSession, String> {
    let st = state.inner().clone();
    run_blocking(move || st.import_pcap(&PathBuf::from(path))).await
}

#[tauri::command]
pub async fn list_adapters(state: State<'_, AppState>) -> Result<Vec<AdapterInfo>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_adapters()).await
}

#[tauri::command]
pub async fn start_capture(
    state: State<'_, AppState>,
    app: AppHandle,
    adapters: Vec<AdapterCaptureConfig>,
) -> Result<CaptureSession, String> {
    state
        .start_capture(adapters, Some(app))
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn stop_capture(state: State<'_, AppState>) -> Result<Option<CaptureSession>, String> {
    state.stop_capture().await.map_err(err_str)
}

#[tauri::command]
pub async fn list_audit_logs(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<AuditLogEntry>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_audit_logs(limit)).await
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_settings()).await
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let st = state.inner().clone();
    run_blocking(move || st.update_settings(settings)).await
}

#[tauri::command]
pub async fn reset_session_data(state: State<'_, AppState>) -> Result<(), String> {
    state.reset_session_data().await.map_err(err_str)
}

#[tauri::command]
pub async fn discover_lan(state: State<'_, AppState>) -> Result<LanDiscoverySnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || st.discover_lan()).await
}

#[tauri::command]
pub async fn trace_route(
    state: State<'_, AppState>,
    target: String,
    tcp_port: Option<u16>,
    session_id: Option<String>,
    flow_id: Option<String>,
) -> Result<RouteTrace, String> {
    state
        .trace_route(target, tcp_port, session_id, flow_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn list_route_traces(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<RouteTrace>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_route_traces(limit)).await
}

#[tauri::command]
pub async fn get_route_trace(
    state: State<'_, AppState>,
    trace_id: String,
) -> Result<Option<RouteTrace>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_route_trace(&trace_id)).await
}

#[tauri::command]
pub async fn enrich_ip_online(
    state: State<'_, AppState>,
    ip: String,
) -> Result<GeoRecord, String> {
    state.enrich_ip_online(ip).await.map_err(err_str)
}

#[tauri::command]
pub async fn query_ripe_atlas(
    state: State<'_, AppState>,
    target_ip: String,
    local_trace_id: Option<String>,
) -> Result<Vec<RouteTrace>, String> {
    state
        .query_ripe_atlas(target_ip, local_trace_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn get_topology(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<TopologyGraph, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_topology(session_id.as_deref())).await
}

#[tauri::command]
pub async fn get_submarine_cables(
    state: State<'_, AppState>,
) -> Result<Vec<SubmarineCable>, String> {
    Ok(state.get_submarine_cables())
}

#[tauri::command]
pub async fn list_l2_discoveries(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<Vec<L2DiscoveryEvent>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_l2_discoveries(session_id.as_deref())).await
}

#[tauri::command]
pub async fn save_snmp_target(
    state: State<'_, AppState>,
    target: SnmpTargetConfig,
) -> Result<SnmpTargetConfig, String> {
    let st = state.inner().clone();
    run_blocking(move || st.save_snmp_target(target)).await
}

#[tauri::command]
pub async fn list_snmp_targets(
    state: State<'_, AppState>,
) -> Result<Vec<SnmpTargetConfig>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_snmp_targets()).await
}

#[tauri::command]
pub async fn delete_snmp_target(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<(), String> {
    let st = state.inner().clone();
    run_blocking(move || st.delete_snmp_target(&target_id)).await
}

#[tauri::command]
pub async fn poll_snmp_target(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<SnmpPollResult, String> {
    state.poll_snmp_target(target_id).await.map_err(err_str)
}

#[tauri::command]
pub async fn import_inventory_file(
    state: State<'_, AppState>,
    path: String,
) -> Result<Vec<InventoryAsset>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.import_inventory_file(&PathBuf::from(path))).await
}

#[tauri::command]
pub async fn list_inventory_assets(
    state: State<'_, AppState>,
) -> Result<Vec<InventoryAsset>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_inventory_assets()).await
}

#[tauri::command]
pub async fn list_device_interfaces(
    state: State<'_, AppState>,
    device_id: String,
) -> Result<Vec<DeviceInterface>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_device_interfaces(&device_id)).await
}

#[tauri::command]
pub async fn list_alerts(
    state: State<'_, AppState>,
    filter: Option<AlertFilter>,
) -> Result<Vec<AlertRecord>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_alerts(filter)).await
}

#[tauri::command]
pub async fn update_alert_status(
    state: State<'_, AppState>,
    alert_id: String,
    status: AlertStatus,
    analyst_note: Option<String>,
) -> Result<AlertRecord, String> {
    let st = state.inner().clone();
    run_blocking(move || st.update_alert_status(&alert_id, status, analyst_note.as_deref())).await
}

#[tauri::command]
pub async fn run_detection_scan(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<Vec<AlertRecord>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.run_detection_scan(session_id.as_deref())).await
}

#[tauri::command]
pub async fn list_detection_rules(
    state: State<'_, AppState>,
) -> Result<Vec<DetectionRule>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_detection_rules()).await
}

#[tauri::command]
pub async fn set_detection_rule_enabled(
    state: State<'_, AppState>,
    rule_id: String,
    enabled: bool,
) -> Result<DetectionRule, String> {
    let st = state.inner().clone();
    run_blocking(move || st.set_detection_rule_enabled(&rule_id, enabled)).await
}

#[tauri::command]
pub async fn get_ids_availability(
    state: State<'_, AppState>,
) -> Result<ExternalIdsAvailability, String> {
    let st = state.inner().clone();
    run_blocking(move || st.get_ids_availability()).await
}

#[tauri::command]
pub async fn import_ids_log_file(
    state: State<'_, AppState>,
    path: String,
    engine: Option<String>,
    session_id: Option<String>,
) -> Result<IdsImportResult, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        st.import_ids_log_file(&PathBuf::from(path), engine.as_deref(), session_id.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn run_external_ids_on_session(
    state: State<'_, AppState>,
    engine: String,
    session_id: String,
) -> Result<IdsImportResult, String> {
    state
        .run_external_ids_on_session(engine, session_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn list_host_baselines(
    state: State<'_, AppState>,
) -> Result<Vec<HostBaseline>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_host_baselines()).await
}

#[tauri::command]
pub async fn import_anonymizer_list(
    state: State<'_, AppState>,
    path: String,
    default_kind: Option<AnonymizerKind>,
) -> Result<Vec<AnonymizerEntry>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.import_anonymizer_list(&PathBuf::from(path), default_kind)).await
}

#[tauri::command]
pub async fn list_anonymizer_entries(
    state: State<'_, AppState>,
) -> Result<Vec<AnonymizerEntry>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_anonymizer_entries()).await
}

#[tauri::command]
pub async fn import_file_access_log(
    state: State<'_, AppState>,
    path: String,
) -> Result<Vec<FileAccessEvent>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.import_file_access_log(&PathBuf::from(path))).await
}

#[tauri::command]
pub async fn list_file_access_events(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<FileAccessEvent>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_file_access_events(limit)).await
}

#[tauri::command]
pub async fn list_anon_traces(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<Vec<AnonTraceReport>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_anon_traces(session_id.as_deref())).await
}

#[tauri::command]
pub async fn list_data_leak_incidents(
    state: State<'_, AppState>,
    filter: Option<LeakReportFilter>,
) -> Result<Vec<DataLeakIncident>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_data_leak_incidents(filter)).await
}

#[tauri::command]
pub async fn list_incidents(state: State<'_, AppState>) -> Result<Vec<IncidentRecord>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_incidents()).await
}

#[tauri::command]
pub async fn create_incident(
    state: State<'_, AppState>,
    title: String,
    summary: String,
    severity: AlertSeverity,
    target_ip: Option<String>,
    linked_alert_id: Option<String>,
) -> Result<IncidentRecord, String> {
    let st = state.inner().clone();
    run_blocking(move || st.create_incident(title, summary, severity, target_ip, linked_alert_id))
        .await
}

#[tauri::command]
pub async fn update_incident_status(
    state: State<'_, AppState>,
    incident_id: String,
    status: IncidentStatus,
    note: Option<String>,
) -> Result<IncidentRecord, String> {
    let st = state.inner().clone();
    run_blocking(move || st.update_incident_status(&incident_id, status, note.as_deref())).await
}

#[tauri::command]
pub async fn add_incident_note(
    state: State<'_, AppState>,
    incident_id: String,
    message: String,
    kind: Option<IncidentEventKind>,
    reference_id: Option<String>,
) -> Result<IncidentRecord, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        st.add_incident_note(&incident_id, &message, kind, reference_id.as_deref())
    })
    .await
}

#[tauri::command]
pub async fn save_incident_postmortem(
    state: State<'_, AppState>,
    incident_id: String,
    postmortem_note: String,
) -> Result<IncidentRecord, String> {
    let st = state.inner().clone();
    run_blocking(move || st.save_incident_postmortem(&incident_id, &postmortem_note)).await
}

#[tauri::command]
pub async fn check_target_outage(
    state: State<'_, AppState>,
    target_ip: String,
    tcp_port: Option<u16>,
) -> Result<OutageCheckResult, String> {
    state
        .check_target_outage(target_ip, tcp_port)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn compute_blast_radius(
    state: State<'_, AppState>,
    device_id_or_ip: String,
) -> Result<Option<BlastRadiusSummary>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.compute_blast_radius(&device_id_or_ip)).await
}

#[tauri::command]
pub async fn save_integration(
    state: State<'_, AppState>,
    config: IntegrationConfig,
) -> Result<IntegrationConfig, String> {
    let st = state.inner().clone();
    run_blocking(move || st.save_integration(config)).await
}

#[tauri::command]
pub async fn list_integrations(
    state: State<'_, AppState>,
) -> Result<Vec<IntegrationConfig>, String> {
    let st = state.inner().clone();
    run_blocking(move || st.list_integrations()).await
}

#[tauri::command]
pub async fn delete_integration(
    state: State<'_, AppState>,
    integration_id: String,
) -> Result<(), String> {
    let st = state.inner().clone();
    run_blocking(move || st.delete_integration(&integration_id)).await
}

#[tauri::command]
pub async fn sync_integration(
    state: State<'_, AppState>,
    integration_id: String,
    incident_id: Option<String>,
) -> Result<IntegrationSyncResult, String> {
    state
        .sync_integration(integration_id, incident_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn export_incident_webhook(
    state: State<'_, AppState>,
    integration_id: String,
    incident_id: String,
) -> Result<String, String> {
    state
        .export_incident_webhook(integration_id, incident_id)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn list_simulation_scenarios(
    state: State<'_, AppState>,
) -> Result<Vec<SimulationScenarioInfo>, String> {
    Ok(state.list_simulation_scenarios())
}

#[tauri::command]
pub async fn run_simulation_scenario(
    state: State<'_, AppState>,
    scenario_id: String,
) -> Result<SimulationRunResult, String> {
    let st = state.inner().clone();
    run_blocking(move || st.run_simulation_scenario(&scenario_id)).await
}

#[tauri::command]
pub async fn check_storage_health(
    state: State<'_, AppState>,
) -> Result<StorageHealthReport, String> {
    let st = state.inner().clone();
    run_blocking(move || st.check_storage_health()).await
}

#[tauri::command]
pub async fn optimize_database(
    state: State<'_, AppState>,
) -> Result<StorageHealthReport, String> {
    let st = state.inner().clone();
    run_blocking(move || st.optimize_database()).await
}
