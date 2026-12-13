//! Typed Tauri IPC commands exposed to the React frontend.

use std::path::PathBuf;

use netpath_core::{
    AdapterCaptureConfig, AdapterInfo, AppSettings, AuditLogEntry, CaptureSession, CoreError,
    FlowEvidence, FlowFilter, FlowRecord, PacketFilter, PacketRecord, SocketSnapshot,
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
