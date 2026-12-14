//! Tauri v2 desktop application entry point wiring state, plugins, commands,
//! background telemetry polling, and clean exit teardown.

pub mod commands;
pub mod state;

use tauri::Manager;

use crate::state::AppState;

/// Builds and runs the NETPATH EXPLORER Tauri v2 desktop application.
pub fn run() {
    let state = AppState::open_default().expect("Failed to initialize NETPATH EXPLORER state");

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .setup(|app| {
            let state = app.state::<AppState>().inner().clone();
            state.start_background_poller(Some(app.handle().clone()));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_snapshot,
            commands::list_sessions,
            commands::list_live_sockets,
            commands::list_flows,
            commands::get_flow_evidence,
            commands::list_packets,
            commands::get_packet_detail,
            commands::deep_decode_packet_tshark,
            commands::import_pcap,
            commands::list_adapters,
            commands::start_capture,
            commands::stop_capture,
            commands::list_audit_logs,
            commands::get_settings,
            commands::update_settings,
            commands::reset_session_data,
            commands::discover_lan,
            commands::trace_route,
            commands::list_route_traces,
            commands::get_route_trace,
            commands::enrich_ip_online,
            commands::query_ripe_atlas,
            commands::get_topology,
            commands::get_submarine_cables,
            commands::list_l2_discoveries,
            commands::save_snmp_target,
            commands::list_snmp_targets,
            commands::delete_snmp_target,
            commands::poll_snmp_target,
            commands::import_inventory_file,
            commands::list_inventory_assets,
            commands::list_device_interfaces,
            commands::list_alerts,
            commands::update_alert_status,
            commands::run_detection_scan,
            commands::list_detection_rules,
            commands::set_detection_rule_enabled,
            commands::get_ids_availability,
            commands::import_ids_log_file,
            commands::run_external_ids_on_session,
            commands::list_host_baselines,
            commands::import_anonymizer_list,
            commands::list_anonymizer_entries,
            commands::import_file_access_log,
            commands::list_file_access_events,
            commands::list_anon_traces,
            commands::list_data_leak_incidents,
            commands::list_incidents,
            commands::create_incident,
            commands::update_incident_status,
            commands::add_incident_note,
            commands::save_incident_postmortem,
            commands::check_target_outage,
            commands::compute_blast_radius,
            commands::save_integration,
            commands::list_integrations,
            commands::delete_integration,
            commands::sync_integration,
            commands::export_incident_webhook,
            commands::list_simulation_scenarios,
            commands::run_simulation_scenario,
            commands::check_storage_health,
            commands::optimize_database,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build NETPATH EXPLORER Tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let state = app_handle.state::<AppState>().inner().clone();
            tauri::async_runtime::block_on(async move {
                let _ = state.stop_capture().await;
            });
        }
    });
}
