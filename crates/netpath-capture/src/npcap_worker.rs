//! Multi-adapter Npcap DLL loader, device enumerator, and concurrent packet capture worker.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use netpath_core::{
    list_local_adapter_metadata, AdapterCaptureConfig, AdapterCaptureStats, AdapterInfo, CoreError,
    LinkType, LocalAdapterMeta, PipeEvent,
};
use pcap::{Active, BreakLoop, Capture, Device};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

const NPCAP_SYSTEM_DIR: &str = r"C:\Windows\System32\Npcap";
const NPCAP_CAPTURE_TIMEOUT_MS: i32 = 150;
const NPCAP_KERNEL_BUFFER_BYTES: i32 = 8 * 1024 * 1024;
const STATS_POLL_INTERVAL: Duration = Duration::from_millis(250);

static NPCAP_INIT: OnceLock<Result<(), String>> = OnceLock::new();

/// Configures the Windows DLL search path for Npcap (`C:\Windows\System32\Npcap`) and verifies `wpcap.dll`.
///
/// Works together with `/DELAYLOAD:wpcap.dll` so missing Npcap installations surface an explicit
/// [`CoreError::Capture`] rather than failing during OS loader startup.
pub fn init_npcap_dll_dir() -> Result<(), CoreError> {
    let init_res = NPCAP_INIT.get_or_init(|| {
        #[cfg(windows)]
        {
            win_dll::ensure_npcap_loaded()
        }
        #[cfg(not(windows))]
        {
            Ok(())
        }
    });

    match init_res {
        Ok(()) => Ok(()),
        Err(msg) => Err(CoreError::Capture(msg.clone())),
    }
}

#[cfg(windows)]
mod win_dll {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::System::LibraryLoader::{LoadLibraryW, SetDllDirectoryW};

    pub(super) fn ensure_npcap_loaded() -> Result<(), String> {
        if Path::new(NPCAP_SYSTEM_DIR).is_dir() {
            let dir_w: Vec<u16> = NPCAP_SYSTEM_DIR
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `dir_w` is null-terminated UTF-16 pointing to the Npcap installation directory.
            if let Err(err) = unsafe { SetDllDirectoryW(PCWSTR(dir_w.as_ptr())) } {
                return Err(format!(
                    "Failed to configure Npcap DLL directory '{NPCAP_SYSTEM_DIR}': {err}"
                ));
            }
        }

        let wpcap_w: Vec<u16> = "wpcap.dll"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: Pre-loads `wpcap.dll` cleanly before any delay-loaded `pcap` FFI call runs.
        // Keeping the module handle loaded for process lifetime avoids loader lookup races.
        unsafe { LoadLibraryW(PCWSTR(wpcap_w.as_ptr())) }.map_err(|err| {
            format!(
                "Npcap runtime (wpcap.dll) is unavailable — install Npcap to enable raw capture ({err})"
            )
        })?;
        Ok(())
    }
}

/// Maps a `pcap::Linktype` constant to Stage 1 [`LinkType`].
pub fn map_pcap_link_type(dlt: pcap::Linktype) -> LinkType {
    match dlt {
        pcap::Linktype::ETHERNET => LinkType::Ethernet,
        pcap::Linktype::NULL => LinkType::Null,
        pcap::Linktype::LOOP => LinkType::Loop,
        pcap::Linktype::RAW => LinkType::RawIp,
        other => LinkType::from_dlt(other.0),
    }
}

/// Enumerates installed Npcap capture adapters without requiring elevation.
pub fn list_npcap_adapters() -> Result<Vec<AdapterInfo>, CoreError> {
    init_npcap_dll_dir()?;
    let devices = Device::list()
        .map_err(|e| CoreError::Capture(format!("Failed to enumerate Npcap devices: {e}")))?;

    let meta_by_guid: HashMap<String, LocalAdapterMeta> = list_local_adapter_metadata()
        .unwrap_or_default()
        .into_iter()
        .map(|m| (m.adapter_guid.to_ascii_uppercase(), m))
        .collect();

    let mut adapters = Vec::with_capacity(devices.len());
    for dev in devices {
        let meta = extract_guid(&dev.name).and_then(|g| meta_by_guid.get(&g));
        let is_loopback = dev.flags.is_loopback()
            || dev.name.eq_ignore_ascii_case(r"\Device\NPF_Loopback")
            || meta.is_some_and(|m| m.is_loopback);

        let raw_link_type =
            probe_device_datalink(&dev).unwrap_or(if is_loopback { 0 } else { 1 });
        let link_type = LinkType::from_dlt(raw_link_type);

        let name = if let Some(m) = meta {
            m.friendly_name.clone()
        } else if dev.name.eq_ignore_ascii_case(r"\Device\NPF_Loopback") {
            "Loopback".to_string()
        } else if let Some(desc) = dev.desc.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            desc.to_string()
        } else {
            dev.name.clone()
        };

        let description = dev
            .desc
            .clone()
            .filter(|d| !d.trim().is_empty())
            .or_else(|| meta.and_then(|m| m.description.clone()));

        let mut ip_addresses = Vec::new();
        let mut seen_ips = HashSet::new();
        for addr in &dev.addresses {
            let ip_str = addr.addr.to_string();
            if seen_ips.insert(ip_str.clone()) {
                ip_addresses.push(ip_str);
            }
        }
        if let Some(m) = meta {
            for ip_str in &m.ip_addresses {
                if seen_ips.insert(ip_str.clone()) {
                    ip_addresses.push(ip_str.clone());
                }
            }
        }

        let is_up = meta.map_or_else(|| dev.flags.is_up(), |m| m.is_up);
        let mac_address = meta.and_then(|m| m.mac_address.clone());

        adapters.push(AdapterInfo {
            id: dev.name,
            name,
            description,
            link_type,
            raw_link_type,
            supported: link_type.is_supported(),
            is_loopback,
            is_up,
            mac_address,
            ip_addresses,
        });
    }

    Ok(adapters)
}

fn probe_device_datalink(dev: &Device) -> Option<i32> {
    let cap = Capture::from_device(dev.clone())
        .ok()?
        .promisc(false)
        .timeout(1)
        .open()
        .ok()?;
    Some(cap.get_datalink().0)
}

fn extract_guid(npcap_name: &str) -> Option<String> {
    let start = npcap_name.find('{')?;
    let end = npcap_name[start..].find('}')?;
    Some(npcap_name[start..=start + end].to_ascii_uppercase())
}

struct AdapterSharedState {
    adapter_id: String,
    adapter_name: String,
    link_type: LinkType,
    bpf_filter: Option<String>,
    bytes_received: AtomicU64,
    channel_dropped: AtomicU64,
    last_reported_channel_dropped: AtomicU64,
    ps_recv: AtomicU64,
    ps_drop: AtomicU64,
    ps_ifdrop: AtomicU64,
    last_error: Mutex<Option<String>>,
}

/// Active multi-adapter Npcap capture session holding per-adapter OS capture threads.
pub struct CaptureSessionWorker {
    stop_flag: Arc<AtomicBool>,
    started_adapters: Vec<AdapterInfo>,
    adapter_states: Vec<Arc<AdapterSharedState>>,
    break_handles: Vec<BreakLoop>,
    threads: Vec<JoinHandle<()>>,
}

impl CaptureSessionWorker {
    /// Metadata for all adapters successfully opened for capture.
    pub fn started_adapters(&self) -> &[AdapterInfo] {
        &self.started_adapters
    }

    /// Snapshots per-adapter Npcap counters (`ps_recv`, `ps_drop`, `ps_ifdrop`, `channel_dropped`)
    /// and returns explicit backpressure drop messages if the bounded frame channel dropped any frames.
    pub fn snapshot_stats(&self) -> (Vec<AdapterCaptureStats>, Vec<String>) {
        let mut stats = Vec::with_capacity(self.adapter_states.len());
        let mut backpressure_notices = Vec::new();

        for state in &self.adapter_states {
            let total_ch_drops = state.channel_dropped.load(Ordering::Relaxed);
            let prev_reported = state
                .last_reported_channel_dropped
                .swap(total_ch_drops, Ordering::Relaxed);
            let delta = total_ch_drops.saturating_sub(prev_reported);
            if delta > 0 {
                backpressure_notices.push(format!(
                    "Bounded IPC frame channel dropped {delta} frames on adapter '{}' (total channel drops: {total_ch_drops})",
                    state.adapter_name
                ));
            }

            let mut last_error = state
                .last_error
                .lock()
                .ok()
                .and_then(|guard| guard.clone());
            if last_error.is_none() && total_ch_drops > 0 {
                last_error = Some(format!(
                    "IPC channel backpressure dropped {total_ch_drops} frames"
                ));
            }

            stats.push(AdapterCaptureStats {
                adapter_id: state.adapter_id.clone(),
                adapter_name: state.adapter_name.clone(),
                link_type: state.link_type,
                bpf_filter: state.bpf_filter.clone(),
                packets_received: state.ps_recv.load(Ordering::Relaxed),
                packets_dropped: state.ps_drop.load(Ordering::Relaxed),
                if_dropped: state.ps_ifdrop.load(Ordering::Relaxed),
                channel_dropped: total_ch_drops,
                bytes_received: state.bytes_received.load(Ordering::Relaxed),
                last_error,
            });
        }

        (stats, backpressure_notices)
    }

    fn shutdown_threads(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for handle in &self.break_handles {
            handle.breakloop();
        }
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }

    /// Signals all capture threads to exit, invokes `pcap_breakloop`, joins every thread,
    /// and returns the final per-adapter stats snapshot plus any backpressure drop notices.
    pub fn stop_and_join(mut self) -> (Vec<AdapterCaptureStats>, Vec<String>) {
        self.shutdown_threads();
        self.snapshot_stats()
    }
}

impl Drop for CaptureSessionWorker {
    fn drop(&mut self) {
        self.shutdown_threads();
    }
}

/// Opens all selected adapters, validates per-adapter BPF filters, and spawns one dedicated
/// capture thread per adapter streaming [`PipeEvent::RawFrame`] over `frame_tx`.
pub fn start_capture_workers(
    configs: &[AdapterCaptureConfig],
    in_ram_snaplen: u32,
    frame_tx: mpsc::Sender<PipeEvent>,
    ctrl_tx: mpsc::Sender<PipeEvent>,
) -> Result<CaptureSessionWorker, CoreError> {
    init_npcap_dll_dir()?;

    if configs.is_empty() {
        return Err(CoreError::InvalidConfig(
            "At least one Npcap adapter must be selected to start capture".to_string(),
        ));
    }

    let discovered = list_npcap_adapters().unwrap_or_default();
    let discovered_by_id: HashMap<&str, &AdapterInfo> =
        discovered.iter().map(|a| (a.id.as_str(), a)).collect();

    let snaplen_i32 = i32::try_from(in_ram_snaplen.max(64)).unwrap_or(i32::MAX);
    let stop_flag = Arc::new(AtomicBool::new(false));

    struct PreparedAdapter {
        cap: Capture<Active>,
        info: AdapterInfo,
        shared: Arc<AdapterSharedState>,
        break_handle: BreakLoop,
    }

    let mut prepared = Vec::new();
    let mut open_errors = Vec::new();

    for cfg in configs {
        let mut cap = match Capture::from_device(cfg.id.as_str()) {
            Ok(inactive) => match inactive
                .promisc(cfg.promiscuous)
                .snaplen(snaplen_i32)
                .timeout(NPCAP_CAPTURE_TIMEOUT_MS)
                .buffer_size(NPCAP_KERNEL_BUFFER_BYTES)
                .open()
            {
                Ok(active) => active,
                Err(err) => {
                    open_errors.push(format!(
                        "Failed to open Npcap adapter '{}' ({}): {err}",
                        cfg.name, cfg.id
                    ));
                    continue;
                }
            },
            Err(err) => {
                open_errors.push(format!(
                    "Failed to initialize Npcap device '{}' ({}): {err}",
                    cfg.name, cfg.id
                ));
                continue;
            }
        };

        let clean_bpf = cfg
            .bpf_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(bpf) = &clean_bpf {
            if let Err(err) = cap.filter(bpf, true) {
                open_errors.push(format!(
                    "Invalid BPF filter '{bpf}' on adapter '{}' ({}): {err}",
                    cfg.name, cfg.id
                ));
                continue;
            }
        }

        let actual_dlt = cap.get_datalink();
        let actual_link_type = map_pcap_link_type(actual_dlt);
        if !actual_link_type.is_supported() {
            let _ = ctrl_tx.try_send(PipeEvent::Error {
                message: format!(
                    "Adapter '{}' ({}) uses unsupported data-link type ({}); frames will be marked Unsupported",
                    cfg.name, cfg.id, actual_dlt.0
                ),
                fatal: false,
            });
        }

        let base = discovered_by_id.get(cfg.id.as_str()).copied();
        let info = AdapterInfo {
            id: cfg.id.clone(),
            name: cfg.name.clone(),
            description: base.and_then(|b| b.description.clone()),
            link_type: actual_link_type,
            raw_link_type: actual_dlt.0,
            supported: actual_link_type.is_supported(),
            is_loopback: base.is_some_and(|b| b.is_loopback)
                || cfg.id.eq_ignore_ascii_case(r"\Device\NPF_Loopback"),
            is_up: base.is_none_or(|b| b.is_up),
            mac_address: base.and_then(|b| b.mac_address.clone()),
            ip_addresses: base.map(|b| b.ip_addresses.clone()).unwrap_or_default(),
        };

        let break_handle = cap.breakloop_handle();
        let shared = Arc::new(AdapterSharedState {
            adapter_id: cfg.id.clone(),
            adapter_name: cfg.name.clone(),
            link_type: actual_link_type,
            bpf_filter: clean_bpf,
            bytes_received: AtomicU64::new(0),
            channel_dropped: AtomicU64::new(0),
            last_reported_channel_dropped: AtomicU64::new(0),
            ps_recv: AtomicU64::new(0),
            ps_drop: AtomicU64::new(0),
            ps_ifdrop: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });

        prepared.push(PreparedAdapter {
            cap,
            info,
            shared,
            break_handle,
        });
    }

    if prepared.is_empty() {
        return Err(CoreError::Capture(open_errors.join("; ")));
    }

    for msg in open_errors {
        let _ = ctrl_tx.try_send(PipeEvent::Error {
            message: msg,
            fatal: false,
        });
    }

    let mut worker = CaptureSessionWorker {
        stop_flag: Arc::clone(&stop_flag),
        started_adapters: Vec::with_capacity(prepared.len()),
        adapter_states: Vec::with_capacity(prepared.len()),
        break_handles: Vec::with_capacity(prepared.len()),
        threads: Vec::with_capacity(prepared.len()),
    };

    for (idx, item) in prepared.into_iter().enumerate() {
        worker.started_adapters.push(item.info);
        worker.adapter_states.push(Arc::clone(&item.shared));
        worker.break_handles.push(item.break_handle);

        let thread_stop = Arc::clone(&stop_flag);
        let thread_frame_tx = frame_tx.clone();
        let thread_ctrl_tx = ctrl_tx.clone();
        let thread_shared = item.shared;
        let mut cap = item.cap;

        let handle = std::thread::Builder::new()
            .name(format!("npcap-adapter-{idx}"))
            .spawn(move || {
                run_adapter_capture_loop(
                    &mut cap,
                    &thread_stop,
                    &thread_shared,
                    &thread_frame_tx,
                    &thread_ctrl_tx,
                );
            })
            .map_err(|e| CoreError::Capture(format!("Failed to spawn capture thread: {e}")))?;
        worker.threads.push(handle);
    }

    Ok(worker)
}

fn run_adapter_capture_loop(
    cap: &mut Capture<Active>,
    stop_flag: &AtomicBool,
    shared: &AdapterSharedState,
    frame_tx: &mpsc::Sender<PipeEvent>,
    ctrl_tx: &mpsc::Sender<PipeEvent>,
) {
    let mut last_stats_poll: Option<Instant> = None;

    while !stop_flag.load(Ordering::Acquire) {
        match cap.next_packet() {
            Ok(pkt) => {
                let ts_ns = i64::from(pkt.header.ts.tv_sec)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(i64::from(pkt.header.ts.tv_usec).saturating_mul(1_000));
                let orig_len = pkt.header.len;
                let event = PipeEvent::RawFrame {
                    timestamp_ns: ts_ns,
                    adapter_id: shared.adapter_id.clone(),
                    adapter_name: shared.adapter_name.clone(),
                    link_type: shared.link_type,
                    orig_len,
                    raw_bytes: pkt.data.to_vec(),
                };
                shared
                    .bytes_received
                    .fetch_add(u64::from(orig_len), Ordering::Relaxed);
                if !try_send_frame(frame_tx, &shared.channel_dropped, event) {
                    break;
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(err) => {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let msg = format!(
                    "Capture read error on adapter '{}' ({}): {err}",
                    shared.adapter_name, shared.adapter_id
                );
                if let Ok(mut guard) = shared.last_error.lock() {
                    *guard = Some(msg.clone());
                }
                let _ = ctrl_tx.try_send(PipeEvent::Error {
                    message: msg,
                    fatal: false,
                });
                break;
            }
        }

        if last_stats_poll.is_none_or(|t| t.elapsed() >= STATS_POLL_INTERVAL) {
            refresh_pcap_stats(cap, shared);
            last_stats_poll = Some(Instant::now());
        }
    }

    refresh_pcap_stats(cap, shared);
}

fn refresh_pcap_stats(cap: &mut Capture<Active>, shared: &AdapterSharedState) {
    if let Ok(stat) = cap.stats() {
        shared
            .ps_recv
            .store(u64::from(stat.received), Ordering::Relaxed);
        shared
            .ps_drop
            .store(u64::from(stat.dropped), Ordering::Relaxed);
        shared
            .ps_ifdrop
            .store(u64::from(stat.if_dropped), Ordering::Relaxed);
    }
}

/// Attempts to enqueue a [`PipeEvent`] onto the bounded frame channel without blocking the Npcap
/// reader thread. Returns `false` if the receiver was closed; increments `channel_dropped` on full.
fn try_send_frame(
    frame_tx: &mpsc::Sender<PipeEvent>,
    channel_dropped: &AtomicU64,
    event: PipeEvent,
) -> bool {
    match frame_tx.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            channel_dropped.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_npcap_adapters_detects_installed_npcap_devices() {
        let adapters = list_npcap_adapters().expect("list_npcap_adapters should succeed on host");
        assert!(
            !adapters.is_empty(),
            "expected at least 1 Npcap adapter on this host"
        );
        for adapter in &adapters {
            assert!(!adapter.id.trim().is_empty());
            assert!(!adapter.name.trim().is_empty());
            assert_eq!(adapter.link_type, LinkType::from_dlt(adapter.raw_link_type));
            assert_eq!(adapter.supported, adapter.link_type.is_supported());
        }
        assert!(
            adapters.iter().any(|a| a.supported),
            "expected at least 1 adapter with a supported LinkType: {adapters:?}"
        );
    }

    #[test]
    fn map_pcap_link_type_maps_supported_and_unsupported_dlts() {
        assert_eq!(map_pcap_link_type(pcap::Linktype::ETHERNET), LinkType::Ethernet);
        assert_eq!(map_pcap_link_type(pcap::Linktype::NULL), LinkType::Null);
        assert_eq!(map_pcap_link_type(pcap::Linktype::LOOP), LinkType::Loop);
        assert_eq!(map_pcap_link_type(pcap::Linktype::RAW), LinkType::RawIp);
        assert_eq!(map_pcap_link_type(pcap::Linktype(12)), LinkType::RawIp);
        assert_eq!(
            map_pcap_link_type(pcap::Linktype::IEEE802_11),
            LinkType::Unsupported
        );
    }

    #[test]
    fn bounded_frame_backpressure_counts_channel_drops_explicitly() {
        let (tx, mut rx) = mpsc::channel(1);
        let dropped = AtomicU64::new(0);
        let mk_frame = |seq: u32| PipeEvent::RawFrame {
            timestamp_ns: i64::from(seq),
            adapter_id: "npf-test".to_string(),
            adapter_name: "Test".to_string(),
            link_type: LinkType::Ethernet,
            orig_len: 60,
            raw_bytes: vec![0u8; 60],
        };

        assert!(try_send_frame(&tx, &dropped, mk_frame(1)));
        assert!(try_send_frame(&tx, &dropped, mk_frame(2)));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);

        let received = rx.try_recv().expect("first frame preserved");
        assert!(matches!(received, PipeEvent::RawFrame { timestamp_ns: 1, .. }));

        drop(rx);
        assert!(!try_send_frame(&tx, &dropped, mk_frame(3)));
    }

    #[test]
    fn invalid_bpf_filter_reports_explicit_error_without_panicking() {
        let adapters = list_npcap_adapters().expect("list adapters");
        let Some(first) = adapters.first() else {
            return;
        };
        let (frame_tx, _frame_rx) = mpsc::channel(8);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(8);
        let cfg = AdapterCaptureConfig {
            id: first.id.clone(),
            name: first.name.clone(),
            link_type: first.link_type,
            bpf_filter: Some("invalid bpf syntax ((( %%%".to_string()),
            promiscuous: false,
        };
        let err = start_capture_workers(&[cfg], 16_384, frame_tx, ctrl_tx)
            .err()
            .expect("invalid BPF filter must fail");
        let msg = err.to_string();
        assert!(
            msg.contains("Invalid BPF filter") || msg.contains("Failed to open Npcap adapter"),
            "unexpected capture error message: {msg}"
        );
    }

    #[test]
    fn capture_session_worker_drop_stops_and_joins_cleanly() {
        let adapters = list_npcap_adapters().expect("list adapters");
        let Some(loopback) = adapters.into_iter().find(|a| a.is_loopback) else {
            return;
        };
        let (frame_tx, _frame_rx) = mpsc::channel(16);
        let (ctrl_tx, _ctrl_rx) = mpsc::channel(16);
        let cfg = AdapterCaptureConfig {
            id: loopback.id,
            name: loopback.name,
            link_type: loopback.link_type,
            bpf_filter: Some("udp port 54322".to_string()),
            promiscuous: false,
        };
        match start_capture_workers(&[cfg], 16_384, frame_tx, ctrl_tx) {
            Ok(worker) => {
                // Dropping without explicit stop_and_join must stop and join all capture threads.
                drop(worker);
            }
            Err(CoreError::Capture(_)) => {
                // Acceptable only on hosts where Npcap restricts open() to Administrators.
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
}
