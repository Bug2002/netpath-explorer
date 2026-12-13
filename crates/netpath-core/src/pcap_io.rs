//! Multi-IDB PCAPNG ring-buffer writer, `.pcap`/`.pcapng` batch importer with SHA-256 verification,
//! and privacy-enforced packet byte reader.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::{Block, PcapNgReader, PcapNgWriter};
use pcap_file::DataLink;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::correlator::{CorrelatedOutput, FlowCorrelator};
use crate::decoder::dissect_frame;
use crate::model::{
    AdapterCaptureStats, AuditLogEntry, CaptureMode, CaptureSession, CoreError, LinkType,
    PacketReadResult, PacketRecord, PrivacyMode,
};
use crate::privacy::sanitize_frame_for_disk;
use crate::storage::{now_ns, SqliteStore, SqliteWriteTx};

const IMPORT_BATCH_SIZE: usize = 500;
const MIN_RING_SEGMENT_BYTES: u64 = 512;
const DEFAULT_IDB_SNAPLEN: u32 = 65_535;
const EPB_FIXED_OVERHEAD_BYTES: u64 = 32;

/// Outcome returned when appending one packet to [`PcapngRingWriter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteOutcome {
    /// Absolute or configured path of the PCAPNG segment file containing this packet.
    pub file_path: String,
    /// 1-based packet index within `file_path` (matching Wireshark `frame.number`).
    pub packet_index: u32,
    /// Segment paths deleted from disk to enforce the global `max_segments` cap.
    pub evicted_files: Vec<String>,
}

struct CountingWriter<W: Write> {
    inner: W,
    bytes_written: u64,
}

impl<W: Write> CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            bytes_written: 0,
        }
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug, Clone)]
struct RegisteredInterface {
    name: String,
    link_type: LinkType,
    data_link: DataLink,
}

struct ActiveSegment {
    file_path: String,
    writer: PcapNgWriter<CountingWriter<BufWriter<File>>>,
    packet_count: u32,
}

/// Bounded multi-interface PCAPNG ring-buffer writer rotating on byte cap and evicting oldest segments.
pub struct PcapngRingWriter {
    dir: PathBuf,
    max_segment_bytes: u64,
    max_segments: u32,
    interfaces: Vec<RegisteredInterface>,
    next_segment_seq: u64,
    active: Option<ActiveSegment>,
}

impl PcapngRingWriter {
    /// Creates a new ring-buffer writer storing segments inside `dir`.
    pub fn new(
        dir: impl AsRef<Path>,
        max_segment_bytes: u64,
        max_segments: u32,
    ) -> Result<Self, CoreError> {
        if max_segment_bytes < MIN_RING_SEGMENT_BYTES {
            return Err(CoreError::InvalidConfig(format!(
                "max_segment_bytes must be >= {MIN_RING_SEGMENT_BYTES}"
            )));
        }
        if max_segments < 1 {
            return Err(CoreError::InvalidConfig(
                "max_segments must be >= 1".to_string(),
            ));
        }

        let dir_path = normalize_ring_dir(dir.as_ref())?;

        let existing = list_segment_files(&dir_path)?;
        let max_seq = existing
            .iter()
            .filter_map(|p| parse_segment_seq(p))
            .max()
            .unwrap_or(0);

        Ok(Self {
            dir: dir_path,
            max_segment_bytes,
            max_segments,
            interfaces: Vec::new(),
            next_segment_seq: max_seq + 1,
            active: None,
        })
    }

    /// Registers a capture interface and returns its 0-based PCAPNG Interface ID (`iface_idx`).
    ///
    /// If a segment file is currently open, immediately emits the new Interface Description Block (IDB)
    /// into that segment so mid-capture interfaces remain valid.
    pub fn register_interface(
        &mut self,
        name: impl Into<String>,
        link_type: LinkType,
    ) -> Result<u32, CoreError> {
        let code = link_type.to_pcapng_linktype().ok_or_else(|| {
            CoreError::InvalidConfig(format!("Unsupported link type for PCAPNG: {link_type:?}"))
        })?;
        let name = name.into();
        let data_link = DataLink::from(u32::from(code));
        let iface_idx = self.interfaces.len() as u32;
        let reg = RegisteredInterface {
            name,
            link_type,
            data_link,
        };

        if let Some(active) = &mut self.active {
            let idb = build_idb(&reg);
            active.writer.write_pcapng_block(idb).map_err(pcap_err)?;
            active.writer.get_mut().flush()?;
        }

        self.interfaces.push(reg);
        Ok(iface_idx)
    }

    /// Writes a packet (preserving `orig_len` alongside `stored_bytes`) to the active segment,
    /// rotating and evicting old segments if needed.
    pub fn write_packet(
        &mut self,
        iface_idx: u32,
        ts_ns: i64,
        orig_len: u32,
        stored_bytes: &[u8],
    ) -> Result<WriteOutcome, CoreError> {
        if (iface_idx as usize) >= self.interfaces.len() {
            return Err(CoreError::InvalidConfig(format!(
                "unregistered interface index {iface_idx}"
            )));
        }

        let _ = self.interfaces[iface_idx as usize].link_type;
        let padded_data_len = ((stored_bytes.len() as u64) + 3) & !3;
        let epb_bytes = EPB_FIXED_OVERHEAD_BYTES + padded_data_len;

        let needs_rotation = match &self.active {
            Some(active) => {
                active.packet_count > 0
                    && active.writer.get_ref().bytes_written.saturating_add(epb_bytes)
                        > self.max_segment_bytes
            }
            None => false,
        };

        if needs_rotation {
            self.close_active_segment()?;
        }

        let mut evicted_files = Vec::new();
        if self.active.is_none() {
            evicted_files = self.open_new_segment()?;
        }

        let active = self
            .active
            .as_mut()
            .ok_or_else(|| CoreError::Capture("active PCAPNG segment missing".to_string()))?;

        let effective_orig_len = orig_len.max(stored_bytes.len() as u32);
        let epb = EnhancedPacketBlock {
            interface_id: iface_idx,
            timestamp: Duration::from_nanos(ts_ns.max(0) as u64),
            original_len: effective_orig_len,
            data: Cow::Borrowed(stored_bytes),
            options: Vec::new(),
        };

        active.writer.write_pcapng_block(epb).map_err(pcap_err)?;
        active.writer.get_mut().flush()?;
        active.packet_count += 1;

        Ok(WriteOutcome {
            file_path: active.file_path.clone(),
            packet_index: active.packet_count,
            evicted_files,
        })
    }

    /// Flushes any buffered bytes of the active PCAPNG segment to disk.
    pub fn flush(&mut self) -> Result<(), CoreError> {
        if let Some(active) = &mut self.active {
            active.writer.get_mut().flush()?;
        }
        Ok(())
    }

    /// Returns `(bytes_used, segment_count)` across the capture directory.
    pub fn current_stats(&self) -> Result<(u64, u32), CoreError> {
        capture_dir_stats(&self.dir)
    }

    fn close_active_segment(&mut self) -> Result<(), CoreError> {
        if let Some(mut active) = self.active.take() {
            active.writer.get_mut().flush()?;
        }
        Ok(())
    }

    fn open_new_segment(&mut self) -> Result<Vec<String>, CoreError> {
        let seq = self.next_segment_seq;
        self.next_segment_seq += 1;
        let seg_path = self.dir.join(format!("seg_{seq:06}.pcapng"));
        let seg_path_str = seg_path.to_string_lossy().into_owned();

        let file = File::create(&seg_path)?;
        let counting = CountingWriter::new(BufWriter::new(file));
        let mut writer = PcapNgWriter::new(counting).map_err(pcap_err)?;

        for reg in &self.interfaces {
            writer
                .write_pcapng_block(build_idb(reg))
                .map_err(pcap_err)?;
        }
        writer.get_mut().flush()?;

        self.active = Some(ActiveSegment {
            file_path: seg_path_str.clone(),
            writer,
            packet_count: 0,
        });

        self.evict_excess_segments(&seg_path)
    }

    fn evict_excess_segments(&self, protected_current: &Path) -> Result<Vec<String>, CoreError> {
        let segments = list_segment_files(&self.dir)?;
        let max_keep = self.max_segments as usize;
        if segments.len() <= max_keep {
            return Ok(Vec::new());
        }

        let mut to_remove = segments.len() - max_keep;
        let mut evicted = Vec::new();

        for path in segments {
            if to_remove == 0 {
                break;
            }
            if path == protected_current {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                evicted.push(path.to_string_lossy().into_owned());
                to_remove -= 1;
            }
        }

        Ok(evicted)
    }
}

impl Drop for PcapngRingWriter {
    fn drop(&mut self) {
        let _ = self.close_active_segment();
    }
}

/// Computes `(total_bytes, segment_count)` for all `.pcapng` files currently in `dir`.
pub fn capture_dir_stats(dir: &Path) -> Result<(u64, u32), CoreError> {
    if !dir.exists() {
        return Ok((0, 0));
    }
    let files = list_segment_files(dir)?;
    let mut total_bytes = 0u64;
    let mut count = 0u32;
    for path in files {
        if let Ok(meta) = fs::metadata(&path) {
            total_bytes = total_bytes.saturating_add(meta.len());
            count = count.saturating_add(1);
        }
    }
    Ok((total_bytes, count))
}

/// Computes lowercase hex SHA-256 and byte length of `path` using streaming reads.
pub fn compute_file_sha256_and_len(path: &Path) -> Result<(String, u64), CoreError> {
    let file = File::open(path)?;
    let total_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok((hex::encode(hasher.finalize()), total_len))
}

/// Batch-imports a `.pcap` or `.pcapng` capture file into `store`, dissecting L2–L7 in RAM,
/// enforcing `privacy_mode` boundaries, anchoring session timestamps to packet timestamps,
/// recording source SHA-256/length for tamper detection, and writing an `"import_pcap"` audit entry
/// inside a single atomic SQLite write transaction.
pub fn import_pcap_file(
    path: &Path,
    store: &SqliteStore,
    privacy_mode: PrivacyMode,
    os_user: &str,
) -> Result<CaptureSession, CoreError> {
    let normalized_path = strip_windows_verbatim_prefix(path.to_path_buf());
    let (sha256, file_len) = compute_file_sha256_and_len(&normalized_path)?;
    let format = detect_capture_format(&normalized_path)?;
    let source_path_str = normalized_path.to_string_lossy().into_owned();
    let session_id = Uuid::new_v4().to_string();
    let fallback_started_ns = now_ns();

    store.with_write_tx(|tx| {
        let initial_session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::PcapImport,
            adapters: Vec::new(),
            privacy_mode,
            source_file_path: Some(source_path_str.clone()),
            source_file_sha256: Some(sha256.clone()),
            source_file_len: Some(file_len),
            started_at_ns: fallback_started_ns,
            ended_at_ns: None,
        };
        tx.upsert_session(&initial_session)?;

        let (adapters, min_ts, max_ts, packet_count) = match format {
            CaptureFormat::PcapNg => import_pcapng_inner(
                &normalized_path,
                &source_path_str,
                &session_id,
                tx,
                privacy_mode,
            )?,
            CaptureFormat::Pcap => import_pcap_inner(
                &normalized_path,
                &source_path_str,
                &session_id,
                tx,
                privacy_mode,
            )?,
        };

        let started_at_ns = min_ts.unwrap_or(fallback_started_ns);
        let ended_at_ns = Some(max_ts.unwrap_or(started_at_ns));

        let final_session = CaptureSession {
            session_id: session_id.clone(),
            mode: CaptureMode::PcapImport,
            adapters,
            privacy_mode,
            source_file_path: Some(source_path_str.clone()),
            source_file_sha256: Some(sha256.clone()),
            source_file_len: Some(file_len),
            started_at_ns,
            ended_at_ns,
        };
        tx.upsert_session(&final_session)?;

        tx.append_audit(&AuditLogEntry {
            audit_id: Uuid::new_v4().to_string(),
            timestamp_ns: now_ns(),
            os_user: os_user.to_string(),
            action: "import_pcap".to_string(),
            details_json: serde_json::json!({
                "session_id": session_id,
                "source_file_path": source_path_str,
                "source_file_sha256": sha256,
                "source_file_len": file_len,
                "packet_count": packet_count,
                "privacy_mode": privacy_mode,
            }),
        })?;

        Ok(final_session)
    })
}

/// Reads stored frame bytes for `packet` from its backing PCAPNG ring segment or verified imported capture.
pub fn read_packet_bytes(packet: &PacketRecord, session: &CaptureSession) -> PacketReadResult {
    if packet.raw_evicted {
        return PacketReadResult::Evicted;
    }

    let path = Path::new(&packet.pcap_file);

    if session.mode == CaptureMode::PcapImport {
        let Ok((actual_sha256, actual_len)) = compute_file_sha256_and_len(path) else {
            return PacketReadResult::SourceMissingOrModified;
        };
        if session.source_file_sha256.as_deref() != Some(actual_sha256.as_str())
            || session.source_file_len != Some(actual_len)
        {
            return PacketReadResult::SourceMissingOrModified;
        }
    }

    if packet.pcap_packet_index == 0 {
        return if session.mode == CaptureMode::PcapImport {
            PacketReadResult::SourceMissingOrModified
        } else {
            PacketReadResult::Evicted
        };
    }

    let read_res = read_frame_at_index(path, packet.pcap_packet_index);
    let mut bytes = match read_res {
        Ok(Some(data)) => data,
        _ => {
            return if session.mode == CaptureMode::PcapImport {
                PacketReadResult::SourceMissingOrModified
            } else {
                PacketReadResult::Evicted
            };
        }
    };

    let max_len = packet.stored_len as usize;
    if bytes.len() > max_len {
        bytes.truncate(max_len);
    }

    let stored_len = bytes.len() as u32;
    let truncated_by_privacy =
        packet.stored_len < packet.orig_len && session.privacy_mode == PrivacyMode::MetadataFirst;

    PacketReadResult::Available {
        bytes,
        orig_len: packet.orig_len,
        stored_len,
        truncated_by_privacy,
    }
}

#[derive(Debug, Clone)]
struct SectionIfaceMeta {
    stats: AdapterCaptureStats,
    local_ips: Vec<IpAddr>,
    local_macs: Vec<String>,
}

type ImportSummary = (Vec<AdapterCaptureStats>, Option<i64>, Option<i64>, u32);

fn import_pcapng_inner(
    path: &Path,
    source_path_str: &str,
    session_id: &str,
    tx: &mut SqliteWriteTx<'_>,
    privacy_mode: PrivacyMode,
) -> Result<ImportSummary, CoreError> {
    let file = File::open(path)?;
    let mut reader = PcapNgReader::new(BufReader::new(file))
        .map_err(|e| CoreError::Parse(format!("Invalid PCAPNG file: {e}")))?;

    let mut correlator = FlowCorrelator::new(session_id.to_string(), privacy_mode);
    let mut batch: Vec<CorrelatedOutput> = Vec::with_capacity(IMPORT_BATCH_SIZE);
    let mut completed_adapters: Vec<AdapterCaptureStats> = Vec::new();
    let mut section_ifaces: Vec<SectionIfaceMeta> = Vec::new();
    sync_section_interfaces(reader.interfaces(), &mut section_ifaces);

    let mut packet_index: u32 = 0;
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;

    while let Some(block_res) = reader.next_block() {
        let (block, state) = block_res
            .map_err(|e| CoreError::Parse(format!("Failed reading PCAPNG block: {e}")))?;

        match block {
            Block::SectionHeader(_) => {
                for iface in section_ifaces.drain(..) {
                    completed_adapters.push(iface.stats);
                }
                sync_section_interfaces(state.interfaces(), &mut section_ifaces);
            }
            Block::InterfaceDescription(_) => {
                sync_section_interfaces(state.interfaces(), &mut section_ifaces);
            }
            Block::EnhancedPacket(epb) => {
                packet_index += 1;
                let iface_id = epb.interface_id as usize;
                let ts_ns = duration_to_i64_ns(epb.timestamp);
                ingest_imported_packet(
                    iface_id,
                    ts_ns,
                    epb.original_len,
                    epb.data.as_ref(),
                    source_path_str,
                    packet_index,
                    privacy_mode,
                    &mut section_ifaces,
                    &mut correlator,
                    &mut batch,
                    tx,
                    &mut min_ts,
                    &mut max_ts,
                )?;
            }
            Block::SimplePacket(spb) => {
                packet_index += 1;
                ingest_imported_packet(
                    0,
                    0,
                    spb.original_len,
                    spb.data.as_ref(),
                    source_path_str,
                    packet_index,
                    privacy_mode,
                    &mut section_ifaces,
                    &mut correlator,
                    &mut batch,
                    tx,
                    &mut min_ts,
                    &mut max_ts,
                )?;
            }
            Block::Packet(pb) => {
                packet_index += 1;
                let iface_id = pb.interface_id as usize;
                let ts_ns = duration_to_i64_ns(pb.timestamp);
                ingest_imported_packet(
                    iface_id,
                    ts_ns,
                    pb.original_len,
                    pb.data.as_ref(),
                    source_path_str,
                    packet_index,
                    privacy_mode,
                    &mut section_ifaces,
                    &mut correlator,
                    &mut batch,
                    tx,
                    &mut min_ts,
                    &mut max_ts,
                )?;
            }
            _ => {}
        }
    }

    if !batch.is_empty() {
        tx.flush_batch(&batch, &[])?;
        batch.clear();
    }

    for iface in section_ifaces {
        completed_adapters.push(iface.stats);
    }

    Ok((completed_adapters, min_ts, max_ts, packet_index))
}

#[allow(clippy::too_many_arguments)]
fn ingest_imported_packet(
    iface_id: usize,
    ts_ns: i64,
    original_len: u32,
    raw: &[u8],
    source_path_str: &str,
    packet_index: u32,
    privacy_mode: PrivacyMode,
    section_ifaces: &mut [SectionIfaceMeta],
    correlator: &mut FlowCorrelator,
    batch: &mut Vec<CorrelatedOutput>,
    tx: &mut SqliteWriteTx<'_>,
    min_ts: &mut Option<i64>,
    max_ts: &mut Option<i64>,
) -> Result<(), CoreError> {
    let iface = section_ifaces.get_mut(iface_id).ok_or_else(|| {
        CoreError::Parse(format!(
            "PCAPNG packet #{packet_index} references missing interface_id {iface_id}"
        ))
    })?;

    let frame = dissect_frame(
        iface.stats.link_type,
        raw,
        &iface.local_ips,
        &iface.local_macs,
    );
    let stored_len = sanitize_frame_for_disk(raw, frame.l4_end_offset, privacy_mode).len() as u32;
    let orig_len = original_len.max(raw.len() as u32);
    let captured_in_ram_len = raw.len() as u32;

    iface.stats.packets_received += 1;
    iface.stats.bytes_received += u64::from(orig_len);

    *min_ts = Some(min_ts.map_or(ts_ns, |m| m.min(ts_ns)));
    *max_ts = Some(max_ts.map_or(ts_ns, |m| m.max(ts_ns)));

    let correlated = correlator.ingest_packet(
        &iface.stats.adapter_name,
        ts_ns,
        orig_len,
        captured_in_ram_len,
        &frame,
        source_path_str,
        packet_index,
        stored_len,
        "pcap_import",
    );
    batch.push(correlated);

    if batch.len() >= IMPORT_BATCH_SIZE {
        tx.flush_batch(batch, &[])?;
        batch.clear();
    }

    Ok(())
}

fn import_pcap_inner(
    path: &Path,
    source_path_str: &str,
    session_id: &str,
    tx: &mut SqliteWriteTx<'_>,
    privacy_mode: PrivacyMode,
) -> Result<ImportSummary, CoreError> {
    let file = File::open(path)?;
    let mut reader = PcapReader::new(BufReader::new(file))
        .map_err(|e| CoreError::Parse(format!("Invalid PCAP file: {e}")))?;
    let header = reader.header();
    let raw_dlt = u32::from(header.datalink) as i32;
    let link_type = LinkType::from_dlt(raw_dlt);
    let iface_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| format!("pcap:{s}"))
        .unwrap_or_else(|| "pcap-0".to_string());

    let mut stats = AdapterCaptureStats {
        adapter_id: "pcap-0".to_string(),
        adapter_name: iface_name.clone(),
        link_type,
        bpf_filter: None,
        packets_received: 0,
        packets_dropped: 0,
        if_dropped: 0,
        channel_dropped: 0,
        bytes_received: 0,
        last_error: (!link_type.is_supported())
            .then(|| format!("Unsupported link-layer encapsulation (DLT {raw_dlt})")),
    };

    let mut correlator = FlowCorrelator::new(session_id.to_string(), privacy_mode);
    let mut batch: Vec<CorrelatedOutput> = Vec::with_capacity(IMPORT_BATCH_SIZE);
    let mut packet_index: u32 = 0;
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;

    while let Some(pkt_res) = reader.next_packet() {
        let pkt = pkt_res
            .map_err(|e| CoreError::Parse(format!("Failed reading PCAP packet: {e}")))?;
        packet_index += 1;
        let ts_ns = duration_to_i64_ns(pkt.timestamp());
        let data = pkt.data();
        let orig_len = pkt.orig_len().max(data.len() as u32);
        let captured_in_ram_len = data.len() as u32;

        let frame = dissect_frame(link_type, data, &[], &[]);
        let stored_len =
            sanitize_frame_for_disk(data, frame.l4_end_offset, privacy_mode).len() as u32;

        stats.packets_received += 1;
        stats.bytes_received += u64::from(orig_len);
        min_ts = Some(min_ts.map_or(ts_ns, |m| m.min(ts_ns)));
        max_ts = Some(max_ts.map_or(ts_ns, |m| m.max(ts_ns)));

        let correlated = correlator.ingest_packet(
            &iface_name,
            ts_ns,
            orig_len,
            captured_in_ram_len,
            &frame,
            source_path_str,
            packet_index,
            stored_len,
            "pcap_import",
        );
        batch.push(correlated);

        if batch.len() >= IMPORT_BATCH_SIZE {
            tx.flush_batch(&batch, &[])?;
            batch.clear();
        }
    }

    if !batch.is_empty() {
        tx.flush_batch(&batch, &[])?;
        batch.clear();
    }

    Ok((vec![stats], min_ts, max_ts, packet_index))
}

fn sync_section_interfaces(
    idbs: &[InterfaceDescriptionBlock<'static>],
    out: &mut Vec<SectionIfaceMeta>,
) {
    while out.len() < idbs.len() {
        let idx = out.len();
        out.push(idb_to_iface_meta(idx, &idbs[idx]));
    }
}

fn idb_to_iface_meta(idx: usize, idb: &InterfaceDescriptionBlock<'_>) -> SectionIfaceMeta {
    let mut name: Option<String> = None;
    let mut desc: Option<String> = None;
    let mut local_ips = Vec::new();
    let mut local_macs = Vec::new();

    for opt in &idb.options {
        match opt {
            InterfaceDescriptionOption::IfName(n) if !n.trim().is_empty() => {
                name = Some(n.to_string());
            }
            InterfaceDescriptionOption::IfDescription(d) if !d.trim().is_empty() => {
                desc = Some(d.to_string());
            }
            InterfaceDescriptionOption::IfIpv4Addr(bytes) if bytes.len() >= 4 => {
                local_ips.push(IpAddr::V4(Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                )));
            }
            InterfaceDescriptionOption::IfIpv6Addr(bytes) if bytes.len() >= 16 => {
                if let Ok(octets) = <[u8; 16]>::try_from(&bytes[..16]) {
                    local_ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            InterfaceDescriptionOption::IfMacAddr(bytes) if bytes.len() == 6 => {
                local_macs.push(format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
                ));
            }
            _ => {}
        }
    }

    let raw_dlt = u32::from(idb.linktype) as i32;
    let link_type = LinkType::from_dlt(raw_dlt);
    let adapter_name = name.or(desc).unwrap_or_else(|| format!("interface-{idx}"));

    SectionIfaceMeta {
        stats: AdapterCaptureStats {
            adapter_id: format!("idb-{idx}"),
            adapter_name,
            link_type,
            bpf_filter: None,
            packets_received: 0,
            packets_dropped: 0,
            if_dropped: 0,
            channel_dropped: 0,
            bytes_received: 0,
            last_error: (!link_type.is_supported())
                .then(|| format!("Unsupported link-layer encapsulation (DLT {raw_dlt})")),
        },
        local_ips,
        local_macs,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureFormat {
    Pcap,
    PcapNg,
}

fn detect_capture_format(path: &Path) -> Result<CaptureFormat, CoreError> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic)?;
    if n < 4 {
        return Err(CoreError::Parse(format!(
            "Capture file too small ({n} bytes): {}",
            path.display()
        )));
    }

    let be = u32::from_be_bytes(magic);
    match be {
        0x0A0D_0D0A => Ok(CaptureFormat::PcapNg),
        0xA1B2_C3D4 | 0xD4C3_B2A1 | 0xA1B2_3C4D | 0x4D3C_B2A1 => Ok(CaptureFormat::Pcap),
        _ => Err(CoreError::Parse(format!(
            "Unrecognized capture magic 0x{be:08x} in {}",
            path.display()
        ))),
    }
}

fn read_frame_at_index(path: &Path, target_index: u32) -> Result<Option<Vec<u8>>, CoreError> {
    let format = detect_capture_format(path)?;
    let file = File::open(path)?;
    match format {
        CaptureFormat::PcapNg => {
            let mut reader = PcapNgReader::new(BufReader::new(file))
                .map_err(|e| CoreError::Parse(format!("Invalid PCAPNG file: {e}")))?;
            let mut idx = 0u32;
            while let Some(block_res) = reader.next_block() {
                let (block, _) = block_res
                    .map_err(|e| CoreError::Parse(format!("Failed reading PCAPNG block: {e}")))?;
                let data_opt = match block {
                    Block::EnhancedPacket(epb) => Some(epb.data),
                    Block::SimplePacket(spb) => Some(spb.data),
                    Block::Packet(pb) => Some(pb.data),
                    _ => None,
                };
                if let Some(data) = data_opt {
                    idx += 1;
                    if idx == target_index {
                        return Ok(Some(data.into_owned()));
                    }
                }
            }
            Ok(None)
        }
        CaptureFormat::Pcap => {
            let mut reader = PcapReader::new(BufReader::new(file))
                .map_err(|e| CoreError::Parse(format!("Invalid PCAP file: {e}")))?;
            let mut idx = 0u32;
            while let Some(pkt_res) = reader.next_packet() {
                let pkt = pkt_res
                    .map_err(|e| CoreError::Parse(format!("Failed reading PCAP packet: {e}")))?;
                idx += 1;
                if idx == target_index {
                    return Ok(Some(pkt.data().to_vec()));
                }
            }
            Ok(None)
        }
    }
}

fn build_idb(reg: &RegisteredInterface) -> InterfaceDescriptionBlock<'static> {
    InterfaceDescriptionBlock {
        linktype: reg.data_link,
        snaplen: DEFAULT_IDB_SNAPLEN,
        options: vec![
            InterfaceDescriptionOption::IfName(Cow::Owned(reg.name.clone())),
            InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
        ],
    }
}

fn list_segment_files(dir: &Path) -> Result<Vec<PathBuf>, CoreError> {
    let mut entries = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pcapng"))
        {
            entries.push(path);
        }
    }

    entries.sort_by_key(|path| {
        let seq_opt = parse_segment_seq(path);
        let modified_ns = fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        match seq_opt {
            Some(seq) => (1u8, 0u128, seq, name),
            None => (0u8, modified_ns, 0u64, name),
        }
    });

    Ok(entries)
}

fn parse_segment_seq(path: &Path) -> Option<u64> {
    let stem = path.file_stem()?.to_str()?;
    let rest = stem.strip_prefix("seg_")?;
    rest.parse::<u64>().ok()
}

fn duration_to_i64_ns(dur: Duration) -> i64 {
    dur.as_nanos().min(i64::MAX as u128) as i64
}

fn normalize_ring_dir(path: &Path) -> Result<PathBuf, CoreError> {
    fs::create_dir_all(path)?;
    let canonical = fs::canonicalize(path)?;
    Ok(strip_windows_verbatim_prefix(canonical))
}

/// Strips the Windows `\\?\` (or `\\?\UNC\`) verbatim prefix when safe for external tools,
/// preserving `\\?\` for paths `>= 260` characters or `Volume{...}` GUID paths.
pub fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            let candidate = format!(r"\\{unc}");
            if candidate.len() < 260 {
                return PathBuf::from(candidate);
            }
            return path;
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            if stripped.len() >= 260 || stripped.starts_with("Volume{") {
                return path;
            }
            return PathBuf::from(stripped);
        }
    }
    path
}

fn pcap_err<E: std::fmt::Display>(err: E) -> CoreError {
    CoreError::Parse(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Direction};
    use etherparse::PacketBuilder;
    use pcap_file::pcap::{PcapHeader, PcapPacket, PcapTsResolution, PcapWriter};

    fn build_eth_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2([0xaa; 6], [0xbb; 6])
            .ipv4([10, 0, 0, 2], [8, 8, 8, 8], 64)
            .udp(src_port, dst_port);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, payload).unwrap();
        buf
    }

    #[test]
    fn ring_writer_emits_mid_segment_idb_and_rotates_all_idbs() {
        let dir = std::env::temp_dir().join(format!("netpath_mid_idb_{}", Uuid::new_v4()));
        let mut writer = PcapngRingWriter::new(&dir, 512, 3).unwrap();

        let iface0 = writer.register_interface("Wi-Fi", LinkType::Ethernet).unwrap();
        let pkt0 = build_eth_udp(50000, 5353, b"alpha-packet");
        let o1 = writer
            .write_packet(iface0, 1_000_000_000, pkt0.len() as u32, &pkt0)
            .unwrap();
        assert_eq!(o1.packet_index, 1);

        // Register second interface mid-segment.
        let iface1 = writer.register_interface("Loopback", LinkType::Null).unwrap();
        let mut lo_pkt = Vec::from(2u32.to_ne_bytes());
        lo_pkt.extend_from_slice(&[0x45, 0x00, 0x00, 0x1c]);
        let o2 = writer
            .write_packet(iface1, 1_001_000_000, lo_pkt.len() as u32, &lo_pkt)
            .unwrap();
        assert_eq!(o2.file_path, o1.file_path);
        assert_eq!(o2.packet_index, 2);

        // Write large packets to force rotation and verify the rotated segment has both IDBs.
        let big_payload = vec![0x41u8; 256];
        let big_pkt = build_eth_udp(50001, 80, &big_payload);
        let mut rotated_path = None;
        for step in 0..4 {
            let out = writer
                .write_packet(
                    iface0,
                    1_002_000_000 + step * 1_000_000,
                    big_pkt.len() as u32,
                    &big_pkt,
                )
                .unwrap();
            if out.file_path != o1.file_path {
                rotated_path = Some(out.file_path);
                break;
            }
        }
        writer.flush().unwrap();

        let rotated = rotated_path.expect("expected rotation");
        let file = File::open(&rotated).unwrap();
        let mut reader = PcapNgReader::new(file).unwrap();
        let mut rot_epbs = 0usize;
        while let Some(res) = reader.next_block() {
            let (blk, _) = res.unwrap();
            if matches!(blk, Block::EnhancedPacket(_)) {
                rot_epbs += 1;
            }
        }
        assert!(rot_epbs >= 1);
        assert_eq!(reader.interfaces().len(), 2);

        // Verify original segment also has both IDBs intact.
        let first_file = File::open(&o1.file_path).unwrap();
        let mut first_reader = PcapNgReader::new(first_file).unwrap();
        let mut epb_count = 0usize;
        while let Some(res) = first_reader.next_block() {
            let (blk, _) = res.unwrap();
            if matches!(blk, Block::EnhancedPacket(_)) {
                epb_count += 1;
            }
        }
        assert!(epb_count >= 2);
        assert_eq!(first_reader.interfaces().len(), 2);

        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_legacy_pcap_file_works_and_verifies_bytes() {
        let dir = std::env::temp_dir().join(format!("netpath_legacy_pcap_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let pcap_path = dir.join("legacy.pcap");

        let pkt_bytes = build_eth_udp(53000, 9000, b"legacy-udp-payload");
        {
            let file = File::create(&pcap_path).unwrap();
            let header = PcapHeader {
                datalink: DataLink::ETHERNET,
                ts_resolution: PcapTsResolution::NanoSecond,
                ..Default::default()
            };
            let mut pw = PcapWriter::with_header(file, header).unwrap();
            pw.write_packet(&PcapPacket::new(
                Duration::from_nanos(1_700_000_000_123_456_789),
                pkt_bytes.len() as u32,
                &pkt_bytes,
            ).unwrap())
            .unwrap();
        }

        let store = SqliteStore::open_in_memory().unwrap();
        let session =
            import_pcap_file(&pcap_path, &store, PrivacyMode::MetadataFirst, "Lab").unwrap();
        assert_eq!(session.mode, CaptureMode::PcapImport);
        assert_eq!(session.started_at_ns, 1_700_000_000_123_456_789);
        assert_eq!(session.ended_at_ns, Some(1_700_000_000_123_456_789));

        let packets = store
            .list_packets(Some(&session.session_id), &Default::default())
            .unwrap();
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].pcap_packet_index, 1);
        assert!(packets[0].stored_len < packets[0].orig_len);

        match read_packet_bytes(&packets[0], &session) {
            PacketReadResult::Available {
                bytes,
                truncated_by_privacy,
                ..
            } => {
                assert!(truncated_by_privacy);
                assert_eq!(bytes.len(), packets[0].stored_len as usize);
            }
            other => panic!("expected Available, got {other:?}"),
        }

        // Also test read_packet_bytes with explicit direction/confidence sanity.
        assert_eq!(packets[0].direction, Direction::Unknown);
        assert_eq!(packets[0].confidence, Confidence::Unknown);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_writer_rejects_invalid_bounds_and_unregistered_interface() {
        let dir = std::env::temp_dir().join(format!("netpath_invalid_ring_{}", Uuid::new_v4()));
        assert!(matches!(
            PcapngRingWriter::new(&dir, 511, 2),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            PcapngRingWriter::new(&dir, 512, 0),
            Err(CoreError::InvalidConfig(_))
        ));

        let mut writer = PcapngRingWriter::new(&dir, 512, 2).unwrap();
        assert!(matches!(
            writer.register_interface("Bad", LinkType::Unsupported),
            Err(CoreError::InvalidConfig(_))
        ));
        assert!(matches!(
            writer.write_packet(0, 1_000, 4, &[1, 2, 3, 4]),
            Err(CoreError::InvalidConfig(_))
        ));
        assert_eq!(writer.current_stats().unwrap(), (0, 0));

        drop(writer);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ring_writer_normalizes_verbatim_and_dot_dir_paths() {
        let base = std::env::temp_dir().join(format!("netpath_norm_ring_{}", Uuid::new_v4()));
        let sub = base.join("nested").join(".").join("captures");
        let canonical = {
            fs::create_dir_all(&sub).unwrap();
            fs::canonicalize(&sub).unwrap()
        };
        #[cfg(windows)]
        let input_path = {
            let raw = canonical.to_string_lossy();
            if raw.starts_with(r"\\?\") {
                canonical.clone()
            } else {
                PathBuf::from(format!(r"\\?\{raw}"))
            }
        };
        #[cfg(not(windows))]
        let input_path = sub.clone();

        let mut writer = PcapngRingWriter::new(&input_path, 512, 2).unwrap();
        let iface = writer.register_interface("Wi-Fi", LinkType::Ethernet).unwrap();
        let pkt = build_eth_udp(50000, 5353, b"norm-check");
        let outcome = writer
            .write_packet(iface, 1_000_000_000, pkt.len() as u32, &pkt)
            .unwrap();

        assert!(
            !outcome.file_path.starts_with(r"\\?\"),
            "file_path must strip Windows verbatim prefix: {}",
            outcome.file_path
        );
        assert!(
            !outcome.file_path.contains(r"\.\") && !outcome.file_path.contains("/./"),
            "file_path must normalize dot segments: {}",
            outcome.file_path
        );
        assert!(Path::new(&outcome.file_path).exists());

        drop(writer);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn strip_windows_verbatim_prefix_preserves_long_and_volume_paths() {
        let short = PathBuf::from(r"\\?\C:\Users\Lab\captures\test.pcapng");
        assert_eq!(
            strip_windows_verbatim_prefix(short),
            PathBuf::from(r"C:\Users\Lab\captures\test.pcapng")
        );

        let volume = PathBuf::from(r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\test.pcapng");
        assert_eq!(
            strip_windows_verbatim_prefix(volume.clone()),
            volume,
            "Volume GUID verbatim paths must be preserved"
        );

        let long_inner = format!(r"C:\{}", "a".repeat(265));
        let long_verbatim = PathBuf::from(format!(r"\\?\{long_inner}"));
        assert_eq!(
            strip_windows_verbatim_prefix(long_verbatim.clone()),
            long_verbatim,
            "Paths >= 260 chars must preserve \\\\?\\ prefix"
        );

        let unc = PathBuf::from(r"\\?\UNC\server\share\test.pcapng");
        assert_eq!(
            strip_windows_verbatim_prefix(unc),
            PathBuf::from(r"\\server\share\test.pcapng")
        );
    }

    #[cfg(windows)]
    #[test]
    fn import_pcap_file_strips_verbatim_prefix_in_session_and_packet_paths() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("pcap")
            .join("sample_web_tls_retransmit.pcapng");
        let verbatim = fs::canonicalize(&fixture).unwrap();
        assert!(verbatim.to_string_lossy().starts_with(r"\\?\"));

        let store = SqliteStore::open_in_memory().unwrap();
        let session =
            import_pcap_file(&verbatim, &store, PrivacyMode::MetadataFirst, "Lab").unwrap();
        let recorded = session.source_file_path.as_deref().unwrap();
        assert!(
            !recorded.starts_with(r"\\?\"),
            "source_file_path should not retain \\\\?\\ prefix: {recorded}"
        );
        let packets = store
            .list_packets(Some(&session.session_id), &Default::default())
            .unwrap();
        assert!(!packets.is_empty());
        assert!(
            !packets[0].pcap_file.starts_with(r"\\?\"),
            "packet.pcap_file should not retain \\\\?\\ prefix: {}",
            packets[0].pcap_file
        );
    }
}
