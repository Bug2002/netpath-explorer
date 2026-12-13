use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use netpath_core::{
    dissect_frame, import_pcap_file, read_packet_bytes, sanitize_frame_for_disk,
    AdapterCaptureStats, AppSettings, CaptureMode, CaptureSession, Confidence, CoreError,
    FlowCorrelator, FlowFilter, LinkType, PacketFilter, PacketReadResult, PcapngRingWriter,
    PrivacyMode, SqliteStore,
};
use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
use pcap_file::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption, InterfaceTsResolution,
};
use pcap_file::pcapng::PcapNgWriter;
use pcap_file::DataLink;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp test dir");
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

#[allow(clippy::too_many_arguments)]
fn build_eth_ipv4_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: Option<u32>,
    syn: bool,
    psh: bool,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let mut builder = PacketBuilder::ethernet2(
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
    )
    .ipv4(src_ip, dst_ip, 64)
    .tcp(src_port, dst_port, seq, 65535);
    if syn {
        builder = builder.syn();
    }
    if psh {
        builder = builder.psh();
    }
    if let Some(ack_num) = ack {
        builder = builder.ack(ack_num);
    }
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, payload).unwrap();
    buf
}

fn build_dlt_null_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let builder = PacketBuilder::ipv4(src_ip, dst_ip, 64).udp(src_port, dst_port);
    let mut buf = Vec::with_capacity(4 + builder.size(payload.len()));
    buf.extend_from_slice(&2u32.to_ne_bytes()); // AF_INET
    builder.write(&mut buf, payload).unwrap();
    buf
}

fn build_dlt_null_ipv4_tcp_syn(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let builder = PacketBuilder::ipv4(src_ip, dst_ip, 64)
        .tcp(src_port, dst_port, seq, 65535)
        .syn();
    let mut buf = Vec::with_capacity(4 + builder.size(0));
    buf.extend_from_slice(&2u32.to_ne_bytes()); // AF_INET
    builder.write(&mut buf, &[]).unwrap();
    buf
}

fn build_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    use etherparse::PacketBuilder;
    let builder = PacketBuilder::ethernet2(
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
    )
    .ipv4(src_ip, dst_ip, 64)
    .udp(src_port, dst_port);
    let mut buf = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut buf, payload).unwrap();
    buf
}

fn encode_dns_labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn build_dns_query(tx_id: u16, qname: &str) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&encode_dns_labels(qname));
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

fn build_dns_response(tx_id: u16, qname: &str, answer_ip: [u8; 4]) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&0x8180u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&encode_dns_labels(qname));
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[0xc0, 0x0c]);
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&60u32.to_be_bytes());
    msg.extend_from_slice(&4u16.to_be_bytes());
    msg.extend_from_slice(&answer_ip);
    msg
}

fn build_tls13_pq_client_hello(sni: &str) -> Vec<u8> {
    let pq_key_share = vec![0xab; 640];
    let mut sni_ext = Vec::new();
    let host = sni.as_bytes();
    sni_ext.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(host);

    let mut alpn_ext = Vec::new();
    alpn_ext.extend_from_slice(&3u16.to_be_bytes());
    alpn_ext.push(2);
    alpn_ext.extend_from_slice(b"h2");

    let versions_ext = vec![4, 0x03, 0x04, 0x03, 0x03];

    let mut ext_bytes = Vec::new();
    for (ext_type, data) in [
        (0x0033u16, pq_key_share),
        (0x0000u16, sni_ext),
        (0x0010u16, alpn_ext),
        (0x002bu16, versions_ext),
    ] {
        ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
        ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext_bytes.extend_from_slice(&data);
    }

    let mut ch = Vec::new();
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x42; 32]);
    ch.push(32);
    ch.extend_from_slice(&[0x11; 32]);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&[0x13, 0x01]);
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext_bytes);

    let hs_len = ch.len() as u32;
    let mut hs = Vec::with_capacity(4 + ch.len());
    hs.push(0x01);
    hs.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    hs.extend_from_slice(&ch);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn build_tls13_server_hello() -> Vec<u8> {
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&[0x03, 0x04]);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&5u16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(b"h2");

    let mut sh = Vec::new();
    sh.extend_from_slice(&[0x03, 0x03]);
    sh.extend_from_slice(&[0x55; 32]);
    sh.push(32);
    sh.extend_from_slice(&[0x11; 32]);
    sh.extend_from_slice(&[0x13, 0x01]);
    sh.push(0);
    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    sh.extend_from_slice(&exts);

    let hs_len = sh.len() as u32;
    let mut hs = Vec::with_capacity(4 + sh.len());
    hs.push(0x02);
    hs.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
    hs.extend_from_slice(&sh);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x03]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

fn build_sample_web_tls_retransmit_bytes() -> Vec<u8> {
    let mut out = Vec::new();
    let mut writer = PcapNgWriter::new(&mut out).unwrap();

    writer
        .write_pcapng_block(InterfaceDescriptionBlock {
            linktype: DataLink::ETHERNET,
            snaplen: 65535,
            options: vec![
                InterfaceDescriptionOption::IfName(Cow::Borrowed("Wi-Fi")),
                InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                InterfaceDescriptionOption::IfIpv4Addr(Cow::Borrowed(&[
                    192, 168, 1, 50, 255, 255, 255, 0,
                ])),
                InterfaceDescriptionOption::IfMacAddr(Cow::Borrowed(&[
                    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01,
                ])),
            ],
        })
        .unwrap();

    writer
        .write_pcapng_block(InterfaceDescriptionBlock {
            linktype: DataLink::NULL,
            snaplen: 65535,
            options: vec![
                InterfaceDescriptionOption::IfName(Cow::Borrowed("Loopback")),
                InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
            ],
        })
        .unwrap();

    let base_ns = 1_765_560_000_000_000_000u64;
    let ms = |n: u64| Duration::from_nanos(base_ns + n * 1_000_000);

    let client_ip = [192, 168, 1, 50];
    let dns_ip = [1, 1, 1, 1];
    let web_ip = [93, 184, 216, 34];

    let dns_q = build_eth_ipv4_udp(
        client_ip,
        dns_ip,
        54321,
        53,
        &build_dns_query(0x1a2b, "pq.example.org"),
    );
    let dns_r = build_eth_ipv4_udp(
        dns_ip,
        client_ip,
        53,
        54321,
        &build_dns_response(0x1a2b, "pq.example.org", web_ip),
    );

    let tls_syn = build_eth_ipv4_tcp(client_ip, web_ip, 55001, 443, 1000, None, true, false, &[]);
    let tls_syn_ack =
        build_eth_ipv4_tcp(web_ip, client_ip, 443, 55001, 5000, Some(1001), true, false, &[]);
    let tls_ack = build_eth_ipv4_tcp(
        client_ip,
        web_ip,
        55001,
        443,
        1001,
        Some(5001),
        false,
        false,
        &[],
    );
    let ch_payload = build_tls13_pq_client_hello("pq.example.org");
    let tls_ch = build_eth_ipv4_tcp(
        client_ip,
        web_ip,
        55001,
        443,
        1001,
        Some(5001),
        false,
        true,
        &ch_payload,
    );
    let sh_payload = build_tls13_server_hello();
    let tls_sh = build_eth_ipv4_tcp(
        web_ip,
        client_ip,
        443,
        55001,
        5001,
        Some(1001 + ch_payload.len() as u32),
        false,
        true,
        &sh_payload,
    );

    let http_req_payload =
        b"GET /api/v1/health?secret=tok HTTP/1.1\r\nHost: pq.example.org\r\nConnection: close\r\n\r\n";
    let http_req = build_eth_ipv4_tcp(
        client_ip,
        web_ip,
        55002,
        80,
        2000,
        Some(8000),
        false,
        true,
        http_req_payload,
    );
    let http_req_retransmit = http_req.clone();
    let http_resp_payload = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let http_resp = build_eth_ipv4_tcp(
        web_ip,
        client_ip,
        80,
        55002,
        8000,
        Some(2000 + http_req_payload.len() as u32),
        false,
        true,
        http_resp_payload,
    );

    let lo_syn = build_dlt_null_ipv4_tcp_syn([127, 0, 0, 1], [127, 0, 0, 1], 61000, 8080, 100);
    let lo_udp =
        build_dlt_null_ipv4_udp([127, 0, 0, 1], [127, 0, 0, 1], 61001, 9000, b"loopback-ping");

    let frames: &[(u32, Duration, &[u8])] = &[
        (0, ms(0), &dns_q),
        (0, ms(12), &dns_r),
        (0, ms(15), &tls_syn),
        (0, ms(33), &tls_syn_ack),
        (0, ms(34), &tls_ack),
        (0, ms(35), &tls_ch),
        (0, ms(55), &tls_sh),
        (0, ms(60), &http_req),
        (0, ms(65), &http_req_retransmit),
        (0, ms(80), &http_resp),
        (1, ms(90), &lo_syn),
        (1, ms(95), &lo_udp),
    ];

    for &(iface_id, ts, data) in frames {
        writer
            .write_pcapng_block(EnhancedPacketBlock {
                interface_id: iface_id,
                timestamp: ts,
                original_len: data.len() as u32,
                data: Cow::Borrowed(data),
                options: Vec::new(),
            })
            .unwrap();
    }

    drop(writer);
    out
}

#[test]
fn ring_buffer_eviction_marks_raw_evicted_keeps_flows_and_audits() {
    let tmp = TempDirGuard::new("netpath_ring_evict");
    let captures_dir = tmp.path().join("captures");
    let db_path = tmp.path().join("netpath.db");

    let store = SqliteStore::open(&db_path).expect("open sqlite store");
    let mut writer =
        PcapngRingWriter::new(&captures_dir, 512, 2).expect("create ring writer with 512B/2segs");

    let wifi_idx = writer
        .register_interface("Wi-Fi", LinkType::Ethernet)
        .expect("register Wi-Fi");
    let lo_idx = writer
        .register_interface("Loopback", LinkType::Null)
        .expect("register Loopback");

    let session_id = Uuid::new_v4().to_string();
    let mut session = CaptureSession {
        session_id: session_id.clone(),
        mode: CaptureMode::LiveNpcap,
        adapters: vec![
            AdapterCaptureStats {
                adapter_id: "wifi".to_string(),
                adapter_name: "Wi-Fi".to_string(),
                link_type: LinkType::Ethernet,
                bpf_filter: None,
                packets_received: 0,
                packets_dropped: 0,
                if_dropped: 0,
                channel_dropped: 0,
                bytes_received: 0,
                last_error: None,
            },
            AdapterCaptureStats {
                adapter_id: "loopback".to_string(),
                adapter_name: "Loopback".to_string(),
                link_type: LinkType::Null,
                bpf_filter: None,
                packets_received: 0,
                packets_dropped: 0,
                if_dropped: 0,
                channel_dropped: 0,
                bytes_received: 0,
                last_error: None,
            },
        ],
        privacy_mode: PrivacyMode::MetadataFirst,
        source_file_path: None,
        source_file_sha256: None,
        source_file_len: None,
        started_at_ns: 1_700_000_000_000_000_000,
        ended_at_ns: None,
    };
    store.upsert_session(&session).expect("upsert session");

    let local_ips = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
    let mut correlator = FlowCorrelator::new(session_id.clone(), PrivacyMode::MetadataFirst);

    let mut outputs = Vec::new();
    let mut all_evicted = Vec::new();

    for i in 0..16u32 {
        let ts_ns = 1_700_000_000_000_000_000 + (i as i64) * 1_000_000;
        let (iface_idx, iface_name, link_type, raw) = if i % 2 == 0 {
            let pkt = build_eth_ipv4_tcp(
                [10, 0, 0, 2],
                [93, 184, 216, 34],
                50100,
                80,
                1000 + i * 32,
                Some(2000),
                false,
                true,
                b"GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\n\r\n",
            );
            (wifi_idx, "Wi-Fi", LinkType::Ethernet, pkt)
        } else {
            let pkt = build_dlt_null_ipv4_udp(
                [127, 0, 0, 1],
                [127, 0, 0, 1],
                60000,
                9000,
                b"loopback-telemetry-frame-payload",
            );
            (lo_idx, "Loopback", LinkType::Null, pkt)
        };

        let frame = dissect_frame(link_type, &raw, &local_ips, &[]);
        let disk_bytes =
            sanitize_frame_for_disk(&raw, frame.l4_end_offset, PrivacyMode::MetadataFirst);
        let outcome = writer
            .write_packet(iface_idx, ts_ns, raw.len() as u32, &disk_bytes)
            .expect("write ring packet");

        for evicted in outcome.evicted_files {
            all_evicted.push(evicted);
        }

        let corr = correlator.ingest_packet(
            iface_name,
            ts_ns,
            raw.len() as u32,
            raw.len() as u32,
            &frame,
            &outcome.file_path,
            outcome.packet_index,
            disk_bytes.len() as u32,
            "npcap",
        );
        outputs.push(corr);
    }
    writer.flush().expect("flush ring writer");

    assert!(
        !all_evicted.is_empty(),
        "expected ring writer to evict at least one segment"
    );

    session.ended_at_ns = Some(1_700_000_000_015_000_000);
    store.upsert_session(&session).expect("update session end");
    store
        .flush_batch(&outputs, &[])
        .expect("flush correlated batch");

    let mut total_evicted_rows = 0u64;
    for evicted_path in &all_evicted {
        assert!(
            !Path::new(evicted_path).exists(),
            "evicted segment should be deleted from disk: {evicted_path}"
        );
        total_evicted_rows += store
            .evict_pcap_file(evicted_path, "Lab")
            .expect("evict pcap file in sqlite");
    }
    assert!(
        total_evicted_rows > 0,
        "expected evicted packets in SQLite"
    );

    let packets = store
        .list_packets(Some(&session_id), &PacketFilter::default())
        .expect("list packets");
    assert_eq!(packets.len(), 16);

    let evicted_packets: Vec<_> = packets.iter().filter(|p| p.raw_evicted).collect();
    let retained_packets: Vec<_> = packets.iter().filter(|p| !p.raw_evicted).collect();
    assert!(!evicted_packets.is_empty());
    assert!(!retained_packets.is_empty());

    for pkt in &evicted_packets {
        assert_eq!(read_packet_bytes(pkt, &session), PacketReadResult::Evicted);
    }
    for pkt in &retained_packets {
        match read_packet_bytes(pkt, &session) {
            PacketReadResult::Available {
                bytes,
                orig_len,
                stored_len,
                truncated_by_privacy,
            } => {
                assert_eq!(bytes.len(), stored_len as usize);
                assert!(stored_len < orig_len);
                assert!(truncated_by_privacy);
            }
            other => panic!("expected Available for retained packet, got {other:?}"),
        }
    }

    let flows = store
        .list_flows(Some(&session_id), &FlowFilter::default())
        .expect("list flows");
    assert_eq!(flows.len(), 2, "parent Wi-Fi and Loopback flows preserved");

    let audit_logs = store.list_audit_logs(Some(50)).expect("list audit logs");
    assert!(
        audit_logs.iter().any(|a| a.action == "ring_buffer_evict"),
        "audit_logs must record ring_buffer_evict"
    );
}

#[test]
fn packet_row_cap_prunes_oldest_packets_preserving_flows() {
    let store = SqliteStore::open_in_memory().expect("open in-memory store");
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
        ended_at_ns: Some(8_000),
    };
    store.upsert_session(&session).expect("upsert session");

    let mut correlator = FlowCorrelator::new(session_id.clone(), PrivacyMode::MetadataFirst);
    let mut outputs = Vec::new();
    for idx in 1..=8u32 {
        let dst_port = if idx <= 4 { 443 } else { 8443 };
        let raw = build_eth_ipv4_tcp(
            [10, 0, 0, 2],
            [1, 1, 1, 1],
            50000 + (idx as u16 / 5),
            dst_port,
            100 + idx,
            None,
            true,
            false,
            &[],
        );
        let frame = dissect_frame(LinkType::Ethernet, &raw, &[], &[]);
        let ts_ns = (idx as i64) * 1_000;
        outputs.push(correlator.ingest_packet(
            "Wi-Fi",
            ts_ns,
            raw.len() as u32,
            raw.len() as u32,
            &frame,
            "seg_000001.pcapng",
            idx,
            raw.len() as u32,
            "npcap",
        ));
    }

    store.flush_batch(&outputs, &[]).expect("flush 8 packets");
    assert_eq!(
        store
            .list_packets(Some(&session_id), &PacketFilter::default())
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        store
            .list_flows(Some(&session_id), &FlowFilter::default())
            .unwrap()
            .len(),
        2
    );

    let pruned = store
        .enforce_packet_row_cap(5)
        .expect("enforce max_packet_rows = 5");
    assert_eq!(pruned, 3);

    let remaining = store
        .list_packets(Some(&session_id), &PacketFilter::default())
        .expect("list remaining packets");
    assert_eq!(remaining.len(), 5);
    let remaining_timestamps: Vec<i64> = remaining.iter().map(|p| p.timestamp_ns).collect();
    assert_eq!(
        remaining_timestamps,
        vec![4_000, 5_000, 6_000, 7_000, 8_000]
    );

    let flows = store
        .list_flows(Some(&session_id), &FlowFilter::default())
        .expect("flows preserved");
    assert_eq!(flows.len(), 2);
}

#[test]
fn import_pcap_multi_interface_and_detects_modified_source() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("pcap")
        .join("sample_web_tls_retransmit.pcapng");
    let expected_fixture_bytes = build_sample_web_tls_retransmit_bytes();
    if std::env::var_os("NETPATH_WRITE_FIXTURES").is_some() {
        if let Some(parent) = fixture_path.parent() {
            fs::create_dir_all(parent).expect("create fixtures/pcap directory");
        }
        fs::write(&fixture_path, &expected_fixture_bytes).expect("write deterministic fixture");
    }
    assert!(
        fixture_path.exists(),
        "checked-in fixture missing: {}",
        fixture_path.display()
    );
    assert_eq!(
        fs::read(&fixture_path).expect("read checked-in fixture"),
        expected_fixture_bytes,
        "checked-in fixture drifted from deterministic generator"
    );

    let tmp = TempDirGuard::new("netpath_import");
    let db_path = tmp.path().join("import.db");
    let store = SqliteStore::open(&db_path).expect("open sqlite");

    let session = import_pcap_file(&fixture_path, &store, PrivacyMode::MetadataFirst, "Lab")
        .expect("import sample_web_tls_retransmit.pcapng");
    assert_eq!(session.mode, CaptureMode::PcapImport);
    assert_eq!(session.privacy_mode, PrivacyMode::MetadataFirst);
    assert!(session.source_file_sha256.is_some());
    assert!(session.source_file_len.is_some());
    assert_eq!(session.adapters.len(), 2);

    let flows = store
        .list_flows(Some(&session.session_id), &FlowFilter::default())
        .expect("list flows");
    assert!(
        flows.iter().any(|f| f.interface_name == "Wi-Fi"),
        "expected Wi-Fi flows"
    );
    assert!(
        flows.iter().any(|f| f.interface_name == "Loopback"),
        "expected Loopback flows"
    );
    assert!(
        flows
            .iter()
            .any(|f| f.tls_sni.as_deref() == Some("pq.example.org")),
        "expected TLS 1.3 PQ ClientHello SNI extracted past byte 256"
    );
    assert!(
        flows.iter().any(|f| f.retransmits >= 1),
        "expected TCP retransmit recorded"
    );

    let tls_flow = flows
        .iter()
        .find(|f| f.tls_sni.as_deref() == Some("pq.example.org"))
        .expect("tls flow");
    let tls_ev = store
        .get_flow_evidence(&tls_flow.flow_id)
        .expect("get tls flow evidence")
        .expect("flow evidence present");
    assert!(!tls_ev.dns_events.is_empty(), "linked DNS resolution");
    assert!(!tls_ev.tls_sessions.is_empty(), "TLS handshake evidence");
    assert_eq!(
        tls_ev.tls_sessions[0].tls_version.as_deref(),
        Some("TLS 1.3")
    );
    assert_eq!(tls_flow.dns_confidence, Some(Confidence::Estimated));

    let http_flow = flows
        .iter()
        .find(|f| f.dst_port == 80 || f.src_port == 80)
        .expect("http flow");
    let http_ev = store
        .get_flow_evidence(&http_flow.flow_id)
        .expect("get http flow evidence")
        .expect("http evidence present");
    assert_eq!(http_ev.http_requests.len(), 1);
    assert_eq!(http_ev.http_requests[0].method, "GET");
    assert_eq!(
        http_ev.http_requests[0].host.as_deref(),
        Some("pq.example.org")
    );
    assert_eq!(
        http_ev.http_requests[0].path, None,
        "MetadataFirst must redact HttpRequest.path"
    );
    assert_eq!(http_ev.http_requests[0].status_code, Some(200));

    let packets = store
        .list_packets(Some(&session.session_id), &PacketFilter::default())
        .expect("list imported packets");
    let http_req_pkt = packets
        .iter()
        .find(|p| p.app_protocol.as_deref() == Some("HTTP") && p.dst_port == Some(80))
        .expect("http request packet");
    assert!(
        http_req_pkt.stored_len < http_req_pkt.orig_len,
        "MetadataFirst must bound stored_len <= l4_end_offset"
    );
    match read_packet_bytes(http_req_pkt, &session) {
        PacketReadResult::Available {
            bytes,
            orig_len,
            stored_len,
            truncated_by_privacy,
        } => {
            assert_eq!(bytes.len(), stored_len as usize);
            assert!(stored_len < orig_len);
            assert!(truncated_by_privacy);
            assert!(!String::from_utf8_lossy(&bytes).contains("secret"));
        }
        other => panic!("expected Available, got {other:?}"),
    }

    // Copy fixture to temp path, import, tamper with 1 appended byte, and verify rejection.
    let temp_copy = tmp.path().join("tampered.pcapng");
    fs::copy(&fixture_path, &temp_copy).expect("copy fixture");
    let copy_session = import_pcap_file(&temp_copy, &store, PrivacyMode::FullPayload, "Lab")
        .expect("import temp copy");
    let copy_packets = store
        .list_packets(Some(&copy_session.session_id), &PacketFilter::default())
        .expect("list copy packets");
    let sample_pkt = &copy_packets[0];

    match read_packet_bytes(sample_pkt, &copy_session) {
        PacketReadResult::Available {
            truncated_by_privacy,
            ..
        } => assert!(!truncated_by_privacy),
        other => panic!("expected Available before tamper, got {other:?}"),
    }

    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp_copy)
            .expect("open temp copy for append");
        f.write_all(&[0x00]).expect("append 1 byte");
    }
    assert_eq!(
        read_packet_bytes(sample_pkt, &copy_session),
        PacketReadResult::SourceMissingOrModified
    );

    fs::remove_file(&temp_copy).expect("delete temp copy");
    assert_eq!(
        read_packet_bytes(sample_pkt, &copy_session),
        PacketReadResult::SourceMissingOrModified
    );
}

#[test]
fn save_settings_rejects_invalid_zero_bounds() {
    let store = SqliteStore::open_in_memory().expect("open in-memory store");

    let bad_seg_bytes = AppSettings {
        pcap_segment_max_bytes: 0,
        ..Default::default()
    };
    assert!(matches!(
        store.save_settings(&bad_seg_bytes),
        Err(CoreError::InvalidConfig(_))
    ));

    let bad_max_segs = AppSettings {
        pcap_max_segments: 0,
        ..Default::default()
    };
    assert!(matches!(
        store.save_settings(&bad_max_segs),
        Err(CoreError::InvalidConfig(_))
    ));

    let bad_rows = AppSettings {
        max_packet_rows: 0,
        ..Default::default()
    };
    assert!(matches!(
        store.save_settings(&bad_rows),
        Err(CoreError::InvalidConfig(_))
    ));

    let bad_snaplen = AppSettings {
        in_ram_snaplen: 0,
        ..Default::default()
    };
    assert!(matches!(
        store.save_settings(&bad_snaplen),
        Err(CoreError::InvalidConfig(_))
    ));
}

#[test]
fn same_length_one_byte_overwrite_triggers_source_missing_or_modified() {
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("fixtures")
        .join("pcap")
        .join("sample_web_tls_retransmit.pcapng");
    let tmp = TempDirGuard::new("netpath_same_len_tamper");
    let temp_copy = tmp.path().join("same_len_tamper.pcapng");
    fs::copy(&fixture_path, &temp_copy).expect("copy fixture");

    let original_len = fs::metadata(&temp_copy).expect("metadata").len();
    let store = SqliteStore::open_in_memory().expect("open in-memory store");
    let session = import_pcap_file(&temp_copy, &store, PrivacyMode::FullPayload, "Lab")
        .expect("import copy");
    let packets = store
        .list_packets(Some(&session.session_id), &PacketFilter::default())
        .expect("list packets");
    let pkt = &packets[0];

    assert!(matches!(
        read_packet_bytes(pkt, &session),
        PacketReadResult::Available { .. }
    ));

    // Flip 1 byte in place without changing file length so SHA-256 mismatch is exercised.
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temp_copy)
            .expect("open rw");
        let offset = original_len - 1;
        let mut byte = [0u8; 1];
        f.seek(SeekFrom::Start(offset)).expect("seek");
        std::io::Read::read_exact(&mut f, &mut byte).expect("read last byte");
        byte[0] ^= 0xFF;
        f.seek(SeekFrom::Start(offset)).expect("seek back");
        f.write_all(&byte).expect("overwrite 1 byte");
    }

    assert_eq!(
        fs::metadata(&temp_copy).expect("metadata after").len(),
        original_len,
        "file length must remain unchanged"
    );
    assert_eq!(
        read_packet_bytes(pkt, &session),
        PacketReadResult::SourceMissingOrModified
    );
}

#[test]
fn import_pcap_rejects_corrupt_and_bad_magic_files_atomically() {
    let tmp = TempDirGuard::new("netpath_bad_pcap");
    let db_path = tmp.path().join("bad.db");
    let store = SqliteStore::open(&db_path).expect("open store");

    let bad_magic = tmp.path().join("bad_magic.pcapng");
    fs::write(&bad_magic, b"NOT_A_VALID_PCAP_MAGIC_HEADER_1234").expect("write bad magic");
    assert!(matches!(
        import_pcap_file(&bad_magic, &store, PrivacyMode::MetadataFirst, "Lab"),
        Err(CoreError::Parse(_))
    ));

    let too_short = tmp.path().join("too_short.pcap");
    fs::write(&too_short, b"\x0a\x0d").expect("write short file");
    assert!(matches!(
        import_pcap_file(&too_short, &store, PrivacyMode::MetadataFirst, "Lab"),
        Err(CoreError::Parse(_))
    ));

    // Write >500 valid packets (exceeding IMPORT_BATCH_SIZE) followed by truncated corrupt block.
    let truncated_multi_batch = tmp.path().join("truncated_after_600.pcapng");
    let mut bytes = Vec::new();
    {
        let mut writer = PcapNgWriter::new(&mut bytes).unwrap();
        writer
            .write_pcapng_block(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: vec![
                    InterfaceDescriptionOption::IfName(Cow::Borrowed("Wi-Fi")),
                    InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                ],
            })
            .unwrap();
        let pkt = build_eth_ipv4_tcp(
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            51000,
            443,
            1000,
            None,
            true,
            false,
            &[],
        );
        let base_ns = 1_765_560_000_000_000_000u64;
        for i in 0..600u64 {
            writer
                .write_pcapng_block(EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(base_ns + i * 1_000_000),
                    original_len: pkt.len() as u32,
                    data: Cow::Borrowed(&pkt),
                    options: Vec::new(),
                })
                .unwrap();
        }
    }
    bytes.extend_from_slice(&[0x06, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff]);
    fs::write(&truncated_multi_batch, &bytes).expect("write truncated multi-batch pcapng");

    assert!(matches!(
        import_pcap_file(
            &truncated_multi_batch,
            &store,
            PrivacyMode::MetadataFirst,
            "Lab"
        ),
        Err(CoreError::Parse(_))
    ));

    assert!(store.list_sessions().unwrap().is_empty());
    assert!(store.list_flows(None, &FlowFilter::default()).unwrap().is_empty());
    assert!(store.list_packets(None, &PacketFilter::default()).unwrap().is_empty());
    assert!(store.list_audit_logs(None).unwrap().is_empty());
}

#[test]
fn import_pcap_is_atomic_to_concurrent_wal_readers() {
    let tmp = TempDirGuard::new("netpath_atomic_import");
    let db_path = tmp.path().join("atomic.db");
    let pcap_path = tmp.path().join("large_import.pcapng");

    let mut raw_pcap = Vec::new();
    {
        let mut writer = PcapNgWriter::new(&mut raw_pcap).unwrap();
        writer
            .write_pcapng_block(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: vec![
                    InterfaceDescriptionOption::IfName(Cow::Borrowed("Wi-Fi")),
                    InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                ],
            })
            .unwrap();
        let base_ns = 1_765_560_000_000_000_000u64;
        for i in 0..2500u64 {
            let pkt = build_eth_ipv4_tcp(
                [10, 0, 0, 2],
                [93, 184, 216, 34],
                50000 + (i % 10) as u16,
                443,
                1000 + i as u32,
                None,
                true,
                false,
                &[],
            );
            writer
                .write_pcapng_block(EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(base_ns + i * 1_000_000),
                    original_len: pkt.len() as u32,
                    data: Cow::Borrowed(&pkt),
                    options: Vec::new(),
                })
                .unwrap();
        }
    }
    fs::write(&pcap_path, &raw_pcap).expect("write 2500-packet pcapng");

    let store_writer = SqliteStore::open(&db_path).expect("open writer store");
    let store_reader = SqliteStore::open(&db_path).expect("open reader store");

    let done = Arc::new(AtomicBool::new(false));
    let done_reader = Arc::clone(&done);

    let reader_handle = std::thread::spawn(move || {
        while !done_reader.load(Ordering::Acquire) {
            let sessions = store_reader.list_sessions().expect("reader list_sessions");
            if !sessions.is_empty() {
                assert_eq!(sessions.len(), 1);
                assert!(
                    sessions[0].ended_at_ns.is_some(),
                    "reader observed partial uncommitted session with ended_at_ns == None"
                );
                let snap = store_reader
                    .get_dashboard_snapshot(Some(&sessions[0].session_id))
                    .expect("reader snapshot");
                assert_eq!(
                    snap.total_packets, 2500,
                    "reader observed partial packet count {} during import",
                    snap.total_packets
                );
                let audits = store_reader.list_audit_logs(Some(10)).expect("reader audits");
                assert!(
                    audits.iter().any(|a| a.action == "import_pcap"),
                    "reader observed committed session before import_pcap audit entry"
                );
            }
            std::thread::yield_now();
        }
    });

    let imported = import_pcap_file(&pcap_path, &store_writer, PrivacyMode::MetadataFirst, "Lab")
        .expect("import 2500 packets");
    done.store(true, Ordering::Release);
    reader_handle.join().expect("reader thread clean");

    let snap = store_writer
        .get_dashboard_snapshot(Some(&imported.session_id))
        .expect("final snapshot");
    assert_eq!(snap.total_packets, 2500);
    assert_eq!(store_writer.list_audit_logs(None).unwrap().len(), 1);
}

#[test]
fn import_pcap_never_hits_fk_race_under_concurrent_reset() {
    let tmp = TempDirGuard::new("netpath_fk_reset_race");
    let db_path = tmp.path().join("fk_race.db");
    let pcap_path = tmp.path().join("fk_race.pcapng");

    let mut raw_pcap = Vec::new();
    {
        let mut writer = PcapNgWriter::new(&mut raw_pcap).unwrap();
        writer
            .write_pcapng_block(InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: vec![
                    InterfaceDescriptionOption::IfName(Cow::Borrowed("Wi-Fi")),
                    InterfaceDescriptionOption::IfTsResol(InterfaceTsResolution::NANO),
                ],
            })
            .unwrap();
        let base_ns = 1_765_560_000_000_000_000u64;
        for i in 0..2500u64 {
            let pkt = build_eth_ipv4_tcp(
                [10, 0, 0, 2],
                [93, 184, 216, 34],
                50000 + (i % 10) as u16,
                443,
                1000 + i as u32,
                None,
                true,
                false,
                &[],
            );
            writer
                .write_pcapng_block(EnhancedPacketBlock {
                    interface_id: 0,
                    timestamp: Duration::from_nanos(base_ns + i * 1_000_000),
                    original_len: pkt.len() as u32,
                    data: Cow::Borrowed(&pkt),
                    options: Vec::new(),
                })
                .unwrap();
        }
    }
    fs::write(&pcap_path, &raw_pcap).expect("write pcapng");

    let store_writer = SqliteStore::open(&db_path).expect("open writer store");
    let store_resetter = SqliteStore::open(&db_path).expect("open resetter store");

    let done = Arc::new(AtomicBool::new(false));
    let done_resetter = Arc::clone(&done);
    let reset_handle = std::thread::spawn(move || {
        while !done_resetter.load(Ordering::Acquire) {
            store_resetter
                .reset_session_data()
                .expect("concurrent reset_session_data must succeed without lock/FK error");
            std::thread::yield_now();
        }
    });

    let import_res = import_pcap_file(&pcap_path, &store_writer, PrivacyMode::MetadataFirst, "Lab");
    done.store(true, Ordering::Release);
    reset_handle.join().expect("reset thread clean");

    import_res.expect("import_pcap_file must never fail with FK race against concurrent reset");
}
