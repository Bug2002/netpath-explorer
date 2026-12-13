//! Pure-Rust L2–L7 packet dissector built on `etherparse` and bounded L7 scanners.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use etherparse::{
    IpNumber, LaxLinkExtSlice, LaxNetSlice, LaxSlicedPacket, LinkSlice, TcpSlice, TransportSlice,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::model::{
    DecodedLayers, Direction, L2DiscoveryProtocol, LayerField, LinkType, ParsedL2Discovery,
    ProtocolLayer,
};

/// Parsed DNS query or response metadata extracted in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDns {
    /// DNS message transaction identifier.
    pub transaction_id: u16,
    /// `true` when QR=1 (response), `false` when QR=0 (query).
    pub is_response: bool,
    /// First queried domain name.
    pub query_name: String,
    /// DNS query record type label (e.g., `"A"`, `"AAAA"`, `"CNAME"`).
    pub query_type: String,
    /// DNS response code (`0` = NOERROR, `3` = NXDOMAIN), present on responses.
    pub rcode: Option<u16>,
    /// Resolved IP addresses or target domain names from answer RRs.
    pub answers: Vec<String>,
}

/// Parsed TLS ClientHello or ServerHello handshake metadata extracted in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTls {
    /// Handshake message label (`"ClientHello"` or `"ServerHello"`).
    pub handshake_type: String,
    /// Server Name Indication (`0x0000`) hostname from ClientHello, if present.
    pub sni: Option<String>,
    /// Negotiated or highest advertised TLS version (e.g., `"TLS 1.3"`, `"TLS 1.2"`).
    pub tls_version: Option<String>,
    /// Negotiated cipher suite from ServerHello, if present.
    pub cipher_suite: Option<String>,
    /// Selected or advertised ALPN protocol string (`0x0010`), if present.
    pub alpn: Option<String>,
}

/// Parsed HTTP/1.x request or response start-line and `Host` metadata extracted in RAM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedHttp {
    /// `true` for HTTP status response lines, `false` for request lines.
    pub is_response: bool,
    /// HTTP request method (`"GET"`, `"POST"`, etc.), if request.
    pub method: Option<String>,
    /// HTTP `Host` header value, if present.
    pub host: Option<String>,
    /// HTTP request target path and query string (redacted before SQLite persistence in `MetadataFirst`).
    pub path: Option<String>,
    /// HTTP response status code (e.g., `200`, `404`), if response.
    pub status_code: Option<u16>,
    /// HTTP version token (e.g., `"HTTP/1.1"`).
    pub version: Option<String>,
}

/// Complete L2–L7 dissection output produced in memory for a single captured or imported frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DissectedFrame {
    /// Byte offset immediately after the L4 header (disk truncation boundary for `MetadataFirst`).
    pub l4_end_offset: usize,
    /// Packet traversal direction relative to the local host interfaces.
    pub direction: Direction,
    /// Source MAC address, if Ethernet L2 is present.
    pub src_mac: Option<String>,
    /// Destination MAC address, if Ethernet L2 is present.
    pub dst_mac: Option<String>,
    /// Source IP address string, if L3 IP/ARP address is present.
    pub src_ip: Option<String>,
    /// Destination IP address string, if L3 IP/ARP address is present.
    pub dst_ip: Option<String>,
    /// Source TCP/UDP port, if L4 TCP/UDP is present.
    pub src_port: Option<u16>,
    /// Destination TCP/UDP port, if L4 TCP/UDP is present.
    pub dst_port: Option<u16>,
    /// Transport/control/link protocol label (`"TCP"`, `"UDP"`, `"ICMP"`, `"ARP"`, etc.).
    pub l4_protocol: String,
    /// Identified application protocol (`"DNS"`, `"TLS"`, `"HTTP"`), if recognized.
    pub app_protocol: Option<String>,
    /// Raw TCP flags bitmask, if TCP.
    pub tcp_flags: Option<u16>,
    /// TCP sequence number, if TCP.
    pub seq_num: Option<u32>,
    /// TCP acknowledgment number, if TCP.
    pub ack_num: Option<u32>,
    /// Byte offset where L7 payload begins (`<= raw.len()`).
    pub payload_offset: usize,
    /// Authoritative on-wire L4/L7 payload length excluding L2 padding, or `None` when L4 boundary or IP length is unset (e.g. TSO offload).
    #[serde(default)]
    pub wire_payload_len: Option<usize>,
    /// Lowercase hex SHA-256 digest of the bounded L4/L7 payload when non-empty (excluding L2 padding).
    pub payload_sha256: Option<String>,
    /// Concise human-readable summary line for the frame table.
    pub summary: String,
    /// Structured protocol layer tree for Packet Inspector rendering.
    pub layers: DecodedLayers,
    /// Extracted DNS metadata, if DNS.
    pub dns: Option<ParsedDns>,
    /// Extracted TLS handshake metadata, if TLS ClientHello/ServerHello.
    pub tls: Option<ParsedTls>,
    /// Extracted HTTP/1.x metadata, if HTTP/1.x.
    pub http: Option<ParsedHttp>,
    /// Extracted LLDP or CDP link-layer neighbor discovery payload, if present.
    #[serde(default)]
    pub l2_discovery: Option<ParsedL2Discovery>,
}

/// Dissects a raw packet frame across L2–L7 without panicking on malformed or truncated inputs.
pub fn dissect_frame(
    link_type: LinkType,
    raw: &[u8],
    local_ips: &[IpAddr],
    local_macs: &[String],
) -> DissectedFrame {
    let mut state = DissectState::new();

    match link_type {
        LinkType::Ethernet => {
            if let Ok(sliced) = LaxSlicedPacket::from_ethernet(raw) {
                decode_from_lax_sliced(raw, 0, &sliced, &mut state);
            } else {
                state.l4_protocol = "Ethernet".to_string();
                state.layers.l2_protocol = Some("Ethernet II (truncated)".to_string());
                state.summary = format!("Truncated Ethernet frame ({} bytes)", raw.len());
            }
        }
        LinkType::Null | LinkType::Loop => {
            decode_loopback_prefix(link_type, raw, &mut state);
        }
        LinkType::RawIp => {
            if raw.is_empty() {
                state.l4_protocol = "RawIP".to_string();
                state.summary = "Empty Raw IP frame".to_string();
            } else if let Ok(sliced) = LaxSlicedPacket::from_ip(raw) {
                decode_from_lax_sliced(raw, 0, &sliced, &mut state);
            } else {
                state.l4_protocol = "RawIP".to_string();
                state.summary = format!("Malformed Raw IP frame ({} bytes)", raw.len());
            }
        }
        LinkType::Unsupported => {
            state.l4_protocol = "Unsupported".to_string();
            state.summary = format!("Unsupported link-layer frame ({} bytes)", raw.len());
        }
    }

    state.layers.l2_end_offset = state.layers.l2_end_offset.min(raw.len());
    state.layers.l3_end_offset = state
        .layers
        .l3_end_offset
        .max(state.layers.l2_end_offset)
        .min(raw.len());
    state.layers.l4_end_offset = state
        .layers
        .l4_end_offset
        .max(state.layers.l3_end_offset)
        .min(raw.len());

    let l4_end_offset = state.layers.l4_end_offset;
    let payload_offset = if state.has_payload_boundary {
        l4_end_offset.min(raw.len())
    } else {
        raw.len()
    };
    let payload_end = if state.has_payload_boundary {
        l4_end_offset
            .saturating_add(state.l7_payload_len)
            .min(raw.len())
    } else {
        raw.len()
    };

    let payload_sha256 = if payload_offset < payload_end {
        let mut hasher = Sha256::new();
        hasher.update(&raw[payload_offset..payload_end]);
        Some(hex::encode(hasher.finalize()))
    } else {
        None
    };

    let direction = determine_direction(
        link_type,
        state.src_ip.as_deref(),
        state.dst_ip.as_deref(),
        state.src_mac.as_deref(),
        state.dst_mac.as_deref(),
        local_ips,
        local_macs,
    );

    if state.summary.is_empty() {
        state.summary = build_default_summary(&state);
    }

    DissectedFrame {
        l4_end_offset,
        direction,
        src_mac: state.src_mac,
        dst_mac: state.dst_mac,
        src_ip: state.src_ip,
        dst_ip: state.dst_ip,
        src_port: state.src_port,
        dst_port: state.dst_port,
        l4_protocol: state.l4_protocol,
        app_protocol: state.app_protocol,
        tcp_flags: state.tcp_flags,
        seq_num: state.seq_num,
        ack_num: state.ack_num,
        payload_offset,
        wire_payload_len: state.wire_payload_len,
        payload_sha256,
        summary: state.summary,
        layers: state.layers,
        dns: state.dns,
        tls: state.tls,
        http: state.http,
        l2_discovery: state.l2_discovery,
    }
}

struct DissectState {
    src_mac: Option<String>,
    dst_mac: Option<String>,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    l4_protocol: String,
    app_protocol: Option<String>,
    tcp_flags: Option<u16>,
    seq_num: Option<u32>,
    ack_num: Option<u32>,
    has_payload_boundary: bool,
    l7_payload_len: usize,
    wire_payload_len: Option<usize>,
    summary: String,
    layers: DecodedLayers,
    dns: Option<ParsedDns>,
    tls: Option<ParsedTls>,
    http: Option<ParsedHttp>,
    l2_discovery: Option<ParsedL2Discovery>,
}

impl DissectState {
    fn new() -> Self {
        Self {
            src_mac: None,
            dst_mac: None,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            l4_protocol: "Unknown".to_string(),
            app_protocol: None,
            tcp_flags: None,
            seq_num: None,
            ack_num: None,
            has_payload_boundary: false,
            l7_payload_len: 0,
            wire_payload_len: None,
            summary: String::new(),
            layers: DecodedLayers::default(),
            dns: None,
            tls: None,
            http: None,
            l2_discovery: None,
        }
    }
}

fn decode_loopback_prefix(link_type: LinkType, raw: &[u8], state: &mut DissectState) {
    let label = match link_type {
        LinkType::Null => "Npcap Loopback (DLT_NULL)",
        LinkType::Loop => "OpenBSD Loopback (DLT_LOOP)",
        _ => "Loopback",
    };
    state.layers.l2_protocol = Some(label.to_string());

    if raw.len() < 4 {
        state.l4_protocol = "Loopback".to_string();
        state.layers.l2_end_offset = raw.len();
        state.layers.l3_end_offset = raw.len();
        state.layers.l4_end_offset = raw.len();
        state.summary = format!("Truncated {label} frame ({} bytes)", raw.len());
        return;
    }

    let af = match link_type {
        LinkType::Null => u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]),
        LinkType::Loop => u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]),
        _ => 0,
    };

    state.layers.l2_end_offset = 4;
    state.layers.l3_end_offset = 4;
    state.layers.l4_end_offset = 4;

    let af_label = match af {
        2 => "AF_INET (IPv4)",
        10 | 23 | 24 | 28 | 30 => "AF_INET6 (IPv6)",
        _ => "Unknown AF",
    };
    state.layers.layers.push(ProtocolLayer {
        layer_name: label.to_string(),
        summary: format!("Family {af_label} ({af})"),
        byte_range: Some((0, 4)),
        fields: vec![LayerField {
            name: "Address Family".to_string(),
            value: format!("{af_label} ({af})"),
        }],
    });

    if !matches!(af, 2 | 10 | 23 | 24 | 28 | 30) {
        state.l4_protocol = format!("DLT_AF({af})");
        state.summary = format!("{label} family {af}");
        return;
    }

    let ip_slice = &raw[4..];
    let version_matches = !ip_slice.is_empty()
        && ((af == 2 && (ip_slice[0] >> 4) == 4) || (af != 2 && (ip_slice[0] >> 4) == 6));
    if version_matches {
        if let Ok(sliced) = LaxSlicedPacket::from_ip(ip_slice) {
            decode_from_lax_sliced(raw, 4, &sliced, state);
            return;
        }
    }
    state.l4_protocol = if af == 2 { "IPv4" } else { "IPv6" }.to_string();
    state.summary = format!("Malformed {af_label} payload in {label}");
}

fn decode_from_lax_sliced(
    raw: &[u8],
    base_offset: usize,
    sliced: &LaxSlicedPacket<'_>,
    state: &mut DissectState,
) {
    let mut offset = base_offset;

    if let Some(LinkSlice::Ethernet2(eth)) = &sliced.link {
        let src = format_mac(eth.source());
        let dst = format_mac(eth.destination());
        let eth_end = (offset + eth.header_len()).min(raw.len());
        state.src_mac = Some(src.clone());
        state.dst_mac = Some(dst.clone());
        state.layers.l2_protocol = Some("Ethernet II".to_string());
        state.layers.layers.push(ProtocolLayer {
            layer_name: "Ethernet II".to_string(),
            summary: format!("{src} -> {dst} (EtherType 0x{:04x})", eth.ether_type().0),
            byte_range: Some((offset, eth_end)),
            fields: vec![
                LayerField {
                    name: "Source MAC".to_string(),
                    value: src,
                },
                LayerField {
                    name: "Destination MAC".to_string(),
                    value: dst,
                },
                LayerField {
                    name: "EtherType".to_string(),
                    value: format!("0x{:04x}", eth.ether_type().0),
                },
            ],
        });
        offset = eth_end;
    }

    for ext in &sliced.link_exts {
        let ext_len = ext.header_len();
        let ext_end = (offset + ext_len).min(raw.len());
        if let LaxLinkExtSlice::Vlan(vlan) = ext {
            state.layers.layers.push(ProtocolLayer {
                layer_name: "802.1Q VLAN".to_string(),
                summary: format!("VID {}", vlan.vlan_identifier().value()),
                byte_range: Some((offset, ext_end)),
                fields: vec![LayerField {
                    name: "VLAN ID".to_string(),
                    value: vlan.vlan_identifier().value().to_string(),
                }],
            });
        }
        offset = ext_end;
    }

    state.layers.l2_end_offset = offset.min(raw.len());
    state.layers.l3_end_offset = state.layers.l2_end_offset;
    state.layers.l4_end_offset = state.layers.l2_end_offset;

    let mut is_arp = false;
    let mut ip_proto_num: Option<IpNumber> = None;
    let mut ip_payload_len = 0usize;
    let mut ip_wire_payload_len: Option<usize> = None;

    match &sliced.net {
        Some(LaxNetSlice::Ipv4(ipv4)) => {
            let hdr = ipv4.header();
            let src = hdr.source_addr().to_string();
            let dst = hdr.destination_addr().to_string();
            let exts_len = ipv4
                .extensions()
                .auth
                .as_ref()
                .map_or(0, |auth| auth.slice().len());
            let ip_hdr_and_exts_len = hdr.slice().len() + exts_len;
            let l3_end = (offset + ip_hdr_and_exts_len).min(raw.len());

            state.src_ip = Some(src.clone());
            state.dst_ip = Some(dst.clone());
            state.layers.l3_protocol = Some("IPv4".to_string());
            state.layers.l3_end_offset = l3_end;
            state.layers.l4_end_offset = l3_end;
            ip_proto_num = Some(ipv4.payload_ip_number());
            ip_payload_len = ipv4.payload().payload.len();
            let total_len = usize::from(hdr.total_len());
            if total_len >= ip_hdr_and_exts_len {
                ip_wire_payload_len = Some(total_len - ip_hdr_and_exts_len);
            }

            state.layers.layers.push(ProtocolLayer {
                layer_name: "IPv4".to_string(),
                summary: format!("{src} -> {dst} (TTL {}, IHL {})", hdr.ttl(), hdr.ihl()),
                byte_range: Some((offset, l3_end)),
                fields: vec![
                    LayerField {
                        name: "Source IP".to_string(),
                        value: src,
                    },
                    LayerField {
                        name: "Destination IP".to_string(),
                        value: dst,
                    },
                    LayerField {
                        name: "IHL".to_string(),
                        value: format!("{} ({} bytes)", hdr.ihl(), hdr.slice().len()),
                    },
                    LayerField {
                        name: "Total Length".to_string(),
                        value: hdr.total_len().to_string(),
                    },
                    LayerField {
                        name: "TTL".to_string(),
                        value: hdr.ttl().to_string(),
                    },
                    LayerField {
                        name: "Protocol".to_string(),
                        value: ip_number_label(ipv4.payload_ip_number()),
                    },
                ],
            });
            offset = l3_end;
        }
        Some(LaxNetSlice::Ipv6(ipv6)) => {
            let hdr = ipv6.header();
            let src = hdr.source_addr().to_string();
            let dst = hdr.destination_addr().to_string();
            let ext_len = ipv6.extensions().slice().len();
            let l3_end = (offset + hdr.header_len() + ext_len).min(raw.len());

            state.src_ip = Some(src.clone());
            state.dst_ip = Some(dst.clone());
            state.layers.l3_protocol = Some("IPv6".to_string());
            state.layers.l3_end_offset = l3_end;
            state.layers.l4_end_offset = l3_end;
            ip_proto_num = Some(ipv6.payload().ip_number);
            ip_payload_len = ipv6.payload().payload.len();
            let payload_length = usize::from(hdr.payload_length());
            if payload_length > 0 && payload_length >= ext_len {
                ip_wire_payload_len = Some(payload_length - ext_len);
            }

            let mut fields = vec![
                LayerField {
                    name: "Source IP".to_string(),
                    value: src.clone(),
                },
                LayerField {
                    name: "Destination IP".to_string(),
                    value: dst.clone(),
                },
                LayerField {
                    name: "Payload Length".to_string(),
                    value: hdr.payload_length().to_string(),
                },
                LayerField {
                    name: "Hop Limit".to_string(),
                    value: hdr.hop_limit().to_string(),
                },
                LayerField {
                    name: "Next Header".to_string(),
                    value: ip_number_label(ipv6.payload().ip_number),
                },
            ];
            if ext_len > 0 {
                fields.push(LayerField {
                    name: "Extension Headers".to_string(),
                    value: format!("{ext_len} bytes"),
                });
            }

            state.layers.layers.push(ProtocolLayer {
                layer_name: "IPv6".to_string(),
                summary: format!("{src} -> {dst} (HopLimit {})", hdr.hop_limit()),
                byte_range: Some((offset, l3_end)),
                fields,
            });
            offset = l3_end;
        }
        Some(LaxNetSlice::Arp(arp)) => {
            is_arp = true;
            let l3_end = (offset + arp.slice().len()).min(raw.len());
            state.l4_protocol = "ARP".to_string();
            state.layers.l3_protocol = Some("ARP".to_string());
            state.layers.l4_protocol = Some("ARP".to_string());
            state.layers.l3_end_offset = l3_end;
            state.layers.l4_end_offset = l3_end;

            let sender_ip = format_arp_ip(arp.sender_protocol_addr());
            let target_ip = format_arp_ip(arp.target_protocol_addr());
            state.src_ip = sender_ip.clone();
            state.dst_ip = target_ip.clone();

            let op_label = match arp.operation().0 {
                1 => "Request",
                2 => "Reply",
                _ => "Other",
            };

            state.summary = format!(
                "ARP {op_label}: {} -> {}",
                sender_ip.as_deref().unwrap_or("?"),
                target_ip.as_deref().unwrap_or("?")
            );
            state.layers.layers.push(ProtocolLayer {
                layer_name: "ARP".to_string(),
                summary: state.summary.clone(),
                byte_range: Some((offset, l3_end)),
                fields: vec![
                    LayerField {
                        name: "Operation".to_string(),
                        value: format!("{op_label} ({})", arp.operation().0),
                    },
                    LayerField {
                        name: "Sender IP".to_string(),
                        value: sender_ip.unwrap_or_else(|| "Unknown".to_string()),
                    },
                    LayerField {
                        name: "Target IP".to_string(),
                        value: target_ip.unwrap_or_else(|| "Unknown".to_string()),
                    },
                ],
            });
        }
        None => {
            let l2_end = state.layers.l2_end_offset;
            if let Some(ether_payload) = sliced.ether_payload() {
                if ether_payload.ether_type.0 == 0x88cc {
                    decode_lldp_payload(l2_end, ether_payload.payload, state);
                } else if is_cdp_snap_frame(raw, l2_end) {
                    decode_cdp_payload(raw, l2_end, state);
                } else {
                    state.l4_protocol = format!("EtherType(0x{:04x})", ether_payload.ether_type.0);
                }
            } else if is_cdp_snap_frame(raw, l2_end) {
                decode_cdp_payload(raw, l2_end, state);
            } else {
                state.l4_protocol = "Ethernet".to_string();
            }
            if sliced.stop_err.is_some() && state.l2_discovery.is_none() {
                state.summary = format!("Malformed L3 header ({} bytes)", raw.len());
            }
        }
    }

    if is_arp || sliced.net.is_none() {
        return;
    }

    let mut l7_payload: Option<&[u8]> = None;

    match &sliced.transport {
        Some(TransportSlice::Tcp(tcp)) => {
            let l4_end = (offset + tcp.header_len()).min(raw.len());
            let flags = tcp_flags_u16(tcp);
            state.src_port = Some(tcp.source_port());
            state.dst_port = Some(tcp.destination_port());
            state.l4_protocol = "TCP".to_string();
            state.tcp_flags = Some(flags);
            state.seq_num = Some(tcp.sequence_number());
            state.ack_num = Some(tcp.acknowledgment_number());
            state.layers.l4_protocol = Some("TCP".to_string());
            state.layers.l4_end_offset = l4_end;
            state.has_payload_boundary = true;
            let payload = tcp.payload();
            state.l7_payload_len = payload.len();
            state.wire_payload_len =
                ip_wire_payload_len.map(|ip_len| ip_len.saturating_sub(tcp.header_len()));
            l7_payload = Some(payload);

            let flags_str = format_tcp_flags(flags);
            state.layers.layers.push(ProtocolLayer {
                layer_name: "TCP".to_string(),
                summary: format!(
                    "{} -> {} [{}] Seq={} Ack={}",
                    tcp.source_port(),
                    tcp.destination_port(),
                    flags_str,
                    tcp.sequence_number(),
                    tcp.acknowledgment_number()
                ),
                byte_range: Some((offset, l4_end)),
                fields: vec![
                    LayerField {
                        name: "Source Port".to_string(),
                        value: tcp.source_port().to_string(),
                    },
                    LayerField {
                        name: "Destination Port".to_string(),
                        value: tcp.destination_port().to_string(),
                    },
                    LayerField {
                        name: "Flags".to_string(),
                        value: format!("{flags_str} (0x{flags:03x})"),
                    },
                    LayerField {
                        name: "Sequence".to_string(),
                        value: tcp.sequence_number().to_string(),
                    },
                    LayerField {
                        name: "Acknowledgment".to_string(),
                        value: tcp.acknowledgment_number().to_string(),
                    },
                    LayerField {
                        name: "Header Length".to_string(),
                        value: format!("{} bytes", tcp.header_len()),
                    },
                ],
            });
        }
        Some(TransportSlice::Udp(udp)) => {
            let l4_end = (offset + udp.header_len()).min(raw.len());
            state.src_port = Some(udp.source_port());
            state.dst_port = Some(udp.destination_port());
            state.l4_protocol = "UDP".to_string();
            state.layers.l4_protocol = Some("UDP".to_string());
            state.layers.l4_end_offset = l4_end;
            state.has_payload_boundary = true;
            let payload = udp.payload();
            state.l7_payload_len = payload.len();
            let udp_len = usize::from(udp.length());
            state.wire_payload_len = if udp_len >= udp.header_len() {
                Some(udp_len - udp.header_len())
            } else {
                ip_wire_payload_len.map(|ip_len| ip_len.saturating_sub(udp.header_len()))
            };
            l7_payload = Some(payload);

            state.layers.layers.push(ProtocolLayer {
                layer_name: "UDP".to_string(),
                summary: format!(
                    "{} -> {} Len={}",
                    udp.source_port(),
                    udp.destination_port(),
                    udp.length()
                ),
                byte_range: Some((offset, l4_end)),
                fields: vec![
                    LayerField {
                        name: "Source Port".to_string(),
                        value: udp.source_port().to_string(),
                    },
                    LayerField {
                        name: "Destination Port".to_string(),
                        value: udp.destination_port().to_string(),
                    },
                    LayerField {
                        name: "Length".to_string(),
                        value: udp.length().to_string(),
                    },
                ],
            });
        }
        Some(TransportSlice::Icmpv4(icmp)) => {
            let l4_end = (offset + icmp.header_len()).min(raw.len());
            state.l7_payload_len = icmp.payload().len();
            state.wire_payload_len =
                ip_wire_payload_len.map(|ip_len| ip_len.saturating_sub(icmp.header_len()));
            record_icmp_layer(
                state,
                "ICMP",
                "ICMPv4",
                (offset, l4_end),
                (icmp.type_u8(), icmp.code_u8()),
            );
        }
        Some(TransportSlice::Icmpv6(icmp)) => {
            let l4_end = (offset + icmp.header_len()).min(raw.len());
            state.l7_payload_len = icmp.payload().len();
            state.wire_payload_len =
                ip_wire_payload_len.map(|ip_len| ip_len.saturating_sub(icmp.header_len()));
            record_icmp_layer(
                state,
                "ICMPv6",
                "ICMPv6",
                (offset, l4_end),
                (icmp.type_u8(), icmp.code_u8()),
            );
        }
        Some(TransportSlice::Igmp(igmp)) => {
            let l4_end = (offset + igmp.header_len()).min(raw.len());
            state.l4_protocol = "IGMP".to_string();
            state.layers.l4_protocol = Some("IGMP".to_string());
            state.layers.l4_end_offset = l4_end;
            state.has_payload_boundary = true;
            state.l7_payload_len = igmp.payload().len();
            state.wire_payload_len =
                ip_wire_payload_len.map(|ip_len| ip_len.saturating_sub(igmp.header_len()));
            state.layers.layers.push(ProtocolLayer {
                layer_name: "IGMP".to_string(),
                summary: format!(
                    "Type=0x{:02x} Code={}",
                    igmp.type_u8(),
                    igmp.max_resp_code_or_reserved()
                ),
                byte_range: Some((offset, l4_end)),
                fields: vec![
                    LayerField {
                        name: "Type".to_string(),
                        value: format!("0x{:02x}", igmp.type_u8()),
                    },
                    LayerField {
                        name: "Max Resp / Reserved".to_string(),
                        value: igmp.max_resp_code_or_reserved().to_string(),
                    },
                    LayerField {
                        name: "Header Length".to_string(),
                        value: format!("{} bytes", igmp.header_len()),
                    },
                ],
            });
        }
        None => {
            if let Some(proto) = ip_proto_num {
                state.l4_protocol = ip_number_label(proto);
                state.layers.l4_protocol = Some(state.l4_protocol.clone());
            }
            if sliced.stop_err.is_none() {
                state.has_payload_boundary = true;
                state.l7_payload_len = ip_payload_len;
                state.wire_payload_len = ip_wire_payload_len;
            }
        }
    }

    if let Some(payload) = l7_payload {
        if !payload.is_empty() {
            decode_l7(payload, state, raw.len());
        }
    }
}

fn decode_l7(payload: &[u8], state: &mut DissectState, raw_len: usize) {
    let payload_start = state.layers.l4_end_offset;
    let payload_end = payload_start.saturating_add(payload.len()).min(raw_len);
    let payload_range = if payload_start < payload_end {
        Some((payload_start, payload_end))
    } else {
        None
    };

    let is_dns_port = matches!(
        (state.src_port, state.dst_port),
        (Some(53 | 5353 | 5355), _) | (_, Some(53 | 5353 | 5355))
    );

    if is_dns_port {
        let dns_slice = if state.l4_protocol == "TCP" {
            if payload.len() >= 14 {
                let msg_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let end = (2 + msg_len).min(payload.len());
                &payload[2..end]
            } else {
                &[][..]
            }
        } else {
            payload
        };

        if let Some(dns) = parse_dns_message(dns_slice) {
            state.app_protocol = Some("DNS".to_string());
            state.layers.app_protocol = Some("DNS".to_string());
            let summary = if dns.is_response {
                format!(
                    "DNS Response {} {} -> {}",
                    dns.query_type,
                    dns.query_name,
                    if dns.answers.is_empty() {
                        format!("RCODE {}", dns.rcode.unwrap_or(0))
                    } else {
                        dns.answers.join(", ")
                    }
                )
            } else {
                format!("DNS Query {} {}", dns.query_type, dns.query_name)
            };
            state.summary = summary.clone();
            let mut fields = vec![
                LayerField {
                    name: "Query Name".to_string(),
                    value: dns.query_name.clone(),
                },
                LayerField {
                    name: "Query Type".to_string(),
                    value: dns.query_type.clone(),
                },
            ];
            if let Some(rcode) = dns.rcode {
                fields.push(LayerField {
                    name: "RCODE".to_string(),
                    value: rcode.to_string(),
                });
            }
            if !dns.answers.is_empty() {
                fields.push(LayerField {
                    name: "Answers".to_string(),
                    value: dns.answers.join(", "),
                });
            }
            state.layers.layers.push(ProtocolLayer {
                layer_name: "DNS".to_string(),
                summary,
                byte_range: payload_range,
                fields,
            });
            state.dns = Some(dns);
            return;
        }
    }

    if state.l4_protocol == "TCP" {
        if let Some(tls) = parse_tls_handshake(payload) {
            state.app_protocol = Some("TLS".to_string());
            state.layers.app_protocol = Some("TLS".to_string());
            let mut parts = vec![format!("TLS {}", tls.handshake_type)];
            if let Some(sni) = &tls.sni {
                parts.push(format!("SNI={sni}"));
            }
            if let Some(ver) = &tls.tls_version {
                parts.push(ver.clone());
            }
            if let Some(cipher) = &tls.cipher_suite {
                parts.push(cipher.clone());
            }
            let summary = parts.join(" ");
            state.summary = summary.clone();

            let mut fields = vec![LayerField {
                name: "Handshake Type".to_string(),
                value: tls.handshake_type.clone(),
            }];
            if let Some(sni) = &tls.sni {
                fields.push(LayerField {
                    name: "SNI".to_string(),
                    value: sni.clone(),
                });
            }
            if let Some(ver) = &tls.tls_version {
                fields.push(LayerField {
                    name: "Version".to_string(),
                    value: ver.clone(),
                });
            }
            if let Some(cipher) = &tls.cipher_suite {
                fields.push(LayerField {
                    name: "Cipher Suite".to_string(),
                    value: cipher.clone(),
                });
            }
            if let Some(alpn) = &tls.alpn {
                fields.push(LayerField {
                    name: "ALPN".to_string(),
                    value: alpn.clone(),
                });
            }
            state.layers.layers.push(ProtocolLayer {
                layer_name: format!("TLS {}", tls.handshake_type),
                summary,
                byte_range: payload_range,
                fields,
            });
            state.tls = Some(tls);
            return;
        }

        if let Some(http) = parse_http(payload) {
            state.app_protocol = Some("HTTP".to_string());
            state.layers.app_protocol = Some("HTTP".to_string());
            let summary = if http.is_response {
                format!(
                    "HTTP Response {}",
                    http.status_code
                        .map_or_else(|| "?".to_string(), |c| c.to_string())
                )
            } else {
                format!(
                    "HTTP {} {}",
                    http.method.as_deref().unwrap_or("?"),
                    http.host.as_deref().unwrap_or("")
                )
                .trim()
                .to_string()
            };
            state.summary = summary.clone();

            let mut fields = Vec::new();
            if let Some(method) = &http.method {
                fields.push(LayerField {
                    name: "Method".to_string(),
                    value: method.clone(),
                });
            }
            if let Some(host) = &http.host {
                fields.push(LayerField {
                    name: "Host".to_string(),
                    value: host.clone(),
                });
            }
            if let Some(status) = http.status_code {
                fields.push(LayerField {
                    name: "Status Code".to_string(),
                    value: status.to_string(),
                });
            }
            if let Some(ver) = &http.version {
                fields.push(LayerField {
                    name: "Version".to_string(),
                    value: ver.clone(),
                });
            }
            state.layers.layers.push(ProtocolLayer {
                layer_name: "HTTP/1.x".to_string(),
                summary,
                byte_range: payload_range,
                fields,
            });
            state.http = Some(http);
        }
    }
}

fn parse_dns_message(msg: &[u8]) -> Option<ParsedDns> {
    if msg.len() < 12 {
        return None;
    }
    let transaction_id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = if is_response {
        Some(flags & 0x000F)
    } else {
        None
    };

    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    if qdcount == 0 && ancount == 0 {
        return None;
    }

    let mut offset = 12usize;
    let mut query_name = String::new();
    let mut query_type = String::new();

    for idx in 0..qdcount.min(16) {
        let (qname, next) = decode_dns_name(msg, offset)?;
        let qtype = u16::from_be_bytes([*msg.get(next)?, *msg.get(next + 1)?]);
        let _qclass = u16::from_be_bytes([*msg.get(next + 2)?, *msg.get(next + 3)?]);
        if idx == 0 {
            query_name = qname;
            query_type = dns_qtype_label(qtype);
        }
        offset = next + 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount.min(64) {
        let Some((_rr_name, rr_next)) = decode_dns_name(msg, offset) else {
            break;
        };
        if rr_next + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[rr_next], msg[rr_next + 1]]);
        let rdlength = u16::from_be_bytes([msg[rr_next + 8], msg[rr_next + 9]]) as usize;
        let rdata_start = rr_next + 10;
        let Some(rdata_end) = rdata_start.checked_add(rdlength) else {
            break;
        };
        if rdata_end > msg.len() {
            break;
        }
        let rdata = &msg[rdata_start..rdata_end];

        match rtype {
            1 if rdata.len() == 4 => {
                answers.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
            }
            28 if rdata.len() == 16 => {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata) {
                    answers.push(Ipv6Addr::from(octets).to_string());
                }
            }
            2 | 5 | 12 => {
                if let Some((target, _)) = decode_dns_name(msg, rdata_start) {
                    answers.push(target);
                }
            }
            15 if rdlength >= 3 => {
                if let Some((target, _)) = decode_dns_name(msg, rdata_start + 2) {
                    answers.push(target);
                }
            }
            _ => {}
        }

        offset = rdata_end;
    }

    if query_name.is_empty() && answers.is_empty() {
        return None;
    }

    Some(ParsedDns {
        transaction_id,
        is_response,
        query_name,
        query_type,
        rcode,
        answers,
    })
}

/// Decodes a compressed RFC 1035 DNS domain name with loop protection against cyclic pointers.
fn decode_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut pos = start;
    let mut end_pos: Option<usize> = None;
    let mut labels: Vec<String> = Vec::new();
    let mut visited_ptrs: Vec<usize> = Vec::new();
    let mut total_octets = 0usize;

    loop {
        let len_byte = *msg.get(pos)?;
        match len_byte & 0xC0 {
            0x00 => {
                let label_len = len_byte as usize;
                pos += 1;
                if label_len == 0 {
                    let next = end_pos.unwrap_or(pos);
                    let name = if labels.is_empty() {
                        ".".to_string()
                    } else {
                        labels.join(".")
                    };
                    return Some((name, next));
                }
                let label_end = pos.checked_add(label_len)?;
                let label_bytes = msg.get(pos..label_end)?;
                let label = std::str::from_utf8(label_bytes).ok()?;
                total_octets = total_octets.saturating_add(label_len + 1);
                if total_octets > 255 {
                    return None;
                }
                labels.push(label.to_string());
                pos = label_end;
            }
            0xC0 => {
                let low = *msg.get(pos + 1)? as usize;
                let ptr = (((len_byte & 0x3F) as usize) << 8) | low;
                if end_pos.is_none() {
                    end_pos = Some(pos + 2);
                }
                if ptr == pos
                    || ptr >= msg.len()
                    || visited_ptrs.contains(&ptr)
                    || visited_ptrs.len() >= 32
                {
                    return None;
                }
                visited_ptrs.push(ptr);
                pos = ptr;
            }
            _ => return None,
        }
    }
}

fn dns_qtype_label(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        6 => "SOA".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        33 => "SRV".to_string(),
        64 => "SVCB".to_string(),
        65 => "HTTPS".to_string(),
        255 => "ANY".to_string(),
        other => format!("TYPE{other}"),
    }
}

fn parse_tls_handshake(payload: &[u8]) -> Option<ParsedTls> {
    if payload.len() < 9 || payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if record_len < 4 {
        return None;
    }
    let rec_end = payload.len().min(5 + record_len);
    let rec = &payload[5..rec_end];
    if rec.len() < 4 {
        return None;
    }

    let hs_type = rec[0];
    if !matches!(hs_type, 0x01 | 0x02) {
        return None;
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | (rec[3] as usize);
    if hs_len < 38 {
        return None;
    }
    let hs_end = rec.len().min(4 + hs_len);
    let hs = &rec[4..hs_end];
    if hs.len() < 35 || hs[0] != 0x03 {
        return None;
    }

    let legacy_version = u16::from_be_bytes([hs[0], hs[1]]);
    let session_id_len = hs[34] as usize;
    if session_id_len > 32 || 35 + session_id_len > hs.len() {
        return None;
    }
    let mut cursor = 35 + session_id_len;

    if hs_type == 0x01 {
        let cs_len = u16::from_be_bytes([*hs.get(cursor)?, *hs.get(cursor + 1)?]) as usize;
        if cs_len < 2 || !cs_len.is_multiple_of(2) {
            return None;
        }
        cursor = cursor.checked_add(2 + cs_len)?;
        let comp_len = *hs.get(cursor)? as usize;
        if comp_len < 1 {
            return None;
        }
        cursor = cursor.checked_add(1 + comp_len)?;
        if cursor > hs.len() {
            return None;
        }

        let mut parsed = ParsedTls {
            handshake_type: "ClientHello".to_string(),
            sni: None,
            tls_version: None,
            cipher_suite: None,
            alpn: None,
        };

        if cursor + 2 <= hs.len() {
            let exts_len = u16::from_be_bytes([hs[cursor], hs[cursor + 1]]) as usize;
            let exts_end = hs.len().min(cursor + 2 + exts_len);
            parse_tls_extensions(&hs[cursor + 2..exts_end], true, &mut parsed);
        }
        if parsed.tls_version.is_none() {
            parsed.tls_version = map_tls_version(legacy_version);
        }
        Some(parsed)
    } else {
        let cipher_code = u16::from_be_bytes([*hs.get(cursor)?, *hs.get(cursor + 1)?]);
        cursor += 2;
        let _compression = *hs.get(cursor)?;
        cursor += 1;

        let mut parsed = ParsedTls {
            handshake_type: "ServerHello".to_string(),
            sni: None,
            tls_version: None,
            cipher_suite: Some(map_cipher_suite(cipher_code)),
            alpn: None,
        };

        if cursor + 2 <= hs.len() {
            let exts_len = u16::from_be_bytes([hs[cursor], hs[cursor + 1]]) as usize;
            let exts_end = hs.len().min(cursor + 2 + exts_len);
            parse_tls_extensions(&hs[cursor + 2..exts_end], false, &mut parsed);
        }
        if parsed.tls_version.is_none() {
            parsed.tls_version = map_tls_version(legacy_version);
        }
        Some(parsed)
    }
}

fn parse_tls_extensions(exts: &[u8], is_client_hello: bool, out: &mut ParsedTls) {
    let mut pos = 0usize;
    while pos + 4 <= exts.len() {
        let ext_type = u16::from_be_bytes([exts[pos], exts[pos + 1]]);
        let ext_len = u16::from_be_bytes([exts[pos + 2], exts[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > exts.len() {
            break;
        }
        let data = &exts[pos..pos + ext_len];
        pos += ext_len;

        match ext_type {
            0x0000 if is_client_hello => {
                if let Some(sni) = parse_tls_sni(data) {
                    out.sni = Some(sni);
                }
            }
            0x0010 => {
                if let Some(alpn) = parse_tls_alpn(data) {
                    out.alpn = Some(alpn);
                }
            }
            0x002b => {
                if is_client_hello {
                    if let Some(ver) = parse_tls_supported_versions_client(data) {
                        out.tls_version = Some(ver);
                    }
                } else if data.len() == 2 {
                    let code = u16::from_be_bytes([data[0], data[1]]);
                    if let Some(ver) = map_tls_version(code) {
                        out.tls_version = Some(ver);
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = data.len().min(2 + list_len);
    let mut pos = 2usize;
    while pos + 3 <= list_end {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;
        if pos + name_len > list_end {
            break;
        }
        if name_type == 0x00 {
            if let Ok(host) = std::str::from_utf8(&data[pos..pos + name_len]) {
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
        pos += name_len;
    }
    None
}

fn parse_tls_alpn(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    let list_end = data.len().min(2 + list_len);
    let mut pos = 2usize;
    let mut protocols = Vec::new();
    while pos < list_end {
        let proto_len = data[pos] as usize;
        pos += 1;
        if proto_len == 0 || pos + proto_len > list_end {
            break;
        }
        if let Ok(proto) = std::str::from_utf8(&data[pos..pos + proto_len]) {
            protocols.push(proto.to_string());
        }
        pos += proto_len;
    }
    if protocols.is_empty() {
        None
    } else {
        Some(protocols.join(", "))
    }
}

fn parse_tls_supported_versions_client(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    let list_len = data[0] as usize;
    let end = data.len().min(1 + list_len);
    let mut best_code = 0u16;
    let mut pos = 1usize;
    while pos + 1 < end {
        let code = u16::from_be_bytes([data[pos], data[pos + 1]]);
        // Skip GREASE codepoints (0x?a?a)
        if (code & 0x0f0f) != 0x0a0a && matches!(code, 0x0300..=0x0304) && code > best_code {
            best_code = code;
        }
        pos += 2;
    }
    map_tls_version(best_code)
}

fn map_tls_version(code: u16) -> Option<String> {
    match code {
        0x0304 => Some("TLS 1.3".to_string()),
        0x0303 => Some("TLS 1.2".to_string()),
        0x0302 => Some("TLS 1.1".to_string()),
        0x0301 => Some("TLS 1.0".to_string()),
        0x0300 => Some("SSL 3.0".to_string()),
        _ => None,
    }
}

fn map_cipher_suite(code: u16) -> String {
    match code {
        0x1301 => "TLS_AES_128_GCM_SHA256".to_string(),
        0x1302 => "TLS_AES_256_GCM_SHA384".to_string(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".to_string(),
        0x1304 => "TLS_AES_128_CCM_SHA256".to_string(),
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn parse_http(payload: &[u8]) -> Option<ParsedHttp> {
    let prefix = &payload[..payload.len().min(4096)];
    let line_end = prefix.iter().position(|&b| b == b'\n')?;
    let first_line_bytes = &prefix[..line_end];
    let first_line = std::str::from_utf8(first_line_bytes)
        .ok()?
        .trim_end_matches('\r');

    if first_line.starts_with("HTTP/1.") {
        let mut parts = first_line.split_whitespace();
        let version = parts.next()?.to_string();
        let status_code = parts.next()?.parse::<u16>().ok()?;
        if !(100..=599).contains(&status_code) {
            return None;
        }
        return Some(ParsedHttp {
            is_response: true,
            method: None,
            host: None,
            path: None,
            status_code: Some(status_code),
            version: Some(version),
        });
    }

    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    if !matches!(
        method,
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "OPTIONS" | "PATCH" | "CONNECT" | "TRACE"
    ) {
        return None;
    }

    let mut host = None;
    let rest = String::from_utf8_lossy(&prefix[line_end + 1..]);
    for line in rest.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let val = v.trim();
                if !val.is_empty() {
                    host = Some(val.to_string());
                }
                break;
            }
        }
    }

    Some(ParsedHttp {
        is_response: false,
        method: Some(method.to_string()),
        host,
        path: Some(target.to_string()),
        status_code: None,
        version: Some(version.to_string()),
    })
}

fn determine_direction(
    link_type: LinkType,
    src_ip: Option<&str>,
    dst_ip: Option<&str>,
    src_mac: Option<&str>,
    dst_mac: Option<&str>,
    local_ips: &[IpAddr],
    local_macs: &[String],
) -> Direction {
    if matches!(link_type, LinkType::Null | LinkType::Loop) {
        return Direction::Loopback;
    }

    let parsed_src = src_ip.and_then(|s| s.parse::<IpAddr>().ok());
    let parsed_dst = dst_ip.and_then(|s| s.parse::<IpAddr>().ok());
    if parsed_src.is_some_and(|ip| ip.is_loopback())
        || parsed_dst.is_some_and(|ip| ip.is_loopback())
    {
        return Direction::Loopback;
    }

    let src_is_local = parsed_src.is_some_and(|ip| local_ips.contains(&ip))
        || src_mac.is_some_and(|mac| mac_matches_local(mac, local_macs));
    let dst_is_local = parsed_dst.is_some_and(|ip| local_ips.contains(&ip))
        || dst_mac.is_some_and(|mac| mac_matches_local(mac, local_macs));

    match (src_is_local, dst_is_local) {
        (true, true) => Direction::Loopback,
        (true, false) => Direction::Egress,
        (false, true) => Direction::Ingress,
        (false, false) => Direction::Unknown,
    }
}

fn mac_matches_local(mac: &str, local_macs: &[String]) -> bool {
    let norm = normalize_mac(mac);
    local_macs.iter().any(|m| normalize_mac(m) == norm)
}

fn normalize_mac(mac: &str) -> String {
    mac.trim().replace('-', ":").to_ascii_lowercase()
}

fn format_mac(bytes: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn format_arp_ip(bytes: &[u8]) -> Option<String> {
    if bytes.len() == 4 {
        Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string())
    } else if bytes.len() == 16 {
        <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|octets| Ipv6Addr::from(octets).to_string())
    } else {
        None
    }
}

fn record_icmp_layer(
    state: &mut DissectState,
    proto_label: &str,
    layer_name: &str,
    byte_range: (usize, usize),
    type_and_code: (u8, u8),
) {
    let (icmp_type, icmp_code) = type_and_code;
    state.l4_protocol = proto_label.to_string();
    state.layers.l4_protocol = Some(proto_label.to_string());
    state.layers.l4_end_offset = byte_range.1;
    state.has_payload_boundary = true;
    state.layers.layers.push(ProtocolLayer {
        layer_name: layer_name.to_string(),
        summary: format!("Type={icmp_type} Code={icmp_code}"),
        byte_range: Some(byte_range),
        fields: vec![
            LayerField {
                name: "Type".to_string(),
                value: icmp_type.to_string(),
            },
            LayerField {
                name: "Code".to_string(),
                value: icmp_code.to_string(),
            },
        ],
    });
}

fn is_cdp_snap_frame(raw: &[u8], l2_end: usize) -> bool {
    const CDP_SNAP_HEADER: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00];
    if l2_end < 14 || raw.len() < l2_end + CDP_SNAP_HEADER.len() {
        return false;
    }
    let dot3_len = u16::from_be_bytes([raw[l2_end - 2], raw[l2_end - 1]]);
    dot3_len <= 1500 && raw[l2_end..l2_end + CDP_SNAP_HEADER.len()] == CDP_SNAP_HEADER
}

fn decode_lldp_payload(l2_end: usize, payload: &[u8], state: &mut DissectState) {
    state.l4_protocol = "LLDP".to_string();
    state.app_protocol = Some("LLDP".to_string());
    state.layers.l4_protocol = Some("LLDP".to_string());
    state.layers.l4_end_offset = l2_end.saturating_add(payload.len());

    let mut chassis_id: Option<String> = None;
    let mut port_id: Option<String> = None;
    let mut port_description: Option<String> = None;
    let mut system_name: Option<String> = None;
    let mut system_description: Option<String> = None;
    let mut management_ip: Option<String> = None;
    let mut native_vlan: Option<u16> = None;
    let mut capabilities = Vec::new();
    let mut fields = Vec::new();

    let mut cursor = 0usize;
    let mut count = 0usize;
    while cursor + 2 <= payload.len() && count < 128 {
        count += 1;
        let hdr = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
        let tlv_type = (hdr >> 9) as u8;
        let tlv_len = (hdr & 0x01ff) as usize;
        cursor += 2;
        if tlv_type == 0 {
            break;
        }
        if cursor + tlv_len > payload.len() {
            break;
        }
        let val = &payload[cursor..cursor + tlv_len];
        cursor += tlv_len;

        match tlv_type {
            1 if !val.is_empty() => {
                chassis_id = decode_lldp_typed_id(val[0], &val[1..]);
                if let Some(ref cid) = chassis_id {
                    push_layer_field(&mut fields, "Chassis ID", cid);
                }
            }
            2 if !val.is_empty() => {
                port_id = decode_lldp_typed_id(val[0], &val[1..]);
                if let Some(ref pid) = port_id {
                    push_layer_field(&mut fields, "Port ID", pid);
                }
            }
            3 if val.len() >= 2 => {
                let ttl = u16::from_be_bytes([val[0], val[1]]);
                push_layer_field(&mut fields, "TTL", &format!("{ttl}s"));
            }
            4 => {
                port_description = decode_clean_utf8(val);
                if let Some(ref desc) = port_description {
                    push_layer_field(&mut fields, "Port Description", desc);
                }
            }
            5 => {
                system_name = decode_clean_utf8(val);
                if let Some(ref name) = system_name {
                    push_layer_field(&mut fields, "System Name", name);
                }
            }
            6 => {
                system_description = decode_clean_utf8(val);
                if let Some(ref sdesc) = system_description {
                    push_layer_field(&mut fields, "System Description", sdesc);
                }
            }
            7 if val.len() >= 4 => {
                let supported = u16::from_be_bytes([val[0], val[1]]);
                let enabled = u16::from_be_bytes([val[2], val[3]]);
                let bits = if enabled != 0 { enabled } else { supported };
                capabilities = decode_lldp_capabilities(bits);
                if !capabilities.is_empty() {
                    push_layer_field(&mut fields, "Capabilities", &capabilities.join(", "));
                }
            }
            8 if val.len() >= 2 => {
                let addr_str_len = val[0] as usize;
                if addr_str_len >= 2 && addr_str_len < val.len() {
                    let iana_af = val[1];
                    let addr_bytes = &val[2..1 + addr_str_len];
                    let parsed_ip = match (iana_af, addr_bytes.len()) {
                        (1, 4) | (2, 16) => format_arp_ip(addr_bytes),
                        _ => None,
                    };
                    if let Some(ip) = parsed_ip {
                        push_layer_field(&mut fields, "Management IP", &ip);
                        if management_ip.is_none() {
                            management_ip = Some(ip);
                        }
                    }
                }
            }
            // IEEE 802.1 OUI 00:80:c2, Subtype 1 = Port VLAN ID (PVID)
            127 if val.len() >= 6 && val[0..3] == [0x00, 0x80, 0xc2] && val[3] == 1 => {
                let pvid = u16::from_be_bytes([val[4], val[5]]);
                native_vlan = Some(pvid);
                push_layer_field(&mut fields, "Port VLAN ID", &pvid.to_string());
            }
            _ => {}
        }
    }

    let summary_label = format!(
        "LLDP {} ({})",
        system_name
            .as_deref()
            .or(chassis_id.as_deref())
            .unwrap_or("Unknown"),
        port_id.as_deref().unwrap_or("Unknown Port")
    );
    state.summary = summary_label.clone();
    state.layers.layers.push(ProtocolLayer {
        layer_name: "LLDP".to_string(),
        summary: summary_label,
        byte_range: Some((l2_end, l2_end.saturating_add(payload.len()))),
        fields,
    });
    state.l2_discovery = Some(ParsedL2Discovery {
        protocol: L2DiscoveryProtocol::Lldp,
        chassis_id,
        system_name,
        system_description,
        port_id,
        port_description,
        management_ip,
        native_vlan,
        capabilities,
    });
}

fn decode_cdp_payload(raw: &[u8], l2_end: usize, state: &mut DissectState) {
    let dot3_len = u16::from_be_bytes([raw[l2_end - 2], raw[l2_end - 1]]) as usize;
    let payload_end = l2_end.saturating_add(dot3_len).min(raw.len());
    let cdp_start = l2_end + 8; // skip LLC + SNAP (8 bytes)

    state.l4_protocol = "CDP".to_string();
    state.app_protocol = Some("CDP".to_string());
    state.layers.l4_protocol = Some("CDP".to_string());
    state.layers.l4_end_offset = payload_end;

    if payload_end < cdp_start + 4 {
        state.summary = "Truncated CDP frame".to_string();
        return;
    }

    let body = &raw[cdp_start..payload_end];
    let version = body[0];
    let ttl = body[1];

    let mut system_name: Option<String> = None;
    let mut system_description: Option<String> = None;
    let mut platform: Option<String> = None;
    let mut port_id: Option<String> = None;
    let mut management_ip: Option<String> = None;
    let mut native_vlan: Option<u16> = None;
    let mut capabilities = Vec::new();
    let mut fields = vec![
        LayerField {
            name: "Version".to_string(),
            value: version.to_string(),
        },
        LayerField {
            name: "Holdtime TTL".to_string(),
            value: format!("{ttl}s"),
        },
    ];

    let mut cursor = 4usize; // skip version, ttl, 2-byte checksum
    let mut count = 0usize;
    while cursor + 4 <= body.len() && count < 128 {
        count += 1;
        let tlv_type = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let tlv_len = u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]) as usize;
        if tlv_len < 4 || cursor + tlv_len > body.len() {
            break;
        }
        let val = &body[cursor + 4..cursor + tlv_len];
        cursor += tlv_len;

        match tlv_type {
            0x0001 => {
                system_name = decode_clean_utf8(val);
                if let Some(ref id) = system_name {
                    push_layer_field(&mut fields, "Device ID", id);
                }
            }
            0x0002 if val.len() >= 4 => {
                let addr_count = u32::from_be_bytes([val[0], val[1], val[2], val[3]]).min(16);
                let mut pos = 4usize;
                for _ in 0..addr_count {
                    if pos + 2 > val.len() {
                        break;
                    }
                    let proto_type = val[pos];
                    let proto_len = val[pos + 1] as usize;
                    pos += 2;
                    if pos + proto_len + 2 > val.len() {
                        break;
                    }
                    let proto = &val[pos..pos + proto_len];
                    pos += proto_len;
                    let addr_len = u16::from_be_bytes([val[pos], val[pos + 1]]) as usize;
                    pos += 2;
                    if pos + addr_len > val.len() {
                        break;
                    }
                    let addr_bytes = &val[pos..pos + addr_len];
                    pos += addr_len;
                    if proto_type == 1 && proto == [0xcc] {
                        if let Some(ip) = format_arp_ip(addr_bytes) {
                            push_layer_field(&mut fields, "Management IP", &ip);
                            if management_ip.is_none() {
                                management_ip = Some(ip);
                            }
                        }
                    }
                }
            }
            0x0003 => {
                port_id = decode_clean_utf8(val);
                if let Some(ref pid) = port_id {
                    push_layer_field(&mut fields, "Port ID", pid);
                }
            }
            0x0004 if val.len() >= 4 => {
                let bits = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                capabilities = decode_cdp_capabilities(bits);
                if !capabilities.is_empty() {
                    push_layer_field(&mut fields, "Capabilities", &capabilities.join(", "));
                }
            }
            0x0005 => {
                system_description = decode_clean_utf8(val);
                if let Some(ref sw) = system_description {
                    push_layer_field(&mut fields, "Software Version", sw);
                }
            }
            0x0006 => {
                platform = decode_clean_utf8(val);
                if let Some(ref plat) = platform {
                    push_layer_field(&mut fields, "Platform", plat);
                }
            }
            0x000a if val.len() >= 2 => {
                let vlan = u16::from_be_bytes([val[0], val[1]]);
                native_vlan = Some(vlan);
                push_layer_field(&mut fields, "Native VLAN", &vlan.to_string());
            }
            _ => {}
        }
    }

    let final_desc = system_description.or(platform);
    let summary_label = format!(
        "CDP {} ({})",
        system_name.as_deref().unwrap_or("Unknown"),
        port_id.as_deref().unwrap_or("Unknown Port")
    );
    state.summary = summary_label.clone();
    state.layers.layers.push(ProtocolLayer {
        layer_name: "CDP".to_string(),
        summary: summary_label,
        byte_range: Some((cdp_start, payload_end)),
        fields,
    });
    state.l2_discovery = Some(ParsedL2Discovery {
        protocol: L2DiscoveryProtocol::Cdp,
        chassis_id: state.src_mac.clone(),
        system_name,
        system_description: final_desc,
        port_id,
        port_description: None,
        management_ip,
        native_vlan,
        capabilities,
    });
}

fn decode_lldp_typed_id(subtype: u8, bytes: &[u8]) -> Option<String> {
    match subtype {
        // MAC address (subtype 4 for Chassis ID, subtype 3 for Port ID; accept any 6-byte MAC subtype matching standard IEEE formats)
        3 | 4 if bytes.len() == 6 => Some(format_mac([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
        ])),
        5 if bytes.len() >= 2 => match (bytes[0], bytes.len() - 1) {
            (1, 4) | (2, 16) => format_arp_ip(&bytes[1..]),
            _ => decode_clean_utf8(bytes),
        },
        _ => decode_clean_utf8(bytes),
    }
}

fn decode_clean_utf8(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes)
        .trim_matches(char::from(0))
        .trim()
        .to_string();
    if text.is_empty() {
        None
    } else {
        Some(text)
    }
}

fn decode_lldp_capabilities(bits: u16) -> Vec<String> {
    let table = [
        (0x0002, "Repeater"),
        (0x0004, "Bridge"),
        (0x0008, "WLAN Access Point"),
        (0x0010, "Router"),
        (0x0020, "Telephone"),
        (0x0040, "DOCSIS Cable"),
        (0x0080, "Station Only"),
    ];
    table
        .into_iter()
        .filter(|(mask, _)| (bits & mask) != 0)
        .map(|(_, label)| label.to_string())
        .collect()
}

fn decode_cdp_capabilities(bits: u32) -> Vec<String> {
    let table = [
        (0x0001, "Router"),
        (0x0002, "Transparent Bridge"),
        (0x0004, "Source Route Bridge"),
        (0x0008, "Switch"),
        (0x0010, "Host"),
        (0x0020, "IGMP Capable"),
        (0x0040, "Repeater"),
    ];
    table
        .into_iter()
        .filter(|(mask, _)| (bits & mask) != 0)
        .map(|(_, label)| label.to_string())
        .collect()
}

fn push_layer_field(fields: &mut Vec<LayerField>, name: &str, value: &str) {
    fields.push(LayerField {
        name: name.to_string(),
        value: value.to_string(),
    });
}

fn ip_number_label(num: IpNumber) -> String {
    match num {
        IpNumber::TCP => "TCP".to_string(),
        IpNumber::UDP => "UDP".to_string(),
        IpNumber::ICMP => "ICMP".to_string(),
        IpNumber::IPV6_ICMP => "ICMPv6".to_string(),
        IpNumber::IGMP => "IGMP".to_string(),
        other => format!("IPProto({})", other.0),
    }
}

fn tcp_flags_u16(tcp: &TcpSlice<'_>) -> u16 {
    let mut flags = 0u16;
    if tcp.fin() {
        flags |= 0x001;
    }
    if tcp.syn() {
        flags |= 0x002;
    }
    if tcp.rst() {
        flags |= 0x004;
    }
    if tcp.psh() {
        flags |= 0x008;
    }
    if tcp.ack() {
        flags |= 0x010;
    }
    if tcp.urg() {
        flags |= 0x020;
    }
    if tcp.ece() {
        flags |= 0x040;
    }
    if tcp.cwr() {
        flags |= 0x080;
    }
    if tcp.ns() {
        flags |= 0x100;
    }
    flags
}

fn format_tcp_flags(flags: u16) -> String {
    let mut labels = Vec::new();
    if flags & 0x002 != 0 {
        labels.push("SYN");
    }
    if flags & 0x010 != 0 {
        labels.push("ACK");
    }
    if flags & 0x008 != 0 {
        labels.push("PSH");
    }
    if flags & 0x001 != 0 {
        labels.push("FIN");
    }
    if flags & 0x004 != 0 {
        labels.push("RST");
    }
    if flags & 0x020 != 0 {
        labels.push("URG");
    }
    if flags & 0x040 != 0 {
        labels.push("ECE");
    }
    if flags & 0x080 != 0 {
        labels.push("CWR");
    }
    if flags & 0x100 != 0 {
        labels.push("NS");
    }
    if labels.is_empty() {
        "NONE".to_string()
    } else {
        labels.join(",")
    }
}

fn build_default_summary(state: &DissectState) -> String {
    match (
        &state.src_ip,
        &state.dst_ip,
        state.src_port,
        state.dst_port,
        state.tcp_flags,
    ) {
        (Some(sip), Some(dip), Some(sp), Some(dp), Some(flags)) => {
            format!(
                "{} {}:{} -> {}:{} [{}]",
                state.l4_protocol,
                sip,
                sp,
                dip,
                dp,
                format_tcp_flags(flags)
            )
        }
        (Some(sip), Some(dip), Some(sp), Some(dp), None) => {
            format!("{} {}:{} -> {}:{}", state.l4_protocol, sip, sp, dip, dp)
        }
        (Some(sip), Some(dip), None, None, None) => {
            format!("{} {} -> {}", state.l4_protocol, sip, dip)
        }
        _ => state.l4_protocol.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;
    use sha2::{Digest, Sha256};
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build_eth_ipv4_tcp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let builder = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4(src_ip, dst_ip, 64)
        .tcp(src_port, dst_port, 1000, 65535)
        .psh()
        .ack(2000);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, payload).unwrap();
        buf
    }

    fn build_eth_ipv4_udp(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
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

    fn build_tls_client_hello_with_extensions(extensions: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut ext_bytes = Vec::new();
        for (ext_type, data) in extensions {
            ext_bytes.extend_from_slice(&ext_type.to_be_bytes());
            ext_bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
            ext_bytes.extend_from_slice(data);
        }

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        ch.extend_from_slice(&[0x42; 32]); // client random
        ch.push(32); // session_id_len
        ch.extend_from_slice(&[0x11; 32]); // session_id
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        ch.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch.push(1); // compression methods len
        ch.push(0); // null compression
        ch.extend_from_slice(&(ext_bytes.len() as u16).to_be_bytes());
        ch.extend_from_slice(&ext_bytes);

        let hs_len = ch.len() as u32;
        let mut hs = Vec::with_capacity(4 + ch.len());
        hs.push(0x01); // ClientHello
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
        hs.extend_from_slice(&ch);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record header
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn dissect_ethernet_tcp_http_extracts_l2_to_l7_and_l4_end_offset() {
        let http_payload =
            b"GET /secret?token=abc HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
        let raw = build_eth_ipv4_tcp([10, 0, 0, 2], [93, 184, 216, 34], 50123, 80, http_payload);

        let local_ips = [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))];
        let frame = dissect_frame(LinkType::Ethernet, &raw, &local_ips, &[]);

        assert_eq!(frame.l4_end_offset, 54);
        assert_eq!(frame.payload_offset, 54);
        assert_eq!(frame.direction, Direction::Egress);
        assert_eq!(frame.src_mac.as_deref(), Some("aa:bb:cc:dd:ee:01"));
        assert_eq!(frame.dst_mac.as_deref(), Some("11:22:33:44:55:02"));
        assert_eq!(frame.src_ip.as_deref(), Some("10.0.0.2"));
        assert_eq!(frame.dst_ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(frame.src_port, Some(50123));
        assert_eq!(frame.dst_port, Some(80));
        assert_eq!(frame.l4_protocol, "TCP");
        assert_eq!(frame.app_protocol.as_deref(), Some("HTTP"));
        assert_eq!(frame.seq_num, Some(1000));
        assert_eq!(frame.ack_num, Some(2000));
        assert_eq!(frame.tcp_flags, Some(0x18)); // PSH | ACK

        let mut expected_hasher = Sha256::new();
        expected_hasher.update(http_payload);
        let expected_sha = hex::encode(expected_hasher.finalize());
        assert_eq!(frame.payload_sha256.as_deref(), Some(expected_sha.as_str()));

        let http = frame.http.expect("expected HTTP metadata");
        assert!(!http.is_response);
        assert_eq!(http.method.as_deref(), Some("GET"));
        assert_eq!(http.host.as_deref(), Some("example.com"));
        assert_eq!(http.path.as_deref(), Some("/secret?token=abc"));
        assert_eq!(http.version.as_deref(), Some("HTTP/1.1"));

        // Verify HTTP response status line and MAC-based Ingress/Egress matching
        let resp_payload = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        let resp_raw =
            build_eth_ipv4_tcp([93, 184, 216, 34], [10, 0, 0, 2], 80, 50123, resp_payload);
        let resp_frame = dissect_frame(
            LinkType::Ethernet,
            &resp_raw,
            &[],
            &["11-22-33-44-55-02".to_string()],
        );
        assert_eq!(resp_frame.direction, Direction::Ingress);
        let resp_http = resp_frame.http.expect("expected HTTP response");
        assert!(resp_http.is_response);
        assert_eq!(resp_http.status_code, Some(200));

        let egress_by_mac = dissect_frame(
            LinkType::Ethernet,
            &raw,
            &[],
            &["AA-BB-CC-DD-EE-01".to_string()],
        );
        assert_eq!(egress_by_mac.direction, Direction::Egress);

        // Verify Ingress and Unknown direction without guessing
        let ingress_frame = dissect_frame(
            LinkType::Ethernet,
            &raw,
            &[IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            &[],
        );
        assert_eq!(ingress_frame.direction, Direction::Ingress);

        let unknown_frame = dissect_frame(LinkType::Ethernet, &raw, &[], &[]);
        assert_eq!(unknown_frame.direction, Direction::Unknown);
    }

    #[test]
    fn dissect_tls13_pq_client_hello_past_256_bytes_extracts_sni() {
        // Large >600-byte PQ key_share / padding extension placed BEFORE server_name (0x0000).
        let big_pq_extension = vec![0xab; 640];

        // server_name extension (0x0000) for "pq.example.org"
        let sni_host = b"pq.example.org";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni_host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        // ALPN extension (0x0010) for "h2"
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&3u16.to_be_bytes());
        alpn_ext.push(2);
        alpn_ext.extend_from_slice(b"h2");

        // supported_versions extension (0x002b) with GREASE + TLS 1.3 + TLS 1.2
        let versions_ext = vec![6, 0x0a, 0x0a, 0x03, 0x04, 0x03, 0x03];

        let tls_payload = build_tls_client_hello_with_extensions(&[
            (0x0033, big_pq_extension),
            (0x0000, sni_ext),
            (0x0010, alpn_ext),
            (0x002b, versions_ext),
        ]);
        assert!(tls_payload.len() > 750);

        let raw = build_eth_ipv4_tcp([10, 0, 0, 5], [1, 1, 1, 1], 55555, 443, &tls_payload);
        let frame = dissect_frame(LinkType::Ethernet, &raw, &[], &[]);

        assert_eq!(frame.l4_protocol, "TCP");
        assert_eq!(frame.app_protocol.as_deref(), Some("TLS"));
        let tls = frame.tls.expect("expected TLS ClientHello metadata");
        assert_eq!(tls.handshake_type, "ClientHello");
        assert_eq!(tls.sni.as_deref(), Some("pq.example.org"));
        assert_eq!(tls.tls_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(tls.alpn.as_deref(), Some("h2"));

        // Also test TLS 1.3 ServerHello with cipher_suite + supported_versions + ALPN
        let mut sh_exts = Vec::new();
        sh_exts.extend_from_slice(&0x002bu16.to_be_bytes());
        sh_exts.extend_from_slice(&2u16.to_be_bytes());
        sh_exts.extend_from_slice(&[0x03, 0x04]); // TLS 1.3
        sh_exts.extend_from_slice(&0x0010u16.to_be_bytes());
        sh_exts.extend_from_slice(&5u16.to_be_bytes());
        sh_exts.extend_from_slice(&3u16.to_be_bytes());
        sh_exts.push(2);
        sh_exts.extend_from_slice(b"h2");

        let mut sh = Vec::new();
        sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
        sh.extend_from_slice(&[0x55; 32]); // server random
        sh.push(32);
        sh.extend_from_slice(&[0x11; 32]); // session_id echo
        sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh.push(0); // compression method
        sh.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&sh_exts);

        let mut sh_hs = Vec::with_capacity(4 + sh.len());
        sh_hs.push(0x02); // ServerHello
        sh_hs.extend_from_slice(&(sh.len() as u32).to_be_bytes()[1..4]);
        sh_hs.extend_from_slice(&sh);

        let mut sh_rec = Vec::with_capacity(5 + sh_hs.len());
        sh_rec.push(0x16);
        sh_rec.extend_from_slice(&[0x03, 0x03]);
        sh_rec.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
        sh_rec.extend_from_slice(&sh_hs);

        let sh_raw = build_eth_ipv4_tcp([1, 1, 1, 1], [10, 0, 0, 5], 443, 55555, &sh_rec);
        let sh_frame = dissect_frame(LinkType::Ethernet, &sh_raw, &[], &[]);
        assert_eq!(sh_frame.app_protocol.as_deref(), Some("TLS"));
        let sh_tls = sh_frame.tls.expect("expected TLS ServerHello metadata");
        assert_eq!(sh_tls.handshake_type, "ServerHello");
        assert_eq!(sh_tls.tls_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(
            sh_tls.cipher_suite.as_deref(),
            Some("TLS_AES_128_GCM_SHA256")
        );
        assert_eq!(sh_tls.alpn.as_deref(), Some("h2"));
    }

    #[test]
    fn dissect_dns_query_and_response_with_compressed_names() {
        // 1. DNS Query for api.example.com (A)
        let mut dns_query = Vec::new();
        dns_query.extend_from_slice(&0x1234u16.to_be_bytes()); // tx id
        dns_query.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query RD=1
        dns_query.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        dns_query.extend_from_slice(&0u16.to_be_bytes()); // ancount
        dns_query.extend_from_slice(&0u16.to_be_bytes()); // nscount
        dns_query.extend_from_slice(&0u16.to_be_bytes()); // arcount
        dns_query.extend_from_slice(&encode_dns_labels("api.example.com"));
        dns_query.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        dns_query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        let q_raw = build_eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 54000, 53, &dns_query);
        let q_frame = dissect_frame(LinkType::Ethernet, &q_raw, &[], &[]);
        assert_eq!(q_frame.app_protocol.as_deref(), Some("DNS"));
        let q_dns = q_frame.dns.expect("expected DNS query");
        assert!(!q_dns.is_response);
        assert_eq!(q_dns.transaction_id, 0x1234);
        assert_eq!(q_dns.query_name, "api.example.com");
        assert_eq!(q_dns.query_type, "A");
        assert_eq!(q_dns.rcode, None);
        assert!(q_dns.answers.is_empty());

        // 2. DNS Response with compressed names (0xC00C -> "api.example.com", 0xC010 -> "example.com")
        let mut dns_resp = Vec::new();
        dns_resp.extend_from_slice(&0x1234u16.to_be_bytes()); // tx id
        dns_resp.extend_from_slice(&0x8180u16.to_be_bytes()); // response, NOERROR
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        dns_resp.extend_from_slice(&3u16.to_be_bytes()); // ancount = 3
        dns_resp.extend_from_slice(&0u16.to_be_bytes()); // nscount
        dns_resp.extend_from_slice(&0u16.to_be_bytes()); // arcount
                                                         // offset 12: "\x03api\x07example\x03com\x00" (offset 16 is "example.com")
        dns_resp.extend_from_slice(&encode_dns_labels("api.example.com"));
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        // Answer 1: CNAME "api.example.com" -> "edge.example.com" (using pointer to offset 16 = 0xC010)
        dns_resp.extend_from_slice(&[0xc0, 0x0c]);
        dns_resp.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        dns_resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let cname_rdata = [4, b'e', b'd', b'g', b'e', 0xc0, 0x10];
        dns_resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        let cname_rdata_offset = dns_resp.len();
        dns_resp.extend_from_slice(&cname_rdata);

        // Answer 2: A record for "edge.example.com" (pointer to cname_rdata_offset) -> 93.184.216.34
        let ptr_to_cname = 0xC000u16 | (cname_rdata_offset as u16);
        dns_resp.extend_from_slice(&ptr_to_cname.to_be_bytes());
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        dns_resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        dns_resp.extend_from_slice(&60u32.to_be_bytes());
        dns_resp.extend_from_slice(&4u16.to_be_bytes());
        dns_resp.extend_from_slice(&[93, 184, 216, 34]);

        // Answer 3: AAAA record -> 2606:2800:220:1:248:1893:25c8:1946
        dns_resp.extend_from_slice(&ptr_to_cname.to_be_bytes());
        dns_resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
        dns_resp.extend_from_slice(&1u16.to_be_bytes());
        dns_resp.extend_from_slice(&60u32.to_be_bytes());
        dns_resp.extend_from_slice(&16u16.to_be_bytes());
        let v6 = Ipv6Addr::new(
            0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946,
        );
        dns_resp.extend_from_slice(&v6.octets());

        let r_raw = build_eth_ipv4_udp([8, 8, 8, 8], [10, 0, 0, 2], 53, 54000, &dns_resp);
        let r_frame = dissect_frame(LinkType::Ethernet, &r_raw, &[], &[]);
        assert_eq!(r_frame.app_protocol.as_deref(), Some("DNS"));
        let r_dns = r_frame.dns.expect("expected DNS response");
        assert!(r_dns.is_response);
        assert_eq!(r_dns.rcode, Some(0));
        assert_eq!(r_dns.query_name, "api.example.com");
        assert_eq!(
            r_dns.answers,
            vec![
                "edge.example.com".to_string(),
                "93.184.216.34".to_string(),
                "2606:2800:220:1:248:1893:25c8:1946".to_string()
            ]
        );

        // 3. RFC 1035 compressed pointer loop protection (self-loop and mutual 2-hop loop)
        let mut self_loop_dns = Vec::new();
        self_loop_dns.extend_from_slice(&0x8888u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&0x0100u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&1u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&0u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&0u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&0u16.to_be_bytes());
        self_loop_dns.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        let self_loop_raw =
            build_eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 54002, 53, &self_loop_dns);
        let self_loop_frame = dissect_frame(LinkType::Ethernet, &self_loop_raw, &[], &[]);
        assert_eq!(self_loop_frame.l4_protocol, "UDP");
        assert_eq!(self_loop_frame.dns, None);

        let mut loop_dns = Vec::new();
        loop_dns.extend_from_slice(&0x9999u16.to_be_bytes());
        loop_dns.extend_from_slice(&0x0100u16.to_be_bytes());
        loop_dns.extend_from_slice(&1u16.to_be_bytes());
        loop_dns.extend_from_slice(&0u16.to_be_bytes());
        loop_dns.extend_from_slice(&0u16.to_be_bytes());
        loop_dns.extend_from_slice(&0u16.to_be_bytes());
        loop_dns.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        let loop_raw = build_eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 54001, 53, &loop_dns);
        let loop_frame = dissect_frame(LinkType::Ethernet, &loop_raw, &[], &[]);
        assert_eq!(loop_frame.l4_protocol, "UDP");
        assert_eq!(loop_frame.dns, None);
    }

    #[test]
    fn dissect_npcap_loopback_dlt_null_and_arp_and_malformed_ihl_doff_never_panics() {
        // 1. DLT_NULL host-endian AF_INET = 2
        let ip4_udp = {
            let b = PacketBuilder::ipv4([127, 0, 0, 1], [127, 0, 0, 1], 64).udp(40000, 5353);
            let mut v = Vec::with_capacity(b.size(4));
            b.write(&mut v, b"ping").unwrap();
            v
        };
        let mut dlt_null_v4 = Vec::from(2u32.to_ne_bytes());
        dlt_null_v4.extend_from_slice(&ip4_udp);
        let f_v4 = dissect_frame(LinkType::Null, &dlt_null_v4, &[], &[]);
        assert_eq!(f_v4.direction, Direction::Loopback);
        assert_eq!(f_v4.l4_protocol, "UDP");
        assert_eq!(f_v4.src_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(f_v4.dst_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(f_v4.l4_end_offset, 4 + 20 + 8);

        // 2. DLT_NULL host-endian AF_INET6 across Windows(23)/OpenBSD(24)/Linux(10)/macOS(30)
        let ip6_tcp = {
            let b = PacketBuilder::ipv6(
                Ipv6Addr::LOCALHOST.octets(),
                Ipv6Addr::LOCALHOST.octets(),
                64,
            )
            .tcp(50000, 443, 1, 65535);
            let mut v = Vec::with_capacity(b.size(0));
            b.write(&mut v, &[]).unwrap();
            v
        };
        for af_v6 in [23u32, 24u32, 28u32, 10u32, 30u32] {
            let mut dlt_null_v6 = Vec::from(af_v6.to_ne_bytes());
            dlt_null_v6.extend_from_slice(&ip6_tcp);
            let f_v6 = dissect_frame(LinkType::Null, &dlt_null_v6, &[], &[]);
            assert_eq!(f_v6.direction, Direction::Loopback);
            assert_eq!(f_v6.l4_protocol, "TCP");
            assert_eq!(f_v6.src_ip.as_deref(), Some("::1"));
            assert_eq!(f_v6.l4_end_offset, 4 + 40 + 20);
        }

        // 3. DLT_RAW IPv4 and IPv6 (with IPv6 Hop-by-Hop extension header)
        let raw_non_loopback_v4 = {
            let b = PacketBuilder::ipv4([10, 0, 0, 1], [1, 1, 1, 1], 64).udp(40000, 5353);
            let mut v = Vec::with_capacity(b.size(4));
            b.write(&mut v, b"ping").unwrap();
            v
        };
        let f_raw_v4 = dissect_frame(LinkType::RawIp, &raw_non_loopback_v4, &[], &[]);
        assert_eq!(f_raw_v4.direction, Direction::Unknown);
        assert_eq!(f_raw_v4.l4_protocol, "UDP");
        assert_eq!(f_raw_v4.l4_end_offset, 20 + 8);
        assert_eq!(f_raw_v4.payload_offset, 28);
        assert!(f_raw_v4.payload_sha256.is_some());

        let ip6_ext_tcp = {
            let ext = etherparse::Ipv6RawExtHeader::new_raw(etherparse::IpNumber::TCP, &[0u8; 6])
                .unwrap();
            let tcp = etherparse::TcpHeader::new(443, 50000, 10, 65535);
            let payload = b"data";
            let ip6 = etherparse::Ipv6Header {
                traffic_class: 0,
                flow_label: etherparse::Ipv6FlowLabel::ZERO,
                payload_length: (ext.header_len() + tcp.header_len() + payload.len()) as u16,
                next_header: etherparse::IpNumber::IPV6_HEADER_HOP_BY_HOP,
                hop_limit: 64,
                source: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                destination: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            };
            let mut v = Vec::new();
            v.extend_from_slice(&ip6.to_bytes());
            v.extend_from_slice(&ext.to_bytes());
            tcp.write(&mut v).unwrap();
            v.extend_from_slice(payload);
            v
        };
        let f_raw_v6 = dissect_frame(LinkType::RawIp, &ip6_ext_tcp, &[], &[]);
        assert_eq!(f_raw_v6.l4_protocol, "TCP");
        assert_eq!(f_raw_v6.l4_end_offset, 40 + 8 + 20);
        assert_eq!(f_raw_v6.payload_offset, 40 + 8 + 20);

        // 4. ARP over Ethernet
        let arp_builder = PacketBuilder::ethernet2([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01], [0xff; 6])
            .arp(
                etherparse::ArpPacket::new(
                    etherparse::ArpHardwareId::ETHERNET,
                    etherparse::EtherType::IPV4,
                    etherparse::ArpOperation::REQUEST,
                    &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
                    &[192, 168, 1, 10],
                    &[0x00; 6],
                    &[192, 168, 1, 1],
                )
                .unwrap(),
            );
        let mut arp_raw = Vec::with_capacity(arp_builder.size());
        arp_builder.write(&mut arp_raw).unwrap();
        let f_arp = dissect_frame(LinkType::Ethernet, &arp_raw, &[], &[]);
        assert_eq!(f_arp.l4_protocol, "ARP");
        assert_eq!(f_arp.src_ip.as_deref(), Some("192.168.1.10"));
        assert_eq!(f_arp.dst_ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(f_arp.l4_end_offset, 42);

        // 5. Malformed IPv4 (ihl = 2) & TCP (doff = 1) clamping safely
        let mut bad_ihl = build_eth_ipv4_tcp([10, 0, 0, 2], [1, 1, 1, 1], 1234, 80, b"payload");
        bad_ihl[14] = 0x42; // version=4, ihl=2 (< 5)
        let f_bad_ihl = dissect_frame(LinkType::Ethernet, &bad_ihl, &[], &[]);
        assert!(f_bad_ihl.l4_end_offset <= bad_ihl.len());
        assert!(f_bad_ihl.payload_offset <= bad_ihl.len());

        let mut bad_doff = build_eth_ipv4_tcp([10, 0, 0, 2], [1, 1, 1, 1], 1234, 80, b"payload");
        bad_doff[14 + 20 + 12] = 0x10; // TCP data offset = 1 (< 5)
        let f_bad_doff = dissect_frame(LinkType::Ethernet, &bad_doff, &[], &[]);
        assert!(f_bad_doff.l4_end_offset <= bad_doff.len());
        assert!(f_bad_doff.payload_offset <= bad_doff.len());
        assert_eq!(f_bad_doff.l4_protocol, "TCP");

        // 6. Empty / truncated buffers never panic
        for tiny in [&[][..], &[0x45][..], &[2, 0][..]] {
            let f_tiny = dissect_frame(LinkType::Ethernet, tiny, &[], &[]);
            assert!(f_tiny.l4_end_offset <= tiny.len());
            let f_null_tiny = dissect_frame(LinkType::Null, tiny, &[], &[]);
            assert!(f_null_tiny.l4_end_offset <= tiny.len());
            let f_raw_tiny = dissect_frame(LinkType::RawIp, tiny, &[], &[]);
            assert!(f_raw_tiny.l4_end_offset <= tiny.len());
        }
    }

    #[test]
    fn padded_ethernet_tcp_syn_yields_no_payload_hash_and_excludes_l2_padding() {
        // 14B Ethernet + 20B IPv4 + 20B TCP SYN = 54 bytes, padded to 60 bytes on wire.
        let builder = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(50000, 443, 100, 65535)
        .syn();
        let mut syn_raw = Vec::with_capacity(60);
        builder.write(&mut syn_raw, &[]).unwrap();
        assert_eq!(syn_raw.len(), 54);
        syn_raw.resize(60, 0x00);

        let syn_frame = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);
        assert_eq!(syn_frame.l4_protocol, "TCP");
        assert_eq!(syn_frame.l4_end_offset, 54);
        assert_eq!(syn_frame.payload_offset, 54);
        assert_eq!(syn_frame.payload_sha256, None);

        // 14B Eth + 20B IPv4 + 8B UDP + 17B DNS query = 59 bytes, padded to 60 bytes on wire.
        // Verify L7 byte_range and payload_sha256 exclude the trailing Ethernet pad byte.
        let mut root_dns = Vec::new();
        root_dns.extend_from_slice(&0x4321u16.to_be_bytes());
        root_dns.extend_from_slice(&0x0100u16.to_be_bytes());
        root_dns.extend_from_slice(&1u16.to_be_bytes());
        root_dns.extend_from_slice(&0u16.to_be_bytes());
        root_dns.extend_from_slice(&0u16.to_be_bytes());
        root_dns.extend_from_slice(&0u16.to_be_bytes());
        root_dns.push(0); // root "."
        root_dns.extend_from_slice(&1u16.to_be_bytes());
        root_dns.extend_from_slice(&1u16.to_be_bytes());
        assert_eq!(root_dns.len(), 17);

        let mut padded_dns_raw =
            build_eth_ipv4_udp([10, 0, 0, 2], [8, 8, 8, 8], 54000, 53, &root_dns);
        assert_eq!(padded_dns_raw.len(), 59);
        padded_dns_raw.push(0x00); // 1 byte Ethernet trailing padding -> 60 bytes
        let dns_frame = dissect_frame(LinkType::Ethernet, &padded_dns_raw, &[], &[]);
        assert_eq!(dns_frame.app_protocol.as_deref(), Some("DNS"));
        assert_eq!(dns_frame.l4_end_offset, 42);
        let dns_layer = dns_frame
            .layers
            .layers
            .iter()
            .find(|l| l.layer_name == "DNS")
            .expect("expected DNS layer");
        assert_eq!(dns_layer.byte_range, Some((42, 59)));

        let mut expected_hasher = Sha256::new();
        expected_hasher.update(&root_dns);
        assert_eq!(
            dns_frame.payload_sha256.as_deref(),
            Some(hex::encode(expected_hasher.finalize()).as_str())
        );
    }

    #[test]
    fn truncated_large_tls13_client_hello_mid_extension_clamps_without_panicking() {
        let big_pq_extension = vec![0xab; 640];
        let sni_host = b"pq.example.org";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((sni_host.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let tls_payload = build_tls_client_hello_with_extensions(&[
            (0x0033, big_pq_extension),
            (0x0000, sni_ext),
        ]);
        assert!(tls_payload.len() > 600);
        let full_raw = build_eth_ipv4_tcp([10, 0, 0, 5], [1, 1, 1, 1], 55555, 443, &tls_payload);

        // Truncate inside the >600-byte extension and inside the trailing SNI extension
        for cut in [200usize, 500, 680, full_raw.len().saturating_sub(5)] {
            let truncated = &full_raw[..cut.min(full_raw.len())];
            let f = dissect_frame(LinkType::Ethernet, truncated, &[], &[]);
            assert!(f.l4_end_offset <= truncated.len());
            assert!(f.payload_offset <= truncated.len());
            assert_eq!(f.l4_protocol, "TCP");
        }
    }

    #[test]
    fn dissect_igmp_uses_header_len_and_pushes_igmp_layer() {
        // 12-byte IGMPv3 MembershipQueryWithSources header + 4-byte source IP = 16 bytes
        let igmp_v3_payload = [
            0x11u8, 0x32, 0x00, 0x00, 224, 0, 0, 1, 0x0a, 125, 0, 1, 10, 0, 0, 1,
        ];
        let builder = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01],
        )
        .ipv4([10, 0, 0, 1], [224, 0, 0, 1], 1);
        let mut raw = Vec::with_capacity(builder.size(igmp_v3_payload.len()));
        builder
            .write(&mut raw, etherparse::IpNumber::IGMP, &igmp_v3_payload)
            .unwrap();

        let frame = dissect_frame(LinkType::Ethernet, &raw, &[], &[]);
        assert_eq!(frame.l4_protocol, "IGMP");
        assert_eq!(frame.l4_end_offset, 14 + 20 + 12);
        assert!(frame.payload_sha256.is_some());
        let igmp_layer = frame
            .layers
            .layers
            .iter()
            .find(|l| l.layer_name == "IGMP")
            .expect("expected IGMP layer");
        assert_eq!(igmp_layer.byte_range, Some((34, 46)));
    }

    #[test]
    fn wire_payload_len_tracks_wire_length_padding_and_ipv4_tso_zero_total_len() {
        // 1. Padded 60-byte Ethernet TCP SYN yields wire_payload_len == Some(0)
        let syn_builder = PacketBuilder::ethernet2(
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x02],
        )
        .ipv4([10, 0, 0, 2], [1, 1, 1, 1], 64)
        .tcp(50000, 443, 100, 65535)
        .syn();
        let mut syn_raw = Vec::with_capacity(60);
        syn_builder.write(&mut syn_raw, &[]).unwrap();
        syn_raw.resize(60, 0x00);
        let syn_frame = dissect_frame(LinkType::Ethernet, &syn_raw, &[], &[]);
        assert_eq!(syn_frame.wire_payload_len, Some(0));

        // 2. Normal TCP HTTP packet yields exact payload length
        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let http_raw = build_eth_ipv4_tcp([10, 0, 0, 2], [1, 1, 1, 1], 50000, 80, payload);
        let http_frame = dissect_frame(LinkType::Ethernet, &http_raw, &[], &[]);
        assert_eq!(http_frame.wire_payload_len, Some(payload.len()));

        // 3. Windows TSO offload IPv4 frame with Total Length == 0 yields wire_payload_len == None
        let mut tso_raw = http_raw.clone();
        tso_raw[16] = 0;
        tso_raw[17] = 0;
        let tso_frame = dissect_frame(LinkType::Ethernet, &tso_raw, &[], &[]);
        assert_eq!(tso_frame.wire_payload_len, None);
        assert!(tso_frame.payload_sha256.is_some());
    }

    fn build_lldp_tlv(tlv_type: u8, value: &[u8]) -> Vec<u8> {
        let header = ((u16::from(tlv_type) & 0x7f) << 9) | (value.len() as u16 & 0x01ff);
        let mut out = Vec::with_capacity(2 + value.len());
        out.extend_from_slice(&header.to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    fn build_cdp_tlv(tlv_type: u16, value: &[u8]) -> Vec<u8> {
        let len = (4 + value.len()) as u16;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&tlv_type.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn dissect_lldp_and_cdp_frames_and_reject_truncated_malformed_tlvs() {
        // 1. Valid LLDP frame (EtherType 0x88cc)
        let mut lldpdu = Vec::new();
        lldpdu.extend_from_slice(&build_lldp_tlv(1, &[4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55])); // Chassis MAC
        lldpdu.extend_from_slice(&build_lldp_tlv(2, b"\x05Gi1/0/12")); // Port ID (interface name)
        lldpdu.extend_from_slice(&build_lldp_tlv(3, &120u16.to_be_bytes())); // TTL
        lldpdu.extend_from_slice(&build_lldp_tlv(5, b"edge-sw-01")); // System Name
        lldpdu.extend_from_slice(&build_lldp_tlv(7, &[0x00, 0x14, 0x00, 0x04])); // Cap: Bridge enabled
        // Management Address: addr_len=5 (AF=1 + IPv4 10.10.0.5), if_subtype=2, if_num=1, oid_len=0
        lldpdu.extend_from_slice(&build_lldp_tlv(8, &[5, 1, 10, 10, 0, 5, 2, 0, 0, 0, 1, 0]));
        // IEEE 802.1 OUI 00:80:c2 subtype 1 PVID = 42
        lldpdu.extend_from_slice(&build_lldp_tlv(127, &[0x00, 0x80, 0xc2, 0x01, 0x00, 42]));
        lldpdu.extend_from_slice(&build_lldp_tlv(0, &[])); // End of LLDPDU

        let mut lldp_raw = Vec::new();
        lldp_raw.extend_from_slice(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]); // LLDP multicast dst
        lldp_raw.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // Switch src MAC
        lldp_raw.extend_from_slice(&0x88ccu16.to_be_bytes());
        lldp_raw.extend_from_slice(&lldpdu);

        let lldp_frame = dissect_frame(LinkType::Ethernet, &lldp_raw, &[], &[]);
        assert_eq!(lldp_frame.l4_protocol, "LLDP");
        assert_eq!(lldp_frame.app_protocol.as_deref(), Some("LLDP"));
        let l2 = lldp_frame.l2_discovery.expect("expected ParsedL2Discovery for LLDP");
        assert_eq!(l2.chassis_id.as_deref(), Some("00:11:22:33:44:55"));
        assert_eq!(l2.port_id.as_deref(), Some("Gi1/0/12"));
        assert_eq!(l2.system_name.as_deref(), Some("edge-sw-01"));
        assert_eq!(l2.management_ip.as_deref(), Some("10.10.0.5"));
        assert_eq!(l2.native_vlan, Some(42));
        assert!(l2.capabilities.iter().any(|c| c == "Bridge"));
        assert!(lldp_frame.layers.layers.iter().any(|l| l.layer_name == "LLDP"));

        // 2. Valid CDP frame (802.3 length + LLC AA:AA:03 + SNAP 00:00:0c 20:00)
        let mut cdp_body = Vec::new();
        cdp_body.extend_from_slice(&[2, 180, 0x00, 0x00]); // version=2, ttl=180, checksum
        cdp_body.extend_from_slice(&build_cdp_tlv(0x0001, b"core-cisco-sw"));
        // Addresses TLV: count=1, proto_type=1, proto_len=1, proto=0xcc(IP), addr_len=4, addr=172.16.1.10
        cdp_body.extend_from_slice(&build_cdp_tlv(0x0002, &[0, 0, 0, 1, 1, 1, 0xcc, 0, 4, 172, 16, 1, 10]));
        cdp_body.extend_from_slice(&build_cdp_tlv(0x0003, b"GigabitEthernet0/1"));
        cdp_body.extend_from_slice(&build_cdp_tlv(0x0004, &0x0000_0008u32.to_be_bytes())); // Switch
        cdp_body.extend_from_slice(&build_cdp_tlv(0x0006, b"cisco WS-C2960X"));
        cdp_body.extend_from_slice(&build_cdp_tlv(0x000a, &99u16.to_be_bytes()));

        let llc_snap = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00];
        let dot3_len = (llc_snap.len() + cdp_body.len()) as u16;
        let mut cdp_raw = Vec::new();
        cdp_raw.extend_from_slice(&[0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc]); // CDP multicast dst
        cdp_raw.extend_from_slice(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]); // Src MAC
        cdp_raw.extend_from_slice(&dot3_len.to_be_bytes());
        cdp_raw.extend_from_slice(&llc_snap);
        cdp_raw.extend_from_slice(&cdp_body);

        let cdp_frame = dissect_frame(LinkType::Ethernet, &cdp_raw, &[], &[]);
        assert_eq!(cdp_frame.l4_protocol, "CDP");
        let cdp_l2 = cdp_frame.l2_discovery.expect("expected ParsedL2Discovery for CDP");
        assert_eq!(cdp_l2.system_name.as_deref(), Some("core-cisco-sw"));
        assert_eq!(cdp_l2.port_id.as_deref(), Some("GigabitEthernet0/1"));
        assert_eq!(cdp_l2.management_ip.as_deref(), Some("172.16.1.10"));
        assert_eq!(cdp_l2.native_vlan, Some(99));
        assert!(cdp_frame.layers.layers.iter().any(|l| l.layer_name == "CDP"));

        // 3. Review Focus: malformed 0-length looping non-End LLDP TLV & short CDP TLV (<4) never panic/loop
        let mut bad_lldp = lldp_raw[..14].to_vec();
        bad_lldp.extend_from_slice(&[0x02, 0x00, 0x04, 0x00, 0x02, 0x00]); // type=1 len=0 repeating
        let bad_lldp_res = dissect_frame(LinkType::Ethernet, &bad_lldp, &[], &[]);
        assert_eq!(bad_lldp_res.l4_protocol, "LLDP");

        let mut bad_cdp = cdp_raw[..26].to_vec();
        bad_cdp.extend_from_slice(&[0x00, 0x01, 0x00, 0x02]); // len=2 (< 4!) invalid TLV
        let bad_cdp_res = dissect_frame(LinkType::Ethernet, &bad_cdp, &[], &[]);
        assert_eq!(bad_cdp_res.l4_protocol, "CDP");
    }
}
