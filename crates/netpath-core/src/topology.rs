//! Multi-layer topology graph synthesizer combining Physical, Network, and Service evidence.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::catalogs::lookup_oui_vendor;
use crate::enrichment::is_public_routable;
use crate::model::{
    AdapterInfo, ArpConflict, Confidence, Device, DeviceType, FlowRecord, GeoRecord,
    LanDiscoverySnapshot, LinkRecord, LinkStatus, RouteTrace, TopologyGraph, TopologyLayer,
};

const MAX_SERVICE_EDGES: usize = 24;

/// Borrowed observed state used to synthesize a layered [`TopologyGraph`].
#[derive(Debug, Clone)]
pub struct TopologyBuildInput<'a> {
    pub adapters: &'a [AdapterInfo],
    pub lan: Option<&'a LanDiscoverySnapshot>,
    pub traces: &'a [RouteTrace],
    pub flows: &'a [FlowRecord],
    pub geo_by_ip: &'a HashMap<String, GeoRecord>,
    pub arp_conflicts: &'a [ArpConflict],
    pub hostname: Option<&'a str>,
}

/// Builds a multi-layer [`TopologyGraph`] from adapters, LAN discovery, active route traces, and flows.
pub fn build_topology_graph(input: &TopologyBuildInput<'_>) -> TopologyGraph {
    let now = now_ns();
    let mut devices: HashMap<String, Device> = HashMap::new();
    let mut device_order: Vec<String> = Vec::new();
    let mut links: HashMap<String, LinkRecord> = HashMap::new();
    let mut link_order: Vec<String> = Vec::new();

    let host_ips: Vec<String> = input
        .adapters
        .iter()
        .filter(|a| !a.is_loopback)
        .flat_map(|a| a.ip_addresses.iter().cloned())
        .collect();
    let local_ip_set: HashSet<String> = input
        .adapters
        .iter()
        .flat_map(|a| a.ip_addresses.iter().cloned())
        .collect();

    let host_id = "host:local".to_string();
    upsert_device(&mut devices, &mut device_order, host_id.clone(), || Device {
        device_id: host_id.clone(),
        device_type: DeviceType::LocalHost,
        name: Some(
            input
                .hostname
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Local Windows Endpoint")
                .to_string(),
        ),
        vendor: None,
        model: None,
        mac_addresses: Vec::new(),
        ips: host_ips.clone(),
        rdns_hostname: None,
        asn: None,
        as_org: None,
        country: None,
        discovery_method: "local_host".to_string(),
        confidence: Confidence::Exact,
        first_seen_ns: now,
        last_seen_ns: now,
        missing_notes: Vec::new(),
        ..Default::default()
    });

    let mut adapter_by_alias: HashMap<String, String> = HashMap::new();
    for adapter in input.adapters {
        let adapter_id = format!("adapter:{}", adapter.id);
        adapter_by_alias.insert(adapter.name.to_ascii_lowercase(), adapter_id.clone());
        let vendor = adapter.mac_address.as_deref().and_then(lookup_oui_vendor);
        upsert_device(
            &mut devices,
            &mut device_order,
            adapter_id.clone(),
            || Device {
                device_id: adapter_id.clone(),
                device_type: DeviceType::Adapter,
                name: Some(adapter.name.clone()),
                vendor,
                model: adapter.description.clone(),
                mac_addresses: adapter.mac_address.clone().into_iter().collect(),
                ips: adapter.ip_addresses.clone(),
                rdns_hostname: None,
                asn: None,
                as_org: None,
                country: None,
                discovery_method: "iphelper_adapter".to_string(),
                confidence: Confidence::Exact,
                first_seen_ns: now,
                last_seen_ns: now,
                missing_notes: Vec::new(),
                ..Default::default()
            },
        );

        let link_id = format!("phys:{host_id}->{adapter_id}");
        upsert_link(
            &mut links,
            &mut link_order,
            LinkRecord {
                link_id,
                layer: TopologyLayer::Physical,
                src_device_id: host_id.clone(),
                dst_device_id: adapter_id,
                medium: Some(format!("{:?}", adapter.link_type)),
                status: if adapter.is_up {
                    LinkStatus::Up
                } else {
                    LinkStatus::Down
                },
                rtt_ms: None,
                estimated: false,
                cable_name: None,
                confidence: Confidence::Exact,
                source: "iphelper_adapter".to_string(),
                ..Default::default()
            },
        );
    }

    let conflict_ips: HashSet<&str> = input
        .arp_conflicts
        .iter()
        .map(|c| c.ip_address.as_str())
        .collect();

    if let Some(lan) = input.lan {
        for neighbor in &lan.neighbors {
            if neighbor.state.eq_ignore_ascii_case("Incomplete") {
                continue;
            }
            let dev_id = format!("ip:{}", neighbor.ip_address);
            let dev = upsert_device(&mut devices, &mut device_order, dev_id.clone(), || {
                empty_ip_device(&dev_id, &neighbor.ip_address, now, "iphelper_arp")
            });
            let role = if neighbor.is_router {
                DeviceType::Gateway
            } else {
                DeviceType::LanNeighbor
            };
            dev.device_type = merge_device_role(dev.device_type, role);
            if let Some(mac) = &neighbor.mac_address {
                push_unique(&mut dev.mac_addresses, mac.clone());
            }
            if dev.vendor.is_none() {
                dev.vendor = neighbor.vendor.clone();
            }
            if dev.name.is_none() {
                dev.name = neighbor.vendor.clone();
            }
            dev.confidence = merge_confidence(dev.confidence, Confidence::Verified);
            dev.last_seen_ns = dev.last_seen_ns.max(neighbor.observed_at_ns);
            if conflict_ips.contains(neighbor.ip_address.as_str()) {
                push_unique(
                    &mut dev.missing_notes,
                    "ARP/NDP MAC change detected across LAN discovery polls".to_string(),
                );
            }
            apply_geo_to_device(dev, input.geo_by_ip.get(&neighbor.ip_address));

            let src_id = adapter_by_alias
                .get(&neighbor.interface_alias.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| host_id.clone());
            upsert_link(
                &mut links,
                &mut link_order,
                LinkRecord {
                    link_id: format!("phys:{src_id}->{dev_id}"),
                    layer: TopologyLayer::Physical,
                    src_device_id: src_id,
                    dst_device_id: dev_id,
                    medium: Some(format!("ARP/NDP ({})", neighbor.state)),
                    status: if neighbor.state.eq_ignore_ascii_case("Unreachable") {
                        LinkStatus::Down
                    } else {
                        LinkStatus::Up
                    },
                    rtt_ms: None,
                    estimated: false,
                    cable_name: None,
                    confidence: Confidence::Verified,
                    source: lan.source.clone(),
                    ..Default::default()
                },
            );
        }

        for gw in &lan.gateways {
            let Some(next_hop) = gw.next_hop.as_deref() else {
                continue;
            };
            let dev_id = format!("ip:{next_hop}");
            let dev = upsert_device(&mut devices, &mut device_order, dev_id.clone(), || {
                empty_ip_device(&dev_id, next_hop, now, "iphelper_route")
            });
            dev.device_type = merge_device_role(dev.device_type, DeviceType::Gateway);
            dev.confidence = merge_confidence(dev.confidence, Confidence::Exact);
            dev.last_seen_ns = dev.last_seen_ns.max(gw.observed_at_ns);
            apply_geo_to_device(dev, input.geo_by_ip.get(next_hop));

            let src_id = adapter_by_alias
                .get(&gw.interface_alias.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| host_id.clone());
            upsert_link(
                &mut links,
                &mut link_order,
                LinkRecord {
                    link_id: format!("net:route:{src_id}->{dev_id}"),
                    layer: TopologyLayer::Network,
                    src_device_id: src_id,
                    dst_device_id: dev_id,
                    medium: Some(format!("Route {}", gw.destination_prefix)),
                    status: LinkStatus::Up,
                    rtt_ms: None,
                    estimated: false,
                    cable_name: None,
                    confidence: Confidence::Exact,
                    source: "iphelper_route".to_string(),
                    ..Default::default()
                },
            );
        }
    }

    for trace in input.traces {
        let mut prev_id = host_id.clone();
        for hop in &trace.hops {
            let curr_id = if hop.is_unknown_hop || hop.hop_ip.is_none() {
                let uid = format!("unknown_hop:{}:ttl:{}", trace.trace_id, hop.ttl);
                upsert_device(&mut devices, &mut device_order, uid.clone(), || Device {
                    device_id: uid.clone(),
                    device_type: DeviceType::Unknown,
                    name: Some(format!("Unknown Hop (TTL {})", hop.ttl)),
                    vendor: None,
                    model: None,
                    mac_addresses: Vec::new(),
                    ips: Vec::new(),
                    rdns_hostname: None,
                    asn: None,
                    as_org: None,
                    country: None,
                    discovery_method: "icmp_timeout".to_string(),
                    confidence: Confidence::Unknown,
                    first_seen_ns: trace.started_at_ns,
                    last_seen_ns: trace.ended_at_ns,
                    missing_notes: vec![format!(
                        "No ICMP Time Exceeded reply received at TTL {}",
                        hop.ttl
                    )],
                    ..Default::default()
                });
                uid
            } else {
                let hop_ip = hop.hop_ip.as_deref().unwrap_or_default();
                let dev_id = format!("ip:{hop_ip}");
                let is_target = hop_ip == trace.target_ip;
                let geo_opt = hop
                    .geo
                    .as_ref()
                    .or_else(|| input.geo_by_ip.get(hop_ip));
                let inferred_role = infer_hop_role(hop_ip, is_target, geo_opt);

                let dev = upsert_device(&mut devices, &mut device_order, dev_id.clone(), || {
                    empty_ip_device(&dev_id, hop_ip, trace.started_at_ns, &trace.source)
                });
                dev.device_type = merge_device_role(dev.device_type, inferred_role);
                if dev.rdns_hostname.is_none() {
                    dev.rdns_hostname = hop.rdns_hostname.clone();
                }
                if dev.name.is_none() {
                    dev.name = hop
                        .rdns_hostname
                        .clone()
                        .or_else(|| is_target.then(|| trace.target_host.clone()).flatten())
                        .or_else(|| geo_opt.and_then(|g| g.cdn_provider.clone()))
                        .or_else(|| geo_opt.and_then(|g| g.ixp_name.clone()));
                }
                if dev.asn.is_none() {
                    dev.asn = hop.asn;
                }
                if dev.as_org.is_none() {
                    dev.as_org = hop.as_org.clone();
                }
                dev.confidence = merge_confidence(dev.confidence, hop.confidence);
                dev.last_seen_ns = dev.last_seen_ns.max(trace.ended_at_ns);
                apply_geo_to_device(dev, geo_opt);
                dev_id
            };

            if prev_id != curr_id {
                upsert_link(
                    &mut links,
                    &mut link_order,
                    LinkRecord {
                        link_id: format!("net:trace:{prev_id}->{curr_id}"),
                        layer: TopologyLayer::Network,
                        src_device_id: prev_id.clone(),
                        dst_device_id: curr_id.clone(),
                        medium: Some(format!("ICMP TTL {}", hop.ttl)),
                        status: if hop.is_unknown_hop {
                            LinkStatus::Unknown
                        } else {
                            LinkStatus::Up
                        },
                        rtt_ms: hop.rtt_avg_ms,
                        estimated: hop.is_unknown_hop || hop.estimated_cable.is_some(),
                        cable_name: hop.estimated_cable.clone(),
                        confidence: hop.confidence,
                        source: trace.source.clone(),
                        ..Default::default()
                    },
                );
            }
            prev_id = curr_id;
        }
    }

    // Service layer: top distinct flow endpoints (destination IP + process/SNI metadata).
    let mut service_flows: Vec<&FlowRecord> = input
        .flows
        .iter()
        .filter(|f| !f.dst_ip.trim().is_empty() && !local_ip_set.contains(&f.dst_ip))
        .collect();
    service_flows.sort_by(|a, b| {
        let a_bytes = a.bytes_tx.saturating_add(a.bytes_rx);
        let b_bytes = b.bytes_tx.saturating_add(b.bytes_rx);
        b_bytes.cmp(&a_bytes)
    });

    let mut seen_service_keys: HashSet<(String, u16, Option<String>, Option<String>)> =
        HashSet::new();
    for flow in service_flows {
        let key = (
            flow.dst_ip.clone(),
            flow.dst_port,
            flow.process_name.clone(),
            flow.tls_sni.clone(),
        );
        if !seen_service_keys.insert(key) {
            continue;
        }
        if seen_service_keys.len() > MAX_SERVICE_EDGES {
            break;
        }

        let dev_id = format!("ip:{}", flow.dst_ip);
        let geo_opt = input.geo_by_ip.get(&flow.dst_ip);
        let role = infer_hop_role(&flow.dst_ip, true, geo_opt);
        let dev = upsert_device(&mut devices, &mut device_order, dev_id.clone(), || {
            empty_ip_device(&dev_id, &flow.dst_ip, flow.start_ns, "flow_correlator")
        });
        dev.device_type = merge_device_role(dev.device_type, role);
        if dev.name.is_none() {
            dev.name = flow.tls_sni.clone();
        }
        dev.last_seen_ns = dev.last_seen_ns.max(flow.end_ns);
        apply_geo_to_device(dev, geo_opt);

        let proc_label = flow.process_name.as_deref().unwrap_or("unattributed");
        let sni_label = flow.tls_sni.as_deref().unwrap_or(&flow.dst_ip);
        let medium = format!(
            "{} :{} · {} · {}",
            flow.protocol, flow.dst_port, proc_label, sni_label
        );
        let link_id = format!(
            "svc:{host_id}->{dev_id}:{}:{}:{}",
            flow.dst_port,
            proc_label,
            flow.tls_sni.as_deref().unwrap_or("")
        );
        upsert_link(
            &mut links,
            &mut link_order,
            LinkRecord {
                link_id,
                layer: TopologyLayer::Service,
                src_device_id: host_id.clone(),
                dst_device_id: dev_id,
                medium: Some(medium),
                status: LinkStatus::Up,
                rtt_ms: flow.handshake_rtt_ms,
                estimated: false,
                cable_name: None,
                confidence: flow.attribution_confidence,
                source: flow
                    .attribution_source
                    .clone()
                    .unwrap_or_else(|| "flow_correlator".to_string()),
                ..Default::default()
            },
        );
    }

    let ordered_devices = device_order
        .into_iter()
        .filter_map(|id| devices.remove(&id))
        .collect();
    let ordered_links = link_order
        .into_iter()
        .filter_map(|id| links.remove(&id))
        .collect();

    TopologyGraph {
        generated_at_ns: now,
        devices: ordered_devices,
        links: ordered_links,
        arp_conflicts: input.arp_conflicts.to_vec(),
        active_traces: input.traces.to_vec(),
    }
}

fn upsert_device<'a, F>(
    devices: &'a mut HashMap<String, Device>,
    order: &mut Vec<String>,
    id: String,
    init: F,
) -> &'a mut Device
where
    F: FnOnce() -> Device,
{
    if !devices.contains_key(&id) {
        order.push(id.clone());
        devices.insert(id.clone(), init());
    }
    devices.get_mut(&id).expect("device inserted")
}

fn upsert_link(links: &mut HashMap<String, LinkRecord>, order: &mut Vec<String>, link: LinkRecord) {
    let id = link.link_id.clone();
    if !links.contains_key(&id) {
        order.push(id.clone());
    }
    links.insert(id, link);
}

fn empty_ip_device(device_id: &str, ip: &str, ts_ns: i64, method: &str) -> Device {
    Device {
        device_id: device_id.to_string(),
        device_type: DeviceType::Unknown,
        name: None,
        vendor: None,
        model: None,
        mac_addresses: Vec::new(),
        ips: vec![ip.to_string()],
        rdns_hostname: None,
        asn: None,
        as_org: None,
        country: None,
        discovery_method: method.to_string(),
        confidence: Confidence::Estimated,
        first_seen_ns: ts_ns,
        last_seen_ns: ts_ns,
        missing_notes: Vec::new(),
        ..Default::default()
    }
}

fn apply_geo_to_device(dev: &mut Device, geo: Option<&GeoRecord>) {
    let Some(geo) = geo else {
        return;
    };
    if dev.asn.is_none() {
        dev.asn = geo.asn;
    }
    if dev.as_org.is_none() {
        dev.as_org = geo.as_org.clone();
    }
    if dev.country.is_none() {
        dev.country = geo.country.clone();
    }
    if dev.name.is_none() {
        dev.name = geo
            .cdn_provider
            .clone()
            .or_else(|| geo.ixp_name.clone())
            .or_else(|| geo.as_org.clone());
    }
}

fn infer_hop_role(ip_str: &str, is_target: bool, geo: Option<&GeoRecord>) -> DeviceType {
    if let Some(g) = geo {
        if g.ixp_name.is_some() {
            return DeviceType::InternetExchange;
        }
        if g.cdn_provider.is_some() || g.is_anycast_or_cdn {
            return DeviceType::CdnEdge;
        }
    }
    if let Ok(ip) = ip_str.parse::<IpAddr>() {
        if !is_public_routable(ip) {
            return DeviceType::Router;
        }
    }
    if is_target {
        DeviceType::CloudServer
    } else {
        DeviceType::TransitHop
    }
}

fn role_priority(role: DeviceType) -> u8 {
    match role {
        DeviceType::LocalHost => 12,
        DeviceType::Adapter => 11,
        DeviceType::Switch => 10,
        DeviceType::AccessPoint => 9,
        DeviceType::Firewall => 8,
        DeviceType::Gateway => 7,
        DeviceType::InternetExchange => 6,
        DeviceType::CdnEdge => 5,
        DeviceType::Router => 4,
        DeviceType::LanNeighbor => 3,
        DeviceType::CloudServer => 2,
        DeviceType::TransitHop => 1,
        DeviceType::Unknown => 0,
    }
}

fn merge_device_role(current: DeviceType, candidate: DeviceType) -> DeviceType {
    if role_priority(candidate) > role_priority(current) {
        candidate
    } else {
        current
    }
}

fn confidence_rank(c: Confidence) -> u8 {
    match c {
        Confidence::Exact => 4,
        Confidence::Verified => 3,
        Confidence::Estimated => 2,
        Confidence::Unknown => 1,
    }
}

fn merge_confidence(a: Confidence, b: Confidence) -> Confidence {
    if confidence_rank(b) > confidence_rank(a) {
        b
    } else {
        a
    }
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|existing| existing == &value) {
        list.push(value);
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
    use crate::model::{
        Confidence, GatewayRoute, LanNeighbor, LinkType, ProbeProtocol, RouteHop, TopologyLayer,
    };

    #[test]
    fn topology_builder_merges_physical_network_unknown_hop_and_service_layers() {
        let adapters = vec![AdapterInfo {
            id: r"\Device\NPF_{ETH0}".to_string(),
            name: "Wi-Fi".to_string(),
            description: Some("Intel Wi-Fi".to_string()),
            link_type: LinkType::Ethernet,
            raw_link_type: 1,
            supported: true,
            is_loopback: false,
            is_up: true,
            mac_address: Some("00:15:5d:01:02:03".to_string()),
            ip_addresses: vec!["192.168.1.50".to_string()],
        }];

        let lan = LanDiscoverySnapshot {
            observed_at_ns: 100,
            gateways: vec![GatewayRoute {
                interface_luid: 1,
                interface_alias: "Wi-Fi".to_string(),
                destination_prefix: "0.0.0.0/0".to_string(),
                next_hop: Some("192.168.1.1".to_string()),
                metric: 25,
                is_default: true,
                observed_at_ns: 100,
            }],
            neighbors: vec![LanNeighbor {
                interface_luid: 1,
                interface_alias: "Wi-Fi".to_string(),
                ip_address: "192.168.1.1".to_string(),
                mac_address: Some("aa:bb:cc:dd:ee:ff".to_string()),
                vendor: Some("RouterCo".to_string()),
                state: "Reachable".to_string(),
                is_router: true,
                observed_at_ns: 100,
            }],
            arp_conflicts: Vec::new(),
            source: "iphelper".to_string(),
        };

        let mut unknown = RouteHop::unknown_hop("t-1", 2);
        unknown.probes_sent = 3;

        let cdn_geo = GeoRecord {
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
            observed_at_ns: 100,
        };

        let traces = vec![RouteTrace {
            trace_id: "t-1".to_string(),
            session_id: None,
            flow_id: None,
            target_ip: "1.1.1.1".to_string(),
            target_host: Some("one.one.one.one".to_string()),
            probe_protocol: ProbeProtocol::Icmp,
            tcp_reachable: Some(true),
            tcp_probe_port: Some(443),
            tcp_connect_ms: Some(9.2),
            max_hops: 30,
            reached_target: true,
            asymmetric_divergence: false,
            divergence_note: None,
            started_at_ns: 100,
            ended_at_ns: 200,
            source: "windows_icmp".to_string(),
            hops: vec![
                RouteHop {
                    hop_id: "h-1".to_string(),
                    trace_id: "t-1".to_string(),
                    ttl: 1,
                    hop_ip: Some("192.168.1.1".to_string()),
                    rdns_hostname: None,
                    rtt_min_ms: Some(1.0),
                    rtt_avg_ms: Some(1.2),
                    rtt_max_ms: Some(1.4),
                    probes_sent: 3,
                    probes_received: 3,
                    is_unknown_hop: false,
                    asn: None,
                    as_org: None,
                    geo: None,
                    estimated_cable: None,
                    ixp_name: None,
                    confidence: Confidence::Verified,
                },
                unknown,
                RouteHop {
                    hop_id: "h-3".to_string(),
                    trace_id: "t-1".to_string(),
                    ttl: 3,
                    hop_ip: Some("1.1.1.1".to_string()),
                    rdns_hostname: Some("one.one.one.one".to_string()),
                    rtt_min_ms: Some(8.0),
                    rtt_avg_ms: Some(8.5),
                    rtt_max_ms: Some(9.0),
                    probes_sent: 3,
                    probes_received: 3,
                    is_unknown_hop: false,
                    asn: Some(13335),
                    as_org: Some("Cloudflare".to_string()),
                    geo: Some(cdn_geo.clone()),
                    estimated_cable: None,
                    ixp_name: None,
                    confidence: Confidence::Verified,
                },
            ],
        }];

        let flows = vec![FlowRecord {
            flow_id: "f-1".to_string(),
            session_id: "s-1".to_string(),
            interface_name: "Wi-Fi".to_string(),
            protocol: "TCP".to_string(),
            src_ip: "192.168.1.50".to_string(),
            dst_ip: "1.1.1.1".to_string(),
            src_port: 55000,
            dst_port: 443,
            start_ns: 100,
            end_ns: 200,
            bytes_tx: 500,
            bytes_rx: 2500,
            packet_count: 10,
            retransmits: 0,
            handshake_rtt_ms: Some(9.2),
            tcp_state: Some("ESTABLISHED".to_string()),
            process_id: Some(1234),
            process_name: Some("curl.exe".to_string()),
            attribution_source: Some("iphelper".to_string()),
            attribution_confidence: Confidence::Exact,
            dns_event_id: None,
            dns_confidence: None,
            tls_sni: Some("one.one.one.one".to_string()),
        }];

        let mut geo_by_ip = HashMap::new();
        geo_by_ip.insert("1.1.1.1".to_string(), cdn_geo);

        let graph = build_topology_graph(&TopologyBuildInput {
            adapters: &adapters,
            lan: Some(&lan),
            traces: &traces,
            flows: &flows,
            geo_by_ip: &geo_by_ip,
            arp_conflicts: &[],
            hostname: Some("WORKSTATION"),
        });

        assert!(graph
            .devices
            .iter()
            .any(|d| d.device_type == crate::model::DeviceType::LocalHost));
        assert!(graph
            .devices
            .iter()
            .any(|d| d.device_type == crate::model::DeviceType::Adapter));
        // Gateway must be merged into a single node even though seen in LAN + Trace.
        let gateways: Vec<_> = graph
            .devices
            .iter()
            .filter(|d| d.ips.contains(&"192.168.1.1".to_string()))
            .collect();
        assert_eq!(gateways.len(), 1);
        assert_eq!(gateways[0].device_type, crate::model::DeviceType::Gateway);
        assert!(graph
            .devices
            .iter()
            .any(|d| d.device_type == crate::model::DeviceType::Unknown
                && d.confidence == Confidence::Unknown));
        assert!(graph
            .devices
            .iter()
            .any(|d| d.device_type == crate::model::DeviceType::CdnEdge));
        assert!(graph
            .links
            .iter()
            .any(|l| l.layer == TopologyLayer::Physical));
        assert!(graph
            .links
            .iter()
            .any(|l| l.layer == TopologyLayer::Network));
        assert!(graph
            .links
            .iter()
            .any(|l| l.layer == TopologyLayer::Service));
    }
}
