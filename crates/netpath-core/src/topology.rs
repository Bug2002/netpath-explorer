//! Multi-layer topology graph synthesizer combining Physical, Network, and Service evidence.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::catalogs::lookup_oui_vendor;
use crate::enrichment::is_public_routable;
use crate::model::{
    normalize_mac_address, AdapterInfo, ArpConflict, Confidence, Device, DeviceInterface,
    DeviceType, FlowRecord, GeoRecord, InventoryAsset, L2DiscoveryEvent, LanDiscoverySnapshot,
    LinkRecord, LinkStatus, RouteTrace, TopologyGraph, TopologyLayer,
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
    pub l2_discoveries: &'a [L2DiscoveryEvent],
    pub snmp_devices: &'a [Device],
    pub device_interfaces: &'a [DeviceInterface],
    pub inventory_assets: &'a [InventoryAsset],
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

    // Reconcile SNMP-polled managed devices (switches, routers, APs, firewalls).
    for sdev in input.snmp_devices {
        let dev_id = find_matching_device_id(&devices, &device_order, &sdev.ips, &sdev.mac_addresses, sdev.name.as_deref())
            .unwrap_or_else(|| {
                if let Some(ip) = sdev.ips.first() {
                    format!("ip:{ip}")
                } else {
                    sdev.device_id.clone()
                }
            });
        let dev = upsert_device(&mut devices, &mut device_order, dev_id.clone(), || {
            let mut created = sdev.clone();
            created.device_id = dev_id.clone();
            created
        });
        dev.device_type = merge_device_role(dev.device_type, sdev.device_type);
        if dev.name.is_none() {
            dev.name = sdev.name.clone();
        }
        if dev.firmware.is_none() {
            dev.firmware = sdev.firmware.clone();
        }
        if dev.uptime_seconds.is_none() {
            dev.uptime_seconds = sdev.uptime_seconds;
        }
        for mac in &sdev.mac_addresses {
            push_unique(&mut dev.mac_addresses, mac.clone());
        }
        for ip in &sdev.ips {
            push_unique(&mut dev.ips, ip.clone());
        }
        dev.confidence = merge_confidence(dev.confidence, sdev.confidence);
        dev.last_seen_ns = dev.last_seen_ns.max(sdev.last_seen_ns);
    }

    // Reconcile passive LLDP/CDP link-layer neighbor discoveries & physical switch port links.
    for l2 in input.l2_discoveries {
        let candidate_macs: Vec<String> = [Some(l2.src_mac.as_str()), l2.chassis_id.as_deref()]
            .into_iter()
            .flatten()
            .filter_map(normalize_mac_address)
            .collect();
        let candidate_ips: Vec<String> = l2.management_ip.clone().into_iter().collect();

        let dst_id = find_matching_device_id(
            &devices,
            &device_order,
            &candidate_ips,
            &candidate_macs,
            l2.system_name.as_deref(),
        )
        .unwrap_or_else(|| {
            if let Some(ip) = &l2.management_ip {
                format!("ip:{ip}")
            } else if let Some(mac) = candidate_macs.first() {
                format!("l2:{mac}")
            } else {
                format!("l2:{}", l2.event_id)
            }
        });

        let inferred_role = infer_l2_role(&l2.capabilities);
        let dev = upsert_device(&mut devices, &mut device_order, dst_id.clone(), || Device {
            device_id: dst_id.clone(),
            device_type: inferred_role,
            name: l2.system_name.clone(),
            firmware: l2.system_description.clone(),
            mac_addresses: candidate_macs.clone(),
            ips: candidate_ips.clone(),
            discovery_method: format!("{:?}", l2.protocol).to_ascii_lowercase(),
            confidence: l2.confidence,
            first_seen_ns: l2.observed_at_ns,
            last_seen_ns: l2.observed_at_ns,
            ..Default::default()
        });
        dev.device_type = merge_device_role(dev.device_type, inferred_role);
        if dev.name.is_none() {
            dev.name = l2.system_name.clone();
        }
        if dev.firmware.is_none() {
            dev.firmware = l2.system_description.clone();
        }
        for mac in &candidate_macs {
            push_unique(&mut dev.mac_addresses, mac.clone());
        }
        for ip in &candidate_ips {
            push_unique(&mut dev.ips, ip.clone());
        }
        dev.confidence = merge_confidence(dev.confidence, l2.confidence);
        dev.last_seen_ns = dev.last_seen_ns.max(l2.observed_at_ns);

        // Look up speed / VLAN from SNMP interface table when available for dst_port.
        let matched_iface = l2.port_id.as_deref().and_then(|port_name| {
            input.device_interfaces.iter().find(|iface| {
                (iface.device_id == dst_id
                    || candidate_macs.iter().any(|m| iface.mac_address.as_deref() == Some(m.as_str())))
                    && (iface.name.eq_ignore_ascii_case(port_name)
                        || iface
                            .description
                            .as_deref()
                            .is_some_and(|d| d.eq_ignore_ascii_case(port_name)))
            })
        });

        let src_id = adapter_by_alias
            .get(&l2.interface_name.to_ascii_lowercase())
            .cloned()
            .or_else(|| {
                find_matching_device_id(
                    &devices,
                    &device_order,
                    std::slice::from_ref(&l2.interface_name),
                    &[],
                    Some(&l2.interface_name),
                )
            })
            .unwrap_or_else(|| host_id.clone());

        if src_id != dst_id {
            upsert_link(
                &mut links,
                &mut link_order,
                LinkRecord {
                    link_id: format!("phys:l2:{src_id}->{dst_id}:{}", l2.port_id.as_deref().unwrap_or("")),
                    layer: TopologyLayer::Physical,
                    src_device_id: src_id,
                    dst_device_id: dst_id,
                    src_port: Some(l2.interface_name.clone()),
                    dst_port: l2.port_id.clone(),
                    vlan_id: l2.native_vlan.or_else(|| matched_iface.and_then(|i| i.vlan_id)),
                    speed_bps: matched_iface.and_then(|i| i.speed_bps),
                    medium: Some(format!("{:?}", l2.protocol).to_ascii_uppercase()),
                    status: LinkStatus::Up,
                    rtt_ms: None,
                    estimated: false,
                    cable_name: None,
                    confidence: l2.confidence,
                    source: format!("{:?}", l2.protocol).to_ascii_lowercase(),
                },
            );
        }
    }

    // Reconcile local CMDB / asset inventory records cleanly without inventing wire links.
    for asset in input.inventory_assets {
        let asset_ips: Vec<String> = asset.ip_address.clone().into_iter().collect();
        let asset_macs: Vec<String> = asset.mac_address.clone().into_iter().collect();
        if let Some(existing_id) = find_matching_device_id(
            &devices,
            &device_order,
            &asset_ips,
            &asset_macs,
            asset.hostname.as_deref(),
        ) {
            if let Some(dev) = devices.get_mut(&existing_id) {
                if let Some(role) = asset.device_type {
                    dev.device_type = merge_device_role(dev.device_type, role);
                }
                if dev.name.is_none() {
                    dev.name = asset.hostname.clone();
                }
                if dev.vendor.is_none() {
                    dev.vendor = asset.vendor.clone();
                }
                if dev.model.is_none() {
                    dev.model = asset.model.clone();
                }
                if dev.serial_number.is_none() {
                    dev.serial_number = asset.serial_number.clone();
                }
                if dev.site.is_none() {
                    dev.site = asset.site.clone();
                }
                if dev.rack.is_none() {
                    dev.rack = asset.rack.clone();
                }
                for mac in &asset_macs {
                    push_unique(&mut dev.mac_addresses, mac.clone());
                }
                for ip in &asset_ips {
                    push_unique(&mut dev.ips, ip.clone());
                }
            }
        } else {
            let cmdb_id = format!("cmdb:{}", asset.asset_id);
            upsert_device(&mut devices, &mut device_order, cmdb_id.clone(), || Device {
                device_id: cmdb_id,
                device_type: asset.device_type.unwrap_or(DeviceType::Unknown),
                name: asset.hostname.clone(),
                vendor: asset.vendor.clone(),
                model: asset.model.clone(),
                mac_addresses: asset_macs.clone(),
                ips: asset_ips.clone(),
                serial_number: asset.serial_number.clone(),
                site: asset.site.clone(),
                rack: asset.rack.clone(),
                discovery_method: "cmdb_import".to_string(),
                confidence: Confidence::Estimated,
                first_seen_ns: asset.imported_at_ns,
                last_seen_ns: asset.imported_at_ns,
                missing_notes: vec!["Inventory Only (Unobserved on Wire)".to_string()],
                ..Default::default()
            });
        }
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

fn find_matching_device_id(
    devices: &HashMap<String, Device>,
    order: &[String],
    ips: &[String],
    macs: &[String],
    hostname: Option<&str>,
) -> Option<String> {
    let is_network_node =
        |dev: &Device| !matches!(dev.device_type, DeviceType::LocalHost | DeviceType::Adapter);

    if !macs.is_empty() {
        for id in order {
            if let Some(dev) = devices.get(id).filter(|d| is_network_node(d)) {
                if dev
                    .mac_addresses
                    .iter()
                    .any(|m| macs.iter().any(|cand| cand.eq_ignore_ascii_case(m)))
                {
                    return Some(id.clone());
                }
            }
        }
    }
    if !ips.is_empty() {
        for id in order {
            if let Some(dev) = devices.get(id).filter(|d| is_network_node(d)) {
                if dev.ips.iter().any(|ip| ips.contains(ip)) {
                    return Some(id.clone());
                }
            }
        }
    }
    if let Some(host) = hostname.map(str::trim).filter(|s| !s.is_empty()) {
        for id in order {
            if let Some(dev) = devices.get(id).filter(|d| is_network_node(d)) {
                if dev
                    .name
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(host))
                    || dev
                        .rdns_hostname
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(host))
                {
                    return Some(id.clone());
                }
            }
        }
    }
    None
}

fn infer_l2_role(capabilities: &[String]) -> DeviceType {
    if capabilities
        .iter()
        .any(|c| c.to_ascii_lowercase().contains("access point"))
    {
        DeviceType::AccessPoint
    } else if capabilities
        .iter()
        .any(|c| {
            let l = c.to_ascii_lowercase();
            l.contains("bridge") || l.contains("switch")
        })
    {
        DeviceType::Switch
    } else if capabilities
        .iter()
        .any(|c| c.to_ascii_lowercase().contains("router"))
    {
        DeviceType::Router
    } else {
        DeviceType::Switch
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
            l2_discoveries: &[],
            snmp_devices: &[],
            device_interfaces: &[],
            inventory_assets: &[],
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

    #[test]
    fn topology_merges_lldp_snmp_and_cmdb_without_duplicating_switch() {
        let adapters = vec![AdapterInfo {
            id: "eth0".to_string(),
            name: "Ethernet".to_string(),
            description: None,
            link_type: LinkType::Ethernet,
            raw_link_type: 1,
            supported: true,
            is_loopback: false,
            is_up: true,
            mac_address: Some("aa:bb:cc:00:00:01".to_string()),
            ip_addresses: vec!["10.0.0.50".to_string()],
        }];

        let l2 = vec![L2DiscoveryEvent {
            event_id: "l2-1".to_string(),
            session_id: "s-1".to_string(),
            packet_id: "p-1".to_string(),
            interface_name: "Ethernet".to_string(),
            protocol: crate::model::L2DiscoveryProtocol::Lldp,
            src_mac: "00:11:22:33:44:55".to_string(),
            chassis_id: Some("00:11:22:33:44:55".to_string()),
            system_name: Some("core-sw-01".to_string()),
            system_description: Some("Switch OS".to_string()),
            port_id: Some("Gi1/0/4".to_string()),
            port_description: None,
            management_ip: Some("10.0.0.2".to_string()),
            native_vlan: Some(10),
            capabilities: vec!["Bridge".to_string()],
            observed_at_ns: 100,
            confidence: Confidence::Verified,
        }];

        let snmp_devices = vec![Device {
            device_id: "ip:10.0.0.2".to_string(),
            device_type: DeviceType::Switch,
            name: Some("core-sw-01".to_string()),
            mac_addresses: vec!["00:11:22:33:44:55".to_string()],
            ips: vec!["10.0.0.2".to_string()],
            firmware: Some("IOS XE 17.9".to_string()),
            uptime_seconds: Some(9000),
            discovery_method: "snmpv2c".to_string(),
            confidence: Confidence::Verified,
            first_seen_ns: 100,
            last_seen_ns: 200,
            ..Default::default()
        }];

        let interfaces = vec![DeviceInterface {
            interface_key: "ip:10.0.0.2:4".to_string(),
            device_id: "ip:10.0.0.2".to_string(),
            if_index: 4,
            name: "Gi1/0/4".to_string(),
            description: None,
            mac_address: Some("00:11:22:33:44:55".to_string()),
            speed_bps: Some(10_000_000_000),
            admin_status: "up".to_string(),
            oper_status: "up".to_string(),
            in_octets: None,
            out_octets: None,
            in_errors: None,
            out_errors: None,
            vlan_id: Some(10),
            duplex: Some("full".to_string()),
            source: "snmpv2c".to_string(),
            confidence: Confidence::Verified,
            observed_at_ns: 200,
        }];

        let assets = vec![
            InventoryAsset {
                asset_id: "cmdb-1".to_string(),
                hostname: Some("core-sw-01".to_string()),
                ip_address: Some("10.0.0.2".to_string()),
                mac_address: Some("00:11:22:33:44:55".to_string()),
                device_type: Some(DeviceType::Switch),
                vendor: Some("Cisco".to_string()),
                model: Some("C9300".to_string()),
                serial_number: Some("SN-123".to_string()),
                site: Some("HQ".to_string()),
                rack: Some("R1".to_string()),
                owner: None,
                notes: None,
                imported_at_ns: 300,
            },
            InventoryAsset {
                asset_id: "cmdb-unseen".to_string(),
                hostname: Some("rack2-backup-sw".to_string()),
                ip_address: Some("10.0.0.250".to_string()),
                mac_address: None,
                device_type: Some(DeviceType::Switch),
                vendor: Some("Aruba".to_string()),
                model: Some("2930F".to_string()),
                serial_number: Some("SN-UNSEEN".to_string()),
                site: Some("HQ".to_string()),
                rack: Some("R2".to_string()),
                owner: None,
                notes: None,
                imported_at_ns: 300,
            },
        ];

        let geo_by_ip = HashMap::new();
        let graph = build_topology_graph(&TopologyBuildInput {
            adapters: &adapters,
            lan: None,
            traces: &[],
            flows: &[],
            geo_by_ip: &geo_by_ip,
            arp_conflicts: &[],
            l2_discoveries: &l2,
            snmp_devices: &snmp_devices,
            device_interfaces: &interfaces,
            inventory_assets: &assets,
            hostname: Some("HOST"),
        });

        let switches: Vec<_> = graph
            .devices
            .iter()
            .filter(|d| d.ips.contains(&"10.0.0.2".to_string()))
            .collect();
        assert_eq!(switches.len(), 1);
        assert_eq!(switches[0].serial_number.as_deref(), Some("SN-123"));
        assert_eq!(switches[0].uptime_seconds, Some(9000));

        let switch_link = graph
            .links
            .iter()
            .find(|l| l.dst_device_id == switches[0].device_id)
            .expect("expected physical link to core-sw-01");
        assert_eq!(switch_link.layer, TopologyLayer::Physical);
        assert_eq!(switch_link.dst_port.as_deref(), Some("Gi1/0/4"));
        assert_eq!(switch_link.vlan_id, Some(10));
        assert_eq!(switch_link.speed_bps, Some(10_000_000_000));

        let unseen = graph
            .devices
            .iter()
            .find(|d| d.ips.contains(&"10.0.0.250".to_string()))
            .expect("unseen CMDB asset should appear");
        assert_eq!(unseen.confidence, Confidence::Estimated);
        assert!(unseen
            .missing_notes
            .iter()
            .any(|n| n.contains("Inventory Only")));
    }
}
