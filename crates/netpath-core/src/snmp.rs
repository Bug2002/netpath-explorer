//! Pure-Rust, zero-external-C SNMPv2c ASN.1/BER UDP poller for explicit operator targets.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::model::{
    Confidence, CoreError, Device, DeviceInterface, DeviceType, L2DiscoveryEvent,
    L2DiscoveryProtocol, SnmpPollResult, SnmpTargetConfig,
};

/// Maximum varbinds accepted per SNMP table walk to prevent OID loop hangs.
pub const MAX_SNMP_WALK_ROWS: usize = 512;

const TAG_INTEGER: u8 = 0x02;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_NULL: u8 = 0x05;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_IP_ADDRESS: u8 = 0x40;
const TAG_COUNTER32: u8 = 0x41;
const TAG_GAUGE32: u8 = 0x42;
const TAG_TIME_TICKS: u8 = 0x43;
const TAG_COUNTER64: u8 = 0x46;
const TAG_NO_SUCH_OBJECT: u8 = 0x80;
const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
const TAG_END_OF_MIB_VIEW: u8 = 0x82;

const PDU_GET_REQUEST: u8 = 0xa0;
const PDU_GET_NEXT_REQUEST: u8 = 0xa1;
const PDU_GET_RESPONSE: u8 = 0xa2;

const OID_SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const OID_SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const OID_SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];

const OID_IF_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 2];
const OID_IF_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5];
const OID_IF_PHYS_ADDR: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 6];
const OID_IF_ADMIN_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
const OID_IF_OPER_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
const OID_IF_IN_OCTETS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10];
const OID_IF_IN_ERRORS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
const OID_IF_OUT_OCTETS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 16];
const OID_IF_OUT_ERRORS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 20];
const OID_IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
const OID_IF_HIGH_SPEED: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15];

const OID_LLDP_REM_PORT_ID: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7];
const OID_LLDP_REM_PORT_DESC: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8];
const OID_LLDP_REM_SYS_NAME: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9];

#[derive(Debug, Clone, PartialEq, Eq)]
enum BerValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    Exception,
    Other,
}

/// Polls an explicitly configured SNMPv2c agent over UDP for MIB-II system scalars,
/// IF-MIB interface metrics, and LLDP-MIB remote neighbor metadata.
pub fn poll_snmp_target(target: &SnmpTargetConfig) -> Result<SnmpPollResult, CoreError> {
    let host = target.host.trim();
    if host.is_empty() {
        return Err(CoreError::InvalidConfig(
            "SNMP target host cannot be empty".to_string(),
        ));
    }
    if target.community.is_empty() {
        return Err(CoreError::InvalidConfig(
            "SNMP community string cannot be empty".to_string(),
        ));
    }

    let addr = resolve_target_addr(host, target.port)?;
    let bind_addr = match addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr).map_err(|e| {
        CoreError::Platform(format!(
            "Failed to bind UDP socket for SNMP poll to {}:{}: {e}",
            host, target.port
        ))
    })?;
    let timeout = Duration::from_millis(u64::from(target.timeout_ms.clamp(100, 10_000)));
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut req_id: i32 = 1;
    let now = now_ns();
    let mut got_any_response = false;

    let mut sys_descr: Option<String> = None;
    let mut uptime_seconds: Option<u64> = None;
    let mut sys_name: Option<String> = None;

    // Fetch MIB-II system scalars individually so partial MIB implementations never abort the batch.
    for scalar_oid in [OID_SYS_DESCR, OID_SYS_UPTIME, OID_SYS_NAME] {
        req_id = req_id.wrapping_add(1).max(1);
        match snmp_exchange(
            &sock,
            addr,
            &target.community,
            PDU_GET_REQUEST,
            req_id,
            scalar_oid,
        ) {
            Ok(Some((oid, val))) => {
                got_any_response = true;
                if oid == OID_SYS_DESCR {
                    sys_descr = ber_to_clean_string(&val);
                } else if oid == OID_SYS_UPTIME {
                    uptime_seconds = ber_to_u64(&val).map(|ticks| ticks / 100);
                } else if oid == OID_SYS_NAME {
                    sys_name = ber_to_clean_string(&val);
                }
            }
            Ok(None) => {
                got_any_response = true;
            }
            Err(e) => {
                if !got_any_response && scalar_oid == OID_SYS_DESCR {
                    // Fail fast when agent is completely unreachable/timed out on first probe.
                    return Err(e);
                }
            }
        }
    }

    if !got_any_response {
        return Err(CoreError::Platform(format!(
            "No SNMP response received from {}:{}",
            host, target.port
        )));
    }

    let if_descr = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_DESCR)?;
    let if_name = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_NAME)?;
    let if_speed = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_SPEED)?;
    let if_high_speed =
        walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_HIGH_SPEED)?;
    let if_phys = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_PHYS_ADDR)?;
    let if_admin = walk_subtree(
        &sock,
        addr,
        &target.community,
        &mut req_id,
        OID_IF_ADMIN_STATUS,
    )?;
    let if_oper = walk_subtree(
        &sock,
        addr,
        &target.community,
        &mut req_id,
        OID_IF_OPER_STATUS,
    )?;
    let if_in_oct = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_IN_OCTETS)?;
    let if_in_err = walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_IN_ERRORS)?;
    let if_out_oct =
        walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_OUT_OCTETS)?;
    let if_out_err =
        walk_subtree(&sock, addr, &target.community, &mut req_id, OID_IF_OUT_ERRORS)?;

    let mut if_indices: BTreeMap<u32, ()> = BTreeMap::new();
    for oid in if_descr.keys().chain(if_name.keys()).chain(if_oper.keys()) {
        if let Some(&idx) = oid.last() {
            if_indices.insert(idx, ());
        }
    }

    let device_id = format!("ip:{}", addr.ip());
    let mut interfaces = Vec::with_capacity(if_indices.len());
    let mut device_macs = Vec::new();

    for idx in if_indices.keys().copied() {
        let mut descr_oid = OID_IF_DESCR.to_vec();
        descr_oid.push(idx);
        let mut name_oid = OID_IF_NAME.to_vec();
        name_oid.push(idx);
        let mut speed_oid = OID_IF_SPEED.to_vec();
        speed_oid.push(idx);
        let mut hspeed_oid = OID_IF_HIGH_SPEED.to_vec();
        hspeed_oid.push(idx);
        let mut phys_oid = OID_IF_PHYS_ADDR.to_vec();
        phys_oid.push(idx);
        let mut admin_oid = OID_IF_ADMIN_STATUS.to_vec();
        admin_oid.push(idx);
        let mut oper_oid = OID_IF_OPER_STATUS.to_vec();
        oper_oid.push(idx);
        let mut in_oct_oid = OID_IF_IN_OCTETS.to_vec();
        in_oct_oid.push(idx);
        let mut out_oct_oid = OID_IF_OUT_OCTETS.to_vec();
        out_oct_oid.push(idx);
        let mut in_err_oid = OID_IF_IN_ERRORS.to_vec();
        in_err_oid.push(idx);
        let mut out_err_oid = OID_IF_OUT_ERRORS.to_vec();
        out_err_oid.push(idx);

        let descr_str = if_descr.get(&descr_oid).and_then(ber_to_clean_string);
        let name_str = if_name
            .get(&name_oid)
            .and_then(ber_to_clean_string)
            .or_else(|| descr_str.clone())
            .unwrap_or_else(|| format!("if-{idx}"));

        let high_mbps = if_high_speed
            .get(&hspeed_oid)
            .and_then(ber_to_u64)
            .filter(|&mbps| mbps > 0);
        let speed_bps = high_mbps
            .map(|mbps| mbps.saturating_mul(1_000_000))
            .or_else(|| {
                if_speed
                    .get(&speed_oid)
                    .and_then(ber_to_u64)
                    .filter(|&bps| bps > 0)
            });

        let mac_address = if_phys.get(&phys_oid).and_then(ber_to_mac);
        if let Some(ref mac) = mac_address {
            if !device_macs.contains(mac) {
                device_macs.push(mac.clone());
            }
        }

        let admin_status = if_admin
            .get(&admin_oid)
            .and_then(ber_to_u64)
            .map(map_if_status)
            .unwrap_or("unknown")
            .to_string();
        let oper_status = if_oper
            .get(&oper_oid)
            .and_then(ber_to_u64)
            .map(map_if_status)
            .unwrap_or("unknown")
            .to_string();

        interfaces.push(DeviceInterface {
            interface_key: format!("{}:{idx}", device_id),
            device_id: device_id.clone(),
            if_index: idx,
            name: name_str,
            description: descr_str,
            mac_address,
            speed_bps,
            admin_status,
            oper_status,
            in_octets: if_in_oct.get(&in_oct_oid).and_then(ber_to_u64),
            out_octets: if_out_oct.get(&out_oct_oid).and_then(ber_to_u64),
            in_errors: if_in_err.get(&in_err_oid).and_then(ber_to_u64),
            out_errors: if_out_err.get(&out_err_oid).and_then(ber_to_u64),
            vlan_id: None,
            duplex: None,
            source: "snmpv2c".to_string(),
            confidence: Confidence::Verified,
            observed_at_ns: now,
        });
    }

    let lldp_neighbors = poll_lldp_mib_neighbors(
        &sock,
        addr,
        &target.community,
        &mut req_id,
        host,
        now,
        device_macs.first().cloned(),
    )?;

    let device_type = classify_snmp_device_type(sys_descr.as_deref(), !lldp_neighbors.is_empty());
    let device_name = sys_name
        .or_else(|| target.label.clone())
        .or_else(|| Some(host.to_string()));
    let missing_notes = if interfaces.is_empty() {
        vec!["SNMP agent exposed no IF-MIB interfaces".to_string()]
    } else {
        Vec::new()
    };

    let device = Device {
        device_id,
        device_type,
        name: device_name,
        vendor: None,
        model: None,
        mac_addresses: device_macs,
        ips: vec![addr.ip().to_string()],
        rdns_hostname: None,
        asn: None,
        as_org: None,
        country: None,
        serial_number: None,
        firmware: sys_descr,
        site: None,
        rack: None,
        uptime_seconds,
        discovery_method: "snmpv2c".to_string(),
        confidence: Confidence::Verified,
        first_seen_ns: now,
        last_seen_ns: now,
        missing_notes,
    };

    Ok(SnmpPollResult {
        target_id: target.target_id.clone(),
        device,
        interfaces,
        lldp_neighbors,
        polled_at_ns: now,
    })
}

fn poll_lldp_mib_neighbors(
    sock: &UdpSocket,
    addr: SocketAddr,
    community: &str,
    req_id: &mut i32,
    host: &str,
    observed_at_ns: i64,
    local_mac: Option<String>,
) -> Result<Vec<L2DiscoveryEvent>, CoreError> {
    let port_ids = walk_subtree(sock, addr, community, req_id, OID_LLDP_REM_PORT_ID)?;
    let port_descs = walk_subtree(sock, addr, community, req_id, OID_LLDP_REM_PORT_DESC)?;
    let sys_names = walk_subtree(sock, addr, community, req_id, OID_LLDP_REM_SYS_NAME)?;

    let mut suffix_keys: BTreeMap<Vec<u32>, ()> = BTreeMap::new();
    for oid in port_ids
        .keys()
        .chain(port_descs.keys())
        .chain(sys_names.keys())
    {
        if oid.len() > OID_LLDP_REM_SYS_NAME.len() {
            suffix_keys.insert(oid[OID_LLDP_REM_SYS_NAME.len()..].to_vec(), ());
        }
    }

    let mut out = Vec::with_capacity(suffix_keys.len());
    for suffix in suffix_keys.keys() {
        let mut p_oid = OID_LLDP_REM_PORT_ID.to_vec();
        p_oid.extend_from_slice(suffix);
        let mut d_oid = OID_LLDP_REM_PORT_DESC.to_vec();
        d_oid.extend_from_slice(suffix);
        let mut s_oid = OID_LLDP_REM_SYS_NAME.to_vec();
        s_oid.extend_from_slice(suffix);

        let port_id = port_ids.get(&p_oid).and_then(ber_to_clean_string);
        let port_description = port_descs.get(&d_oid).and_then(ber_to_clean_string);
        let system_name = sys_names.get(&s_oid).and_then(ber_to_clean_string);

        if port_id.is_none() && system_name.is_none() {
            continue;
        }
        out.push(L2DiscoveryEvent {
            event_id: Uuid::new_v4().to_string(),
            session_id: format!("snmp:{}", addr.ip()),
            packet_id: String::new(),
            interface_name: host.to_string(),
            protocol: L2DiscoveryProtocol::Lldp,
            src_mac: local_mac.clone().unwrap_or_else(|| "unknown".to_string()),
            chassis_id: None,
            system_name,
            system_description: None,
            port_id,
            port_description,
            management_ip: None,
            native_vlan: None,
            capabilities: Vec::new(),
            observed_at_ns,
            confidence: Confidence::Verified,
        });
    }
    Ok(out)
}

fn walk_subtree(
    sock: &UdpSocket,
    addr: SocketAddr,
    community: &str,
    req_id: &mut i32,
    root_oid: &[u32],
) -> Result<BTreeMap<Vec<u32>, BerValue>, CoreError> {
    let mut rows = BTreeMap::new();
    let mut curr_oid = root_oid.to_vec();

    for _ in 0..MAX_SNMP_WALK_ROWS {
        *req_id = req_id.wrapping_add(1).max(1);
        let Some((next_oid, val)) = snmp_exchange(
            sock,
            addr,
            community,
            PDU_GET_NEXT_REQUEST,
            *req_id,
            &curr_oid,
        )?
        else {
            break;
        };

        if matches!(val, BerValue::Exception | BerValue::Null) {
            break;
        }
        if !next_oid.starts_with(root_oid) {
            break;
        }
        // Reject non-advancing OIDs returned by buggy agents to prevent infinite walk loops.
        if next_oid.as_slice() <= curr_oid.as_slice() {
            break;
        }
        curr_oid = next_oid.clone();
        rows.insert(next_oid, val);
    }

    Ok(rows)
}

fn snmp_exchange(
    sock: &UdpSocket,
    addr: SocketAddr,
    community: &str,
    pdu_tag: u8,
    req_id: i32,
    oid: &[u32],
) -> Result<Option<(Vec<u32>, BerValue)>, CoreError> {
    let packet = encode_snmpv2c_request(community, pdu_tag, req_id, oid)?;
    sock.send_to(&packet, addr).map_err(|e| {
        CoreError::Platform(format!("SNMP UDP send to {} failed: {e}", addr))
    })?;

    let mut recv_buf = [0u8; 8192];
    for _ in 0..4 {
        let (len, _) = sock.recv_from(&mut recv_buf).map_err(|e| {
            CoreError::Platform(format!("SNMP response from {} timed out or failed: {e}", addr))
        })?;
        match decode_snmpv2c_response(&recv_buf[..len]) {
            Ok((resp_req_id, err_status, varbinds)) => {
                if resp_req_id != req_id {
                    continue;
                }
                if err_status != 0 {
                    // SNMP noSuchName(2) on scalars/tables means absent OID, not fatal network failure.
                    return Ok(None);
                }
                return Ok(varbinds.into_iter().next());
            }
            Err(e) => return Err(e),
        }
    }
    Err(CoreError::Platform(format!(
        "SNMP agent at {} did not return matching request-id",
        addr
    )))
}

fn encode_snmpv2c_request(
    community: &str,
    pdu_tag: u8,
    req_id: i32,
    oid: &[u32],
) -> Result<Vec<u8>, CoreError> {
    let mut oid_encoded = encode_oid(oid)?;
    oid_encoded.extend_from_slice(&[TAG_NULL, 0x00]);
    let varbind = wrap_tlv(TAG_SEQUENCE, &oid_encoded);
    let varbind_list = wrap_tlv(TAG_SEQUENCE, &varbind);

    let mut pdu_body = Vec::with_capacity(varbind_list.len() + 16);
    pdu_body.extend(encode_integer(i64::from(req_id)));
    pdu_body.extend(encode_integer(0)); // error-status
    pdu_body.extend(encode_integer(0)); // error-index
    pdu_body.extend(varbind_list);

    let pdu = wrap_tlv(pdu_tag, &pdu_body);

    let mut msg = Vec::with_capacity(pdu.len() + community.len() + 16);
    msg.extend(encode_integer(1)); // version: SNMPv2c (1)
    msg.extend(wrap_tlv(TAG_OCTET_STRING, community.as_bytes()));
    msg.extend(pdu);

    Ok(wrap_tlv(TAG_SEQUENCE, &msg))
}

type VarBind = (Vec<u32>, BerValue);
type DecodedSnmpResponse = (i32, i64, Vec<VarBind>);

fn decode_snmpv2c_response(buf: &[u8]) -> Result<DecodedSnmpResponse, CoreError> {
    let mut pos = 0usize;
    let msg_slice = read_container(buf, &mut pos, TAG_SEQUENCE)?;
    let mut mpos = 0usize;
    let _version = read_integer(msg_slice, &mut mpos)?;
    let _community = read_octet_string(msg_slice, &mut mpos)?;
    let pdu_slice = read_container(msg_slice, &mut mpos, PDU_GET_RESPONSE)?;

    let mut ppos = 0usize;
    let req_id = i32::try_from(read_integer(pdu_slice, &mut ppos)?)
        .map_err(|_| CoreError::Platform("Invalid SNMP request-id integer".to_string()))?;
    let err_status = read_integer(pdu_slice, &mut ppos)?;
    let _err_index = read_integer(pdu_slice, &mut ppos)?;
    let vbl_slice = read_container(pdu_slice, &mut ppos, TAG_SEQUENCE)?;

    let mut vpos = 0usize;
    let mut out = Vec::new();
    while vpos < vbl_slice.len() {
        let vb_slice = read_container(vbl_slice, &mut vpos, TAG_SEQUENCE)?;
        let mut bpos = 0usize;
        let oid = read_oid(vb_slice, &mut bpos)?;
        let val = read_value(vb_slice, &mut bpos)?;
        out.push((oid, val));
    }
    Ok((req_id, err_status, out))
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        out.push(body.len() as u8);
    } else if body.len() <= 0xffff {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn encode_integer(mut v: i64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8);
    loop {
        bytes.push((v & 0xff) as u8);
        let msb = bytes.last().copied().unwrap_or(0) & 0x80;
        if (v >= 0 && (v >> 8) == 0 && msb == 0) || (v < 0 && (v >> 8) == -1 && msb != 0) {
            break;
        }
        v >>= 8;
    }
    bytes.reverse();
    wrap_tlv(TAG_INTEGER, &bytes)
}

fn encode_oid(arcs: &[u32]) -> Result<Vec<u8>, CoreError> {
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(CoreError::InvalidConfig(format!("Invalid SNMP OID: {arcs:?}")));
    }
    let mut body = Vec::with_capacity(arcs.len() * 2);
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        let mut v = arc;
        let mut chunks = [0u8; 5];
        let mut len = 1usize;
        chunks[0] = (v & 0x7f) as u8;
        v >>= 7;
        while v > 0 && len < chunks.len() {
            chunks[len] = ((v & 0x7f) as u8) | 0x80;
            len += 1;
            v >>= 7;
        }
        for &b in chunks[..len].iter().rev() {
            body.push(b);
        }
    }
    Ok(wrap_tlv(TAG_OID, &body))
}

fn read_tlv_header<'a>(buf: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), CoreError> {
    if *pos >= buf.len() {
        return Err(CoreError::Platform("Truncated BER TLV tag".to_string()));
    }
    let tag = buf[*pos];
    *pos += 1;
    if *pos >= buf.len() {
        return Err(CoreError::Platform("Truncated BER length byte".to_string()));
    }
    let len_byte = buf[*pos];
    *pos += 1;
    let len = if len_byte < 0x80 {
        usize::from(len_byte)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || *pos + count > buf.len() {
            return Err(CoreError::Platform("Invalid BER extended length".to_string()));
        }
        let mut acc = 0usize;
        for &b in &buf[*pos..*pos + count] {
            acc = (acc << 8) | usize::from(b);
        }
        *pos += count;
        acc
    };
    let end = pos
        .checked_add(len)
        .filter(|&end| end <= buf.len())
        .ok_or_else(|| CoreError::Platform("BER length exceeds packet bounds".to_string()))?;
    let val = &buf[*pos..end];
    *pos = end;
    Ok((tag, val))
}

fn read_container<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    expected_tag: u8,
) -> Result<&'a [u8], CoreError> {
    let (tag, body) = read_tlv_header(buf, pos)?;
    if tag != expected_tag {
        return Err(CoreError::Platform(format!(
            "Unexpected BER tag 0x{tag:02x} (expected 0x{expected_tag:02x})"
        )));
    }
    Ok(body)
}

fn read_integer(buf: &[u8], pos: &mut usize) -> Result<i64, CoreError> {
    let body = read_container(buf, pos, TAG_INTEGER)?;
    if body.is_empty() || body.len() > 8 {
        return Err(CoreError::Platform("Invalid BER integer length".to_string()));
    }
    let mut acc: i64 = if (body[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in body {
        acc = (acc << 8) | i64::from(b);
    }
    Ok(acc)
}

fn read_octet_string<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], CoreError> {
    read_container(buf, pos, TAG_OCTET_STRING)
}

fn read_oid(buf: &[u8], pos: &mut usize) -> Result<Vec<u32>, CoreError> {
    let body = read_container(buf, pos, TAG_OID)?;
    if body.is_empty() {
        return Err(CoreError::Platform("Empty BER OID".to_string()));
    }
    let first = body[0];
    let mut arcs = vec![u32::from(first / 40), u32::from(first % 40)];
    let mut acc = 0u32;
    let mut continuation = false;
    for &b in &body[1..] {
        acc = acc
            .checked_shl(7)
            .ok_or_else(|| CoreError::Platform("BER OID arc overflow".to_string()))?
            | u32::from(b & 0x7f);
        if (b & 0x80) == 0 {
            arcs.push(acc);
            acc = 0;
            continuation = false;
        } else {
            continuation = true;
        }
    }
    if continuation {
        return Err(CoreError::Platform("Unterminated BER OID sub-identifier".to_string()));
    }
    Ok(arcs)
}

fn read_value(buf: &[u8], pos: &mut usize) -> Result<BerValue, CoreError> {
    let (tag, body) = read_tlv_header(buf, pos)?;
    match tag {
        TAG_INTEGER => {
            if body.is_empty() || body.len() > 8 {
                return Ok(BerValue::Other);
            }
            let mut acc: i64 = if (body[0] & 0x80) != 0 { -1 } else { 0 };
            for &b in body {
                acc = (acc << 8) | i64::from(b);
            }
            Ok(BerValue::Integer(acc))
        }
        TAG_OCTET_STRING => Ok(BerValue::OctetString(body.to_vec())),
        TAG_NULL => Ok(BerValue::Null),
        TAG_OID => {
            if body.is_empty() {
                return Ok(BerValue::Other);
            }
            let first = body[0];
            let mut arcs = vec![u32::from(first / 40), u32::from(first % 40)];
            let mut acc = 0u32;
            for &b in &body[1..] {
                acc = (acc << 7) | u32::from(b & 0x7f);
                if (b & 0x80) == 0 {
                    arcs.push(acc);
                    acc = 0;
                }
            }
            Ok(BerValue::Oid(arcs))
        }
        TAG_IP_ADDRESS if body.len() == 4 => {
            Ok(BerValue::IpAddress([body[0], body[1], body[2], body[3]]))
        }
        TAG_COUNTER32 => Ok(BerValue::Counter32(parse_unsigned_be(body) as u32)),
        TAG_GAUGE32 => Ok(BerValue::Gauge32(parse_unsigned_be(body) as u32)),
        TAG_TIME_TICKS => Ok(BerValue::TimeTicks(parse_unsigned_be(body) as u32)),
        TAG_COUNTER64 => Ok(BerValue::Counter64(parse_unsigned_be(body))),
        TAG_NO_SUCH_OBJECT | TAG_NO_SUCH_INSTANCE | TAG_END_OF_MIB_VIEW => Ok(BerValue::Exception),
        _ => Ok(BerValue::Other),
    }
}

fn parse_unsigned_be(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in bytes.iter().take(8) {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

fn ber_to_clean_string(val: &BerValue) -> Option<String> {
    match val {
        BerValue::OctetString(bytes) => {
            let s = String::from_utf8_lossy(bytes)
                .trim_matches(char::from(0))
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        }
        BerValue::IpAddress(b) => Some(Ipv4Addr::from(*b).to_string()),
        _ => None,
    }
}

fn ber_to_u64(val: &BerValue) -> Option<u64> {
    match val {
        BerValue::Integer(v) if *v >= 0 => Some(*v as u64),
        BerValue::Counter32(v) | BerValue::Gauge32(v) | BerValue::TimeTicks(v) => {
            Some(u64::from(*v))
        }
        BerValue::Counter64(v) => Some(*v),
        _ => None,
    }
}

fn ber_to_mac(val: &BerValue) -> Option<String> {
    if let BerValue::OctetString(bytes) = val {
        if bytes.len() == 6 {
            return Some(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
            ));
        }
    }
    None
}

fn map_if_status(code: u64) -> &'static str {
    match code {
        1 => "up",
        2 => "down",
        3 => "testing",
        _ => "unknown",
    }
}

fn classify_snmp_device_type(sys_descr: Option<&str>, has_lldp: bool) -> DeviceType {
    let lower = sys_descr.unwrap_or_default().to_ascii_lowercase();
    if lower.contains("switch")
        || lower.contains("catalyst")
        || lower.contains("nexus")
        || lower.contains("procurve")
        || has_lldp
    {
        DeviceType::Switch
    } else if lower.contains("firewall")
        || lower.contains("pfsense")
        || lower.contains("opnsense")
        || lower.contains("fortigate")
        || lower.contains("asa")
    {
        DeviceType::Firewall
    } else if lower.contains("access point") || lower.contains("wlan") || lower.contains("unifi") {
        DeviceType::AccessPoint
    } else if lower.contains("router") {
        DeviceType::Router
    } else {
        DeviceType::Unknown
    }
}

fn resolve_target_addr(host: &str, port: u16) -> Result<SocketAddr, CoreError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut iter = (host, port).to_socket_addrs().map_err(|e| {
        CoreError::InvalidConfig(format!("Could not resolve SNMP target '{host}:{port}': {e}"))
    })?;
    iter.next().ok_or_else(|| {
        CoreError::InvalidConfig(format!("No IP addresses resolved for SNMP target '{host}'"))
    })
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
    use crate::model::DeviceType;
    use std::net::UdpSocket;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    enum MockVal {
        Str(&'static str),
        Bytes(&'static [u8]),
        Int(i64),
        TimeTicks(u32),
        Gauge32(u32),
        Counter32(u32),
        NoSuchInstance,
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        wrap_tlv(tag, body)
    }

    fn enc_int(v: i64) -> Vec<u8> {
        encode_integer(v)
    }

    fn enc_u32_tag(tag: u8, v: u32) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let start = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let mut slice = bytes[start..].to_vec();
        if (slice[0] & 0x80) != 0 {
            slice.insert(0, 0);
        }
        tlv(tag, &slice)
    }

    fn enc_oid(arcs: &[u32]) -> Vec<u8> {
        encode_oid(arcs).unwrap()
    }

    fn enc_val(val: &MockVal) -> Vec<u8> {
        match val {
            MockVal::Str(s) => tlv(0x04, s.as_bytes()),
            MockVal::Bytes(b) => tlv(0x04, b),
            MockVal::Int(i) => enc_int(*i),
            MockVal::TimeTicks(t) => enc_u32_tag(0x43, *t),
            MockVal::Gauge32(g) => enc_u32_tag(0x42, *g),
            MockVal::Counter32(c) => enc_u32_tag(0x41, *c),
            MockVal::NoSuchInstance => vec![0x81, 0x00],
        }
    }

    fn parse_ber_len(buf: &[u8], pos: &mut usize) -> usize {
        let b = buf[*pos];
        *pos += 1;
        if b < 0x80 {
            b as usize
        } else {
            let n = (b & 0x7f) as usize;
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | (buf[*pos] as usize);
                *pos += 1;
            }
            v
        }
    }

    fn parse_req_info(pkt: &[u8]) -> (String, u8, i64, Vec<Vec<u32>>) {
        let mut pos = 0usize;
        assert_eq!(pkt[pos], 0x30);
        pos += 1;
        let _seq_len = parse_ber_len(pkt, &mut pos);
        assert_eq!(pkt[pos], 0x02);
        pos += 1;
        let v_len = parse_ber_len(pkt, &mut pos);
        pos += v_len;
        assert_eq!(pkt[pos], 0x04);
        pos += 1;
        let c_len = parse_ber_len(pkt, &mut pos);
        let community = String::from_utf8_lossy(&pkt[pos..pos + c_len]).to_string();
        pos += c_len;
        let pdu_tag = pkt[pos];
        pos += 1;
        let _pdu_len = parse_ber_len(pkt, &mut pos);
        assert_eq!(pkt[pos], 0x02);
        pos += 1;
        let rid_len = parse_ber_len(pkt, &mut pos);
        let mut rid: i64 = if (pkt[pos] & 0x80) != 0 { -1 } else { 0 };
        for &b in &pkt[pos..pos + rid_len] {
            rid = (rid << 8) | i64::from(b);
        }
        pos += rid_len;
        for _ in 0..2 {
            assert_eq!(pkt[pos], 0x02);
            pos += 1;
            let l = parse_ber_len(pkt, &mut pos);
            pos += l;
        }
        assert_eq!(pkt[pos], 0x30);
        pos += 1;
        let vbl_len = parse_ber_len(pkt, &mut pos);
        let vbl_end = pos + vbl_len;
        let mut oids = Vec::new();
        while pos < vbl_end {
            assert_eq!(pkt[pos], 0x30);
            pos += 1;
            let vb_len = parse_ber_len(pkt, &mut pos);
            let vb_end = pos + vb_len;
            assert_eq!(pkt[pos], 0x06);
            pos += 1;
            let oid_len = parse_ber_len(pkt, &mut pos);
            let oid_bytes = &pkt[pos..pos + oid_len];
            let mut arcs = vec![u32::from(oid_bytes[0] / 40), u32::from(oid_bytes[0] % 40)];
            let mut acc = 0u32;
            for &b in &oid_bytes[1..] {
                acc = (acc << 7) | u32::from(b & 0x7f);
                if (b & 0x80) == 0 {
                    arcs.push(acc);
                    acc = 0;
                }
            }
            oids.push(arcs);
            pos = vb_end;
        }
        (community, pdu_tag, rid, oids)
    }

    fn build_response(community: &str, req_id: i64, items: &[(Vec<u32>, MockVal)]) -> Vec<u8> {
        let mut vbl_body = Vec::new();
        for (oid, val) in items {
            let mut vb = enc_oid(oid);
            vb.extend(enc_val(val));
            vbl_body.extend(tlv(0x30, &vb));
        }
        let mut pdu_body = Vec::new();
        pdu_body.extend(enc_int(req_id));
        pdu_body.extend(enc_int(0));
        pdu_body.extend(enc_int(0));
        pdu_body.extend(tlv(0x30, &vbl_body));

        let mut msg = Vec::new();
        msg.extend(enc_int(1));
        msg.extend(tlv(0x04, community.as_bytes()));
        msg.extend(tlv(0xa2, &pdu_body));
        tlv(0x30, &msg)
    }

    fn spawn_mock_agent(loop_oid: bool) -> (u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        type MockMibEntry = (Vec<u32>, fn() -> MockVal);
        let mib: Vec<MockMibEntry> = vec![
            (vec![1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 7, 0, 1, 1], || MockVal::Str("Gi0")),
            (vec![1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 8, 0, 1, 1], || MockVal::Str("Uplink Port")),
            (vec![1, 0, 8802, 1, 1, 2, 1, 4, 1, 1, 9, 0, 1, 1], || MockVal::Str("edge-ap-02")),
            (vec![1, 3, 6, 1, 2, 1, 1, 1, 0], || MockVal::Str("Cisco IOS Software, C9300 Switch")),
            (vec![1, 3, 6, 1, 2, 1, 1, 3, 0], || MockVal::TimeTicks(420_000)),
            (vec![1, 3, 6, 1, 2, 1, 1, 5, 0], || MockVal::Str("core-sw-01")),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 1], || MockVal::Str("Gi1/0/1")),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, 2], || MockVal::Str("Te1/0/1")),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 1], || MockVal::Gauge32(1_000_000_000)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 2], || MockVal::Gauge32(4_294_967_295)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1], || MockVal::Bytes(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 2], || MockVal::Bytes(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x56])),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1], || MockVal::Int(1)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2], || MockVal::Int(1)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 1], || MockVal::Int(1)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, 2], || MockVal::Int(1)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1], || MockVal::Counter32(10_000)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 2], || MockVal::Counter32(50_000)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 1], || MockVal::Counter32(1)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 2], || MockVal::Counter32(0)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 16, 1], || MockVal::Counter32(20_000)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 16, 2], || MockVal::Counter32(90_000)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 1], || MockVal::Counter32(0)),
            (vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 20, 2], || MockVal::Counter32(0)),
            (vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15, 2], || MockVal::Gauge32(10_000)),
        ];

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_flag.load(Ordering::Acquire) {
                let Ok((len, peer)) = sock.recv_from(&mut buf) else {
                    continue;
                };
                let (comm, tag, req_id, req_oids) = parse_req_info(&buf[..len]);
                let mut pairs = Vec::new();
                if tag == 0xa0 {
                    for oid in req_oids {
                        if let Some((k, vfn)) = mib.iter().find(|(k, _)| *k == oid) {
                            pairs.push((k.clone(), vfn()));
                        } else {
                            pairs.push((oid, MockVal::NoSuchInstance));
                        }
                    }
                } else {
                    for oid in req_oids {
                        if loop_oid {
                            pairs.push((oid, MockVal::Str("looped")));
                        } else if let Some((k, vfn)) =
                            mib.iter().find(|(k, _)| k.as_slice() > oid.as_slice())
                        {
                            pairs.push((k.clone(), vfn()));
                        } else {
                            pairs.push((oid, MockVal::NoSuchInstance));
                        }
                    }
                }
                let resp = build_response(&comm, req_id, &pairs);
                let _ = sock.send_to(&resp, peer);
            }
        });

        (port, stop, handle)
    }

    #[test]
    fn loopback_snmpv2c_poller_reads_system_if_mib_and_high_speed_counters() {
        let (port, stop, handle) = spawn_mock_agent(false);
        let cfg = SnmpTargetConfig {
            target_id: "t-sw1".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            community: "readonly_comm".to_string(),
            label: Some("Core Switch".to_string()),
            enabled: true,
            timeout_ms: 1000,
            last_polled_ns: None,
            last_status: None,
        };

        let result = poll_snmp_target(&cfg).expect("SNMP loopback poll should succeed");
        stop.store(true, Ordering::Release);
        let _ = handle.join();

        assert_eq!(result.device.device_type, DeviceType::Switch);
        assert_eq!(result.device.name.as_deref(), Some("core-sw-01"));
        assert_eq!(result.device.uptime_seconds, Some(4200));
        assert_eq!(result.interfaces.len(), 2);

        let te = result
            .interfaces
            .iter()
            .find(|i| i.name == "Te1/0/1")
            .expect("expected Te1/0/1 interface");
        assert_eq!(te.speed_bps, Some(10_000_000_000));
        assert_eq!(te.mac_address.as_deref(), Some("00:11:22:33:44:56"));
        assert_eq!(te.oper_status, "up");

        assert_eq!(result.lldp_neighbors.len(), 1);
        assert_eq!(
            result.lldp_neighbors[0].system_name.as_deref(),
            Some("edge-ap-02")
        );
        assert_eq!(result.lldp_neighbors[0].port_id.as_deref(), Some("Gi0"));
    }

    #[test]
    fn snmp_poller_rejects_looping_oid_and_sanitizes_errors_without_community() {
        let (port, stop, handle) = spawn_mock_agent(true);
        let secret = "super_secret_comm_42";
        let loop_cfg = SnmpTargetConfig {
            target_id: "t-loop".to_string(),
            host: "127.0.0.1".to_string(),
            port,
            community: secret.to_string(),
            label: None,
            enabled: true,
            timeout_ms: 500,
            last_polled_ns: None,
            last_status: None,
        };

        let res = poll_snmp_target(&loop_cfg).expect("looping walk should abort cleanly without hang");
        stop.store(true, Ordering::Release);
        let _ = handle.join();
        assert!(res.interfaces.is_empty());

        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_port = silent.local_addr().unwrap().port();
        let timeout_cfg = SnmpTargetConfig {
            target_id: "t-dead".to_string(),
            host: "127.0.0.1".to_string(),
            port: dead_port,
            community: secret.to_string(),
            label: None,
            enabled: true,
            timeout_ms: 150,
            last_polled_ns: None,
            last_status: None,
        };
        let err = poll_snmp_target(&timeout_cfg).expect_err("silent socket must timeout cleanly");
        assert!(!err.to_string().contains(secret));
    }
}
