//! Windows unprivileged LAN gateway, routing table, ARP/NDP neighbor discovery,
//! and IP-to-MAC conflict detection.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::catalogs::lookup_oui_vendor;
use crate::model::{
    ArpConflict, Confidence, CoreError, GatewayRoute, LanDiscoverySnapshot, LanNeighbor,
};

/// Stateful tracker detecting IP-to-MAC changes across LAN discovery polls.
#[derive(Debug, Default)]
pub struct ArpConflictTracker {
    seen_bindings: HashMap<(u64, String), String>,
}

impl ArpConflictTracker {
    /// Creates an empty ARP/NDP conflict tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates a neighbor snapshot and returns newly observed IP-to-MAC conflicts.
    ///
    /// Incomplete/unreachable entries, zero MACs, broadcast MACs, and multicast MACs
    /// (`01:00:5e:...`, `33:33:...`) are ignored so transient neighbor probes do not
    /// trigger false-positive conflict alerts.
    pub fn detect_conflicts(
        &mut self,
        neighbors: &[LanNeighbor],
        observed_at_ns: i64,
    ) -> Vec<ArpConflict> {
        let mut conflicts = Vec::new();
        for n in neighbors {
            if n.state.eq_ignore_ascii_case("Incomplete")
                || n.state.eq_ignore_ascii_case("Unreachable")
            {
                continue;
            }
            let Some(mac_raw) = n.mac_address.as_deref() else {
                continue;
            };
            let normalized_mac = mac_raw.to_ascii_lowercase();
            if !is_valid_unicast_mac(&normalized_mac) {
                continue;
            }
            let key = (n.interface_luid, n.ip_address.clone());
            match self.seen_bindings.get(&key) {
                Some(prev) if prev != &normalized_mac => {
                    conflicts.push(ArpConflict {
                        conflict_id: Uuid::new_v4().to_string(),
                        interface_luid: n.interface_luid,
                        interface_alias: n.interface_alias.clone(),
                        ip_address: n.ip_address.clone(),
                        previous_mac: prev.clone(),
                        observed_mac: normalized_mac.clone(),
                        detected_at_ns: observed_at_ns,
                        source: "iphelper_arp".to_string(),
                        confidence: Confidence::Verified,
                    });
                    self.seen_bindings.insert(key, normalized_mac);
                }
                None => {
                    self.seen_bindings.insert(key, normalized_mac);
                }
                Some(_) => {}
            }
        }
        conflicts
    }
}

/// Validates that a formatted MAC string represents a non-zero, non-broadcast unicast MAC.
pub fn is_valid_unicast_mac(mac: &str) -> bool {
    let bytes: Vec<u8> = mac
        .split(':')
        .filter_map(|hex_part| u8::from_str_radix(hex_part, 16).ok())
        .collect();
    if bytes.len() != 6 {
        return false;
    }
    if bytes.iter().all(|&b| b == 0x00) || bytes.iter().all(|&b| b == 0xff) {
        return false;
    }
    // Multicast bit (I/G bit, LSB of first octet) must be 0 for unicast hosts/routers.
    (bytes[0] & 0x01) == 0
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

/// Enumerates local gateways/routes (`GetIpForwardTable2`) and ARP/NDP neighbors (`GetIpNetTable2`).
pub fn discover_lan_state() -> Result<LanDiscoverySnapshot, CoreError> {
    #[cfg(windows)]
    {
        discover_lan_state_windows()
    }
    #[cfg(not(windows))]
    {
        Err(CoreError::Platform(
            "LAN discovery via IP Helper is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
fn discover_lan_state_windows() -> Result<LanDiscoverySnapshot, CoreError> {
    use std::ffi::c_void;
    use std::ptr::{addr_of, null_mut};
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, GetIpNetTable2, MIB_IPFORWARD_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

    struct MibGuard<T>(*mut T);
    impl<T> Drop for MibGuard<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer was allocated by `GetIpForwardTable2` or `GetIpNetTable2`.
                unsafe { FreeMibTable(self.0.cast::<c_void>()) };
            }
        }
    }

    fn sockaddr_inet_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: `si_family` is the shared discriminator across union variants of `SOCKADDR_INET`.
        let family = unsafe { sa.si_family };
        if family == AF_INET {
            // SAFETY: Discriminator is `AF_INET`.
            let v4 = unsafe { sa.Ipv4 };
            // SAFETY: Reading `S_addr` from `IN_ADDR_0` union.
            let raw = unsafe { v4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(raw))))
        } else if family == AF_INET6 {
            // SAFETY: Discriminator is `AF_INET6`.
            let v6 = unsafe { sa.Ipv6 };
            // SAFETY: Reading `[u8; 16]` from `IN6_ADDR_0` union.
            let bytes = unsafe { v6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        } else {
            None
        }
    }

    fn neighbor_state_label(state_raw: i32) -> &'static str {
        match state_raw {
            0 => "Unreachable",
            1 => "Incomplete",
            2 => "Probe",
            3 => "Delay",
            4 => "Stale",
            5 => "Reachable",
            6 => "Permanent",
            _ => "Unknown",
        }
    }

    let observed_at_ns = now_ns();
    let alias_by_luid: HashMap<u64, String> = crate::win_telemetry::poll_interface_counters()
        .unwrap_or_default()
        .into_iter()
        .map(|i| (i.interface_luid, i.alias))
        .collect();

    let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    // SAFETY: `fwd_ptr` receives an OS-allocated `MIB_IPFORWARD_TABLE2` freed by `MibGuard`.
    let fwd_err = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_ptr) };
    if fwd_err != NO_ERROR {
        return Err(CoreError::Platform(format!(
            "GetIpForwardTable2 failed with WIN32_ERROR({})",
            fwd_err.0
        )));
    }
    let fwd_guard = MibGuard(fwd_ptr);

    let mut gateways = Vec::new();
    if !fwd_guard.0.is_null() {
        // SAFETY: `fwd_guard.0` is non-null and valid for reading `NumEntries`.
        let count = unsafe { addr_of!((*fwd_guard.0).NumEntries).read() } as usize;
        if count > 0 {
            // SAFETY: `count` rows follow `Table` in the OS-allocated buffer.
            let rows = unsafe {
                let first = addr_of!((*fwd_guard.0).Table).cast::<MIB_IPFORWARD_ROW2>();
                std::slice::from_raw_parts(first, count)
            };
            for row in rows {
                let luid = unsafe { row.InterfaceLuid.Value };
                let alias = alias_by_luid
                    .get(&luid)
                    .cloned()
                    .unwrap_or_else(|| format!("if-{luid}"));
                let Some(dest_ip) = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix) else {
                    continue;
                };
                let prefix_len = row.DestinationPrefix.PrefixLength;
                let next_hop_ip = sockaddr_inet_to_ip(&row.NextHop).filter(|ip| !ip.is_unspecified());
                let is_default = prefix_len == 0 && dest_ip.is_unspecified();
                if is_default || next_hop_ip.is_some() {
                    gateways.push(GatewayRoute {
                        interface_luid: luid,
                        interface_alias: alias,
                        destination_prefix: format!("{dest_ip}/{prefix_len}"),
                        next_hop: next_hop_ip.map(|ip| ip.to_string()),
                        metric: row.Metric,
                        is_default,
                        observed_at_ns,
                    });
                }
            }
        }
    }

    let mut net_ptr: *mut MIB_IPNET_TABLE2 = null_mut();
    // SAFETY: `net_ptr` receives an OS-allocated `MIB_IPNET_TABLE2` freed by `MibGuard`.
    let net_err = unsafe { GetIpNetTable2(AF_UNSPEC, &mut net_ptr) };
    if net_err != NO_ERROR {
        return Err(CoreError::Platform(format!(
            "GetIpNetTable2 failed with WIN32_ERROR({})",
            net_err.0
        )));
    }
    let net_guard = MibGuard(net_ptr);

    let mut neighbors = Vec::new();
    if !net_guard.0.is_null() {
        // SAFETY: `net_guard.0` is non-null and valid for reading `NumEntries`.
        let count = unsafe { addr_of!((*net_guard.0).NumEntries).read() } as usize;
        if count > 0 {
            // SAFETY: `count` rows follow `Table` in the OS-allocated buffer.
            let rows = unsafe {
                let first = addr_of!((*net_guard.0).Table).cast::<MIB_IPNET_ROW2>();
                std::slice::from_raw_parts(first, count)
            };
            for row in rows {
                let luid = unsafe { row.InterfaceLuid.Value };
                let alias = alias_by_luid
                    .get(&luid)
                    .cloned()
                    .unwrap_or_else(|| format!("if-{luid}"));
                let Some(ip) = sockaddr_inet_to_ip(&row.Address) else {
                    continue;
                };
                let phys_len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
                let mac_address = if phys_len == 6 {
                    let b = &row.PhysicalAddress[..6];
                    Some(format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        b[0], b[1], b[2], b[3], b[4], b[5]
                    ))
                } else {
                    None
                };
                let vendor = mac_address.as_deref().and_then(lookup_oui_vendor);
                // SAFETY: `IsRouter : 1` is the LSB bit (`0x01`) of `MIB_IPNET_ROW2_0.Flags`.
                let is_router = unsafe { (row.Anonymous.Flags & 0x01) != 0 };
                neighbors.push(LanNeighbor {
                    interface_luid: luid,
                    interface_alias: alias,
                    ip_address: ip.to_string(),
                    mac_address,
                    vendor,
                    state: neighbor_state_label(row.State.0).to_string(),
                    is_router,
                    observed_at_ns,
                });
            }
        }
    }

    Ok(LanDiscoverySnapshot {
        observed_at_ns,
        gateways,
        neighbors,
        arp_conflicts: Vec::new(),
        source: "iphelper".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_neighbor(luid: u64, ip: &str, mac: Option<&str>, state: &str) -> LanNeighbor {
        LanNeighbor {
            interface_luid: luid,
            interface_alias: "Wi-Fi".to_string(),
            ip_address: ip.to_string(),
            mac_address: mac.map(str::to_string),
            vendor: None,
            state: state.to_string(),
            is_router: true,
            observed_at_ns: 1_000,
        }
    }

    #[test]
    fn arp_conflict_tracker_detects_unicast_mac_flip_and_ignores_zero_broadcast_multicast() {
        let mut tracker = ArpConflictTracker::new();

        let n1 = vec![
            mk_neighbor(1, "192.168.1.1", Some("aa:bb:cc:dd:ee:01"), "Reachable"),
            mk_neighbor(1, "224.0.0.251", Some("01:00:5e:00:00:fb"), "Permanent"),
        ];
        assert!(tracker.detect_conflicts(&n1, 100).is_empty());

        let n2 = vec![
            mk_neighbor(1, "192.168.1.1", Some("00:00:00:00:00:00"), "Incomplete"),
            mk_neighbor(1, "192.168.1.1", Some("ff:ff:ff:ff:ff:ff"), "Permanent"),
            mk_neighbor(1, "224.0.0.251", Some("01:00:5e:00:00:fc"), "Permanent"),
            mk_neighbor(1, "ff02::fb", Some("33:33:00:00:00:fb"), "Permanent"),
        ];
        assert!(tracker.detect_conflicts(&n2, 200).is_empty());

        let n3 = vec![mk_neighbor(
            1,
            "192.168.1.1",
            Some("02:11:22:33:44:55"),
            "Reachable",
        )];
        let conflicts = tracker.detect_conflicts(&n3, 300);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].ip_address, "192.168.1.1");
        assert_eq!(conflicts[0].previous_mac, "aa:bb:cc:dd:ee:01");
        assert_eq!(conflicts[0].observed_mac, "02:11:22:33:44:55");
    }

    #[test]
    fn unprivileged_lan_discovery_reads_routes_and_neighbors() {
        let snap = discover_lan_state().expect("GetIpForwardTable2 / GetIpNetTable2 succeeds");
        assert!(snap.observed_at_ns > 0);
        assert_eq!(snap.source, "iphelper");
        assert!(
            !snap.gateways.is_empty() || !snap.neighbors.is_empty(),
            "Windows host should expose at least one route or neighbor entry"
        );
    }
}
