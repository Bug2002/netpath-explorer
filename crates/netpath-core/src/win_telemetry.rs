//! Unprivileged Windows IP Helper and Toolhelp32 telemetry collectors.

use std::net::IpAddr;

use crate::model::{CoreError, InterfaceThroughput, ProcessRecord, SocketSnapshot};

/// Polls active Windows TCP/UDP socket tables and running process metadata without elevation.
pub fn poll_sockets_and_processes() -> Result<(Vec<SocketSnapshot>, Vec<ProcessRecord>), CoreError> {
    poll_sockets_and_processes_for_session("")
}

/// Polls active Windows TCP/UDP socket tables and running process metadata tagged with `session_id`.
pub fn poll_sockets_and_processes_for_session(
    session_id: &str,
) -> Result<(Vec<SocketSnapshot>, Vec<ProcessRecord>), CoreError> {
    #[cfg(windows)]
    {
        win_impl::poll_sockets_and_processes_for_session(session_id)
    }
    #[cfg(not(windows))]
    {
        let _ = session_id;
        Err(CoreError::Platform(
            "Windows IP Helper telemetry is only supported on Windows".to_string(),
        ))
    }
}

/// Polls cumulative per-interface octet counters via `GetIfTable2`.
pub fn poll_interface_counters() -> Result<Vec<InterfaceThroughput>, CoreError> {
    #[cfg(windows)]
    {
        win_impl::poll_interface_counters()
    }
    #[cfg(not(windows))]
    {
        Err(CoreError::Platform(
            "Windows GetIfTable2 telemetry is only supported on Windows".to_string(),
        ))
    }
}

/// Enumerates local adapter unicast IP addresses and formatted MAC addresses for packet `Direction` matching.
pub fn list_local_ips_and_macs() -> Result<(Vec<IpAddr>, Vec<String>), CoreError> {
    #[cfg(windows)]
    {
        win_impl::list_local_ips_and_macs()
    }
    #[cfg(not(windows))]
    {
        Err(CoreError::Platform(
            "Windows adapter address enumeration is only supported on Windows".to_string(),
        ))
    }
}

/// Host adapter metadata collected from Windows IP Helper (`GetAdaptersAddresses`)
/// for enriching Npcap interface listings with friendly aliases and MAC addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAdapterMeta {
    /// Windows adapter GUID/name (`AdapterName`, e.g., `"{...}"`).
    pub adapter_guid: String,
    /// Friendly Windows interface alias (`"Wi-Fi"`, `"Ethernet"`, etc.).
    pub friendly_name: String,
    /// Adapter description string, if available.
    pub description: Option<String>,
    /// Colon-separated lowercase MAC address, if 6-byte hardware address present.
    pub mac_address: Option<String>,
    /// Whether `OperStatus == IfOperStatusUp`.
    pub is_up: bool,
    /// Whether `IfType == IF_TYPE_SOFTWARE_LOOPBACK` (24).
    pub is_loopback: bool,
    /// Configured unicast IPv4/IPv6 addresses.
    pub ip_addresses: Vec<String>,
}

/// Enumerates Windows local adapter metadata (`AdapterName`, friendly alias, MAC, status, and IPs) without elevation.
pub fn list_local_adapter_metadata() -> Result<Vec<LocalAdapterMeta>, CoreError> {
    #[cfg(windows)]
    {
        win_impl::list_local_adapter_metadata()
    }
    #[cfg(not(windows))]
    {
        Err(CoreError::Platform(
            "Windows adapter metadata enumeration is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
mod win_impl {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::mem::{align_of, offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    use uuid::Uuid;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
        ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, HANDLE, NO_ERROR, WIN32_ERROR,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
        GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH, IP_ADAPTER_UNICAST_ADDRESS_LH, MIB_IF_ROW2, MIB_IF_TABLE2,
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::NetworkManagement::Ndis::{
        IfOperStatusDormant, IfOperStatusDown, IfOperStatusLowerLayerDown, IfOperStatusNotPresent,
        IfOperStatusTesting, IfOperStatusUp, IF_OPER_STATUS,
    };
    use windows::Win32::Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::model::{Confidence, CoreError, InterfaceThroughput, ProcessRecord, SocketSnapshot};
    use crate::storage::now_ns;
    use super::LocalAdapterMeta;

    const NDIS_IF_FILTER_FLAG: u8 = 0x02;
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const TABLE_QUERY_MAX_ATTEMPTS: usize = 6;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid owned Win32 HANDLE acquired from CreateToolhelp32Snapshot or OpenProcess.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    struct MibIfTable2Guard(*mut MIB_IF_TABLE2);

    impl Drop for MibIfTable2Guard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetIfTable2` and is freed once on drop.
                unsafe {
                    FreeMibTable(self.0.cast());
                }
            }
        }
    }

    pub(super) fn poll_sockets_and_processes_for_session(
        session_id: &str,
    ) -> Result<(Vec<SocketSnapshot>, Vec<ProcessRecord>), CoreError> {
        let observed_at_ns = now_ns();
        let (processes, proc_map) = collect_processes(session_id, observed_at_ns)?;

        let mut sockets = Vec::new();
        collect_tcp_v4(&proc_map, observed_at_ns, &mut sockets)?;
        collect_tcp_v6(&proc_map, observed_at_ns, &mut sockets)?;
        collect_udp_v4(&proc_map, observed_at_ns, &mut sockets)?;
        collect_udp_v6(&proc_map, observed_at_ns, &mut sockets)?;

        Ok((sockets, processes))
    }

    pub(super) fn poll_interface_counters() -> Result<Vec<InterfaceThroughput>, CoreError> {
        let observed_at_ns = now_ns();
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();

        // SAFETY: `table_ptr` is initialized to null and populated by `GetIfTable2`.
        let rc = unsafe { GetIfTable2(&mut table_ptr) };
        if rc != NO_ERROR || table_ptr.is_null() {
            return Err(CoreError::Platform(format!(
                "GetIfTable2 failed with Win32 error {}",
                rc.0
            )));
        }
        let guard = MibIfTable2Guard(table_ptr);

        // SAFETY: `GetIfTable2` returns a valid `MIB_IF_TABLE2` header; `addr_of!` avoids
        // creating an intermediate `&MIB_IF_TABLE2` or `&[MIB_IF_ROW2; 1]` when `NumEntries == 0`.
        let num = unsafe { std::ptr::addr_of!((*guard.0).NumEntries).read() } as usize;
        let rows: &[MIB_IF_ROW2] = if num == 0 {
            &[]
        } else {
            let first_row = unsafe { std::ptr::addr_of!((*guard.0).Table).cast::<MIB_IF_ROW2>() };
            // SAFETY: `NumEntries > 0` and `Table` holds `num` contiguous `MIB_IF_ROW2` entries.
            unsafe { std::slice::from_raw_parts(first_row, num) }
        };

        let mut out = Vec::with_capacity(rows.len());
        let mut fallback = Vec::new();

        for row in rows {
            let alias_raw = utf16_z_to_string(&row.Alias);
            let desc_raw = utf16_z_to_string(&row.Description);
            let alias = if !alias_raw.is_empty() {
                alias_raw
            } else if !desc_raw.is_empty() {
                desc_raw.clone()
            } else {
                format!("if-{}", row.InterfaceIndex)
            };

            // SAFETY: `NET_LUID_LH` is a C union whose `Value` field holds the full 64-bit LUID.
            let interface_luid = unsafe { row.InterfaceLuid.Value };
            let entry = InterfaceThroughput {
                interface_luid,
                interface_index: row.InterfaceIndex,
                alias,
                description: (!desc_raw.is_empty()).then_some(desc_raw),
                oper_status: oper_status_str(row.OperStatus).to_string(),
                rx_bytes_total: row.InOctets,
                tx_bytes_total: row.OutOctets,
                rx_bytes_per_sec: None,
                tx_bytes_per_sec: None,
                observed_at_ns,
                source: "iphelper_if_table".to_string(),
                confidence: Confidence::Exact,
            };

            let is_filter_iface = (row.InterfaceAndOperStatusFlags._bitfield & NDIS_IF_FILTER_FLAG) != 0;
            if is_filter_iface {
                fallback.push(entry);
            } else {
                out.push(entry);
            }
        }

        if out.is_empty() {
            out = fallback;
        }
        Ok(out)
    }

    pub(super) fn list_local_ips_and_macs() -> Result<(Vec<IpAddr>, Vec<String>), CoreError> {
        let adapters = list_local_adapter_metadata()?;
        let mut ips = Vec::new();
        let mut seen_ips = HashSet::new();
        let mut macs = Vec::new();
        let mut seen_macs = HashSet::new();

        for adapter in adapters {
            if let Some(mac) = adapter.mac_address {
                if seen_macs.insert(mac.clone()) {
                    macs.push(mac);
                }
            }
            for ip_str in adapter.ip_addresses {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    if seen_ips.insert(ip) {
                        ips.push(ip);
                    }
                }
            }
        }

        Ok((ips, macs))
    }

    pub(super) fn list_local_adapter_metadata() -> Result<Vec<LocalAdapterMeta>, CoreError> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut buf_bytes: u32 = 16 * 1024;
        let mut buf: Vec<u64> = Vec::new();

        let mut succeeded = false;
        for _ in 0..TABLE_QUERY_MAX_ATTEMPTS {
            let word_len = (buf_bytes as usize).div_ceil(size_of::<u64>()).max(1);
            buf.resize(word_len, 0);
            let mut actual_bytes = (buf.len() * size_of::<u64>()) as u32;

            // SAFETY: `buf` is 8-byte aligned and `actual_bytes` accurately reflects its byte capacity.
            let rc = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC.0),
                    flags,
                    None,
                    Some(buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>()),
                    &mut actual_bytes,
                )
            };

            if rc == NO_ERROR.0 {
                succeeded = true;
                break;
            }
            if rc == ERROR_NO_DATA.0 {
                return Ok(Vec::new());
            }
            if rc == ERROR_BUFFER_OVERFLOW.0 || rc == ERROR_INSUFFICIENT_BUFFER.0 {
                buf_bytes = actual_bytes.max(buf_bytes.saturating_mul(2));
                continue;
            }
            return Err(CoreError::Platform(format!(
                "GetAdaptersAddresses failed with Win32 error {rc}"
            )));
        }

        if !succeeded {
            return Err(CoreError::Platform(
                "GetAdaptersAddresses exceeded buffer retry limit".to_string(),
            ));
        }

        let mut adapters = Vec::new();
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start + buf.len() * size_of::<u64>();
        let mut cur: *const IP_ADAPTER_ADDRESSES_LH = buf.as_ptr().cast();

        while !cur.is_null() {
            if !in_buf_range(cur as usize, size_of::<IP_ADAPTER_ADDRESSES_LH>(), buf_start, buf_end) {
                break;
            }

            // SAFETY: `cur` is bounds-checked inside `buf`; `read_unaligned` avoids alignment assumptions.
            let adapter = unsafe { std::ptr::read_unaligned(cur) };

            let adapter_guid = read_cstr_in_buf(adapter.AdapterName.0, buf_start, buf_end);
            let friendly_name = read_cwstr_in_buf(adapter.FriendlyName.0, buf_start, buf_end);
            let desc_raw = read_cwstr_in_buf(adapter.Description.0, buf_start, buf_end);
            let description = (!desc_raw.is_empty()).then_some(desc_raw);

            let mac_address = (adapter.PhysicalAddressLength == 6).then(|| {
                format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    adapter.PhysicalAddress[0],
                    adapter.PhysicalAddress[1],
                    adapter.PhysicalAddress[2],
                    adapter.PhysicalAddress[3],
                    adapter.PhysicalAddress[4],
                    adapter.PhysicalAddress[5]
                )
            });

            let mut ip_addresses = Vec::new();
            let mut seen_ips = HashSet::new();
            let mut ua_ptr = adapter.FirstUnicastAddress.cast_const();
            while !ua_ptr.is_null() {
                if !in_buf_range(
                    ua_ptr as usize,
                    size_of::<IP_ADAPTER_UNICAST_ADDRESS_LH>(),
                    buf_start,
                    buf_end,
                ) {
                    break;
                }
                // SAFETY: `ua_ptr` is bounds-checked inside `buf`.
                let ua = unsafe { std::ptr::read_unaligned(ua_ptr) };
                let sa_ptr = ua.Address.lpSockaddr;
                let sa_len = ua.Address.iSockaddrLength;

                if !sa_ptr.is_null()
                    && sa_len >= size_of::<ADDRESS_FAMILY>() as i32
                    && in_buf_range(sa_ptr as usize, sa_len as usize, buf_start, buf_end)
                {
                    // SAFETY: `sa_ptr..sa_ptr+sa_len` lies inside `buf` and covers `sa_family`.
                    let family = unsafe { std::ptr::addr_of!((*sa_ptr).sa_family).read_unaligned() };
                    if family == AF_INET
                        && sa_len >= size_of::<SOCKADDR_IN>() as i32
                        && in_buf_range(sa_ptr as usize, size_of::<SOCKADDR_IN>(), buf_start, buf_end)
                    {
                        // SAFETY: `sa_family == AF_INET` and `SOCKADDR_IN` fits inside `buf`.
                        let sa_in = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN>()) };
                        let ip = IpAddr::V4(Ipv4Addr::from(
                            unsafe { sa_in.sin_addr.S_un.S_addr }.to_ne_bytes(),
                        ));
                        if seen_ips.insert(ip) {
                            ip_addresses.push(ip.to_string());
                        }
                    } else if family == AF_INET6
                        && sa_len >= size_of::<SOCKADDR_IN6>() as i32
                        && in_buf_range(
                            sa_ptr as usize,
                            size_of::<SOCKADDR_IN6>(),
                            buf_start,
                            buf_end,
                        )
                    {
                        // SAFETY: `sa_family == AF_INET6` and `SOCKADDR_IN6` fits inside `buf`.
                        let sa_in6 =
                            unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN6>()) };
                        let ip = IpAddr::V6(Ipv6Addr::from(unsafe { sa_in6.sin6_addr.u.Byte }));
                        if seen_ips.insert(ip) {
                            ip_addresses.push(ip.to_string());
                        }
                    }
                }

                ua_ptr = ua.Next.cast_const();
            }

            let resolved_friendly = if !friendly_name.is_empty() {
                friendly_name
            } else if let Some(d) = &description {
                d.clone()
            } else {
                adapter_guid.clone()
            };

            adapters.push(LocalAdapterMeta {
                adapter_guid,
                friendly_name: resolved_friendly,
                description,
                mac_address,
                is_up: adapter.OperStatus == IfOperStatusUp,
                is_loopback: adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                ip_addresses,
            });

            cur = adapter.Next.cast_const();
        }

        Ok(adapters)
    }

    fn read_cstr_in_buf(ptr: *const u8, buf_start: usize, buf_end: usize) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end {
            return String::new();
        }
        let max_len = buf_end - addr;
        // SAFETY: `addr..buf_end` is within the allocated `buf`.
        let slice = unsafe { std::slice::from_raw_parts(ptr, max_len) };
        let len = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        String::from_utf8_lossy(&slice[..len]).trim().to_string()
    }

    fn read_cwstr_in_buf(ptr: *const u16, buf_start: usize, buf_end: usize) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let addr = ptr as usize;
        if addr < buf_start || addr >= buf_end {
            return String::new();
        }
        let max_units = (buf_end - addr) / size_of::<u16>();
        let mut units = Vec::new();
        for idx in 0..max_units {
            // SAFETY: Each `u16` read stays strictly within `[buf_start, buf_end)`; `read_unaligned` handles arbitrary alignment.
            let ch = unsafe { ptr.add(idx).read_unaligned() };
            if ch == 0 {
                break;
            }
            units.push(ch);
        }
        String::from_utf16_lossy(&units).trim().to_string()
    }

    type ProcMetaMap = HashMap<u32, (Option<String>, Option<String>)>;

    fn collect_processes(
        session_id: &str,
        observed_at_ns: i64,
    ) -> Result<(Vec<ProcessRecord>, ProcMetaMap), CoreError> {
        // SAFETY: `CreateToolhelp32Snapshot` returns an owned snapshot handle or an OS error.
        let snapshot = OwnedHandle(
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
                .map_err(|e| CoreError::Platform(format!("CreateToolhelp32Snapshot failed: {e}")))?,
        );

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        // SAFETY: `snapshot.0` is valid and `entry.dwSize` is initialized to `size_of::<PROCESSENTRY32W>()`.
        if let Err(err) = unsafe { Process32FirstW(snapshot.0, &mut entry) } {
            if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) {
                return Ok((Vec::new(), HashMap::new()));
            }
            return Err(CoreError::Platform(format!(
                "Process32FirstW failed: {err}"
            )));
        }

        let mut processes = Vec::new();
        let mut proc_map = HashMap::new();

        loop {
            let pid = entry.th32ProcessID;
            let raw_name = utf16_z_to_string(&entry.szExeFile);
            // Access-denied on SYSTEM/PPL processes cleanly yields `None` without failing telemetry.
            let exe_path = query_process_image_path(pid);
            let name = if !raw_name.is_empty() {
                Some(raw_name)
            } else {
                exe_path
                    .as_deref()
                    .and_then(|p| Path::new(p).file_name())
                    .map(|n| n.to_string_lossy().into_owned())
            };
            let parent_pid = (entry.th32ParentProcessID != 0).then_some(entry.th32ParentProcessID);
            let confidence = if exe_path.is_some() {
                Confidence::Exact
            } else {
                Confidence::Verified
            };

            if pid != 0 {
                proc_map.insert(pid, (name.clone(), exe_path.clone()));
            }

            processes.push(ProcessRecord {
                record_id: Uuid::new_v4().to_string(),
                session_id: session_id.to_string(),
                pid,
                parent_pid,
                exe_path: exe_path.clone(),
                name,
                username: None,
                first_seen_ns: observed_at_ns,
                last_seen_ns: observed_at_ns,
                source: "iphelper".to_string(),
                confidence,
            });

            // SAFETY: `snapshot.0` and `entry` remain valid for iteration until `ERROR_NO_MORE_FILES`.
            if let Err(err) = unsafe { Process32NextW(snapshot.0, &mut entry) } {
                if WIN32_ERROR::from_error(&err) == Some(ERROR_NO_MORE_FILES) {
                    break;
                }
                return Err(CoreError::Platform(format!("Process32NextW failed: {err}")));
            }
        }

        Ok((processes, proc_map))
    }

    fn query_process_image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: Requesting minimal limited-query access; protected/SYSTEM PIDs simply return Err and map to None.
        let handle = OwnedHandle(
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?,
        );

        let mut cap = 1024usize;
        for _ in 0..6 {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` has `len` writable UTF-16 elements and `handle.0` is an open process handle.
            match unsafe {
                QueryFullProcessImageNameW(
                    handle.0,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            } {
                Ok(()) => {
                    let s = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
                    return (!s.is_empty()).then_some(s);
                }
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_INSUFFICIENT_BUFFER) => {
                    cap = cap.saturating_mul(2).min(32_768);
                }
                Err(_) => return None,
            }
        }
        None
    }

    fn collect_tcp_v4(
        proc_map: &ProcMetaMap,
        observed_at_ns: i64,
        out: &mut Vec<SocketSnapshot>,
    ) -> Result<(), CoreError> {
        let buf = query_ip_helper_table(false, |ptr, size| unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                false,
                u32::from(AF_INET.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        })?;
        if buf.is_empty() {
            return Ok(());
        }

        let rows: &[MIB_TCPROW_OWNER_PID] =
            read_mib_table_rows(&buf, offset_of!(MIB_TCPTABLE_OWNER_PID, table))?;

        for row in rows {
            let is_listen = row.dwState == MIB_TCP_STATE_LISTEN.0 as u32;
            out.push(make_socket_snapshot(
                proc_map,
                observed_at_ns,
                "TCP",
                ipv4_from_be_dword(row.dwLocalAddr),
                port_from_be_dword(row.dwLocalPort),
                (!is_listen).then(|| ipv4_from_be_dword(row.dwRemoteAddr)),
                (!is_listen).then(|| port_from_be_dword(row.dwRemotePort)),
                Some(tcp_state_str(row.dwState).to_string()),
                row.dwOwningPid,
            ));
        }
        Ok(())
    }

    fn collect_tcp_v6(
        proc_map: &ProcMetaMap,
        observed_at_ns: i64,
        out: &mut Vec<SocketSnapshot>,
    ) -> Result<(), CoreError> {
        let buf = query_ip_helper_table(true, |ptr, size| unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                false,
                u32::from(AF_INET6.0),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        })?;
        if buf.is_empty() {
            return Ok(());
        }

        let rows: &[MIB_TCP6ROW_OWNER_PID] =
            read_mib_table_rows(&buf, offset_of!(MIB_TCP6TABLE_OWNER_PID, table))?;

        for row in rows {
            let is_listen = row.dwState == MIB_TCP_STATE_LISTEN.0 as u32;
            out.push(make_socket_snapshot(
                proc_map,
                observed_at_ns,
                "TCP",
                Ipv6Addr::from(row.ucLocalAddr).to_string(),
                port_from_be_dword(row.dwLocalPort),
                (!is_listen).then(|| Ipv6Addr::from(row.ucRemoteAddr).to_string()),
                (!is_listen).then(|| port_from_be_dword(row.dwRemotePort)),
                Some(tcp_state_str(row.dwState).to_string()),
                row.dwOwningPid,
            ));
        }
        Ok(())
    }

    fn collect_udp_v4(
        proc_map: &ProcMetaMap,
        observed_at_ns: i64,
        out: &mut Vec<SocketSnapshot>,
    ) -> Result<(), CoreError> {
        let buf = query_ip_helper_table(false, |ptr, size| unsafe {
            GetExtendedUdpTable(
                ptr,
                size,
                false,
                u32::from(AF_INET.0),
                UDP_TABLE_OWNER_PID,
                0,
            )
        })?;
        if buf.is_empty() {
            return Ok(());
        }

        let rows: &[MIB_UDPROW_OWNER_PID] =
            read_mib_table_rows(&buf, offset_of!(MIB_UDPTABLE_OWNER_PID, table))?;

        for row in rows {
            out.push(make_socket_snapshot(
                proc_map,
                observed_at_ns,
                "UDP",
                ipv4_from_be_dword(row.dwLocalAddr),
                port_from_be_dword(row.dwLocalPort),
                None,
                None,
                None,
                row.dwOwningPid,
            ));
        }
        Ok(())
    }

    fn collect_udp_v6(
        proc_map: &ProcMetaMap,
        observed_at_ns: i64,
        out: &mut Vec<SocketSnapshot>,
    ) -> Result<(), CoreError> {
        let buf = query_ip_helper_table(true, |ptr, size| unsafe {
            GetExtendedUdpTable(
                ptr,
                size,
                false,
                u32::from(AF_INET6.0),
                UDP_TABLE_OWNER_PID,
                0,
            )
        })?;
        if buf.is_empty() {
            return Ok(());
        }

        let rows: &[MIB_UDP6ROW_OWNER_PID] =
            read_mib_table_rows(&buf, offset_of!(MIB_UDP6TABLE_OWNER_PID, table))?;

        for row in rows {
            out.push(make_socket_snapshot(
                proc_map,
                observed_at_ns,
                "UDP",
                Ipv6Addr::from(row.ucLocalAddr).to_string(),
                port_from_be_dword(row.dwLocalPort),
                None,
                None,
                None,
                row.dwOwningPid,
            ));
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn make_socket_snapshot(
        proc_map: &ProcMetaMap,
        observed_at_ns: i64,
        protocol: &str,
        local_ip: String,
        local_port: u16,
        remote_ip: Option<String>,
        remote_port: Option<u16>,
        state: Option<String>,
        owning_pid: u32,
    ) -> SocketSnapshot {
        let pid = (owning_pid != 0).then_some(owning_pid);
        let (process_name, exe_path) = pid
            .and_then(|id| proc_map.get(&id))
            .map(|(n, e)| (n.clone(), e.clone()))
            .unwrap_or((None, None));
        SocketSnapshot {
            protocol: protocol.to_string(),
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            pid,
            process_name,
            exe_path,
            observed_at_ns,
            source: "iphelper".to_string(),
            confidence: if pid.is_some() {
                Confidence::Exact
            } else {
                Confidence::Unknown
            },
        }
    }

    fn query_ip_helper_table<F>(
        ignore_not_supported: bool,
        mut fetch: F,
    ) -> Result<Vec<u64>, CoreError>
    where
        F: FnMut(Option<*mut c_void>, *mut u32) -> u32,
    {
        let mut size: u32 = 0;
        let first_rc = fetch(None, &mut size);
        if ignore_not_supported && first_rc == ERROR_NOT_SUPPORTED.0 {
            return Ok(Vec::new());
        }
        if first_rc != NO_ERROR.0 && first_rc != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(CoreError::Platform(format!(
                "IP Helper table size query failed with Win32 error {first_rc}"
            )));
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        for _ in 0..TABLE_QUERY_MAX_ATTEMPTS {
            let word_len = (size as usize).div_ceil(size_of::<u64>()).max(1);
            let mut buf = vec![0u64; word_len];
            let mut actual_size = (buf.len() * size_of::<u64>()) as u32;
            let rc = fetch(Some(buf.as_mut_ptr().cast()), &mut actual_size);
            if rc == NO_ERROR.0 {
                return Ok(buf);
            }
            if ignore_not_supported && rc == ERROR_NOT_SUPPORTED.0 {
                return Ok(Vec::new());
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 {
                size = actual_size.max(size.saturating_mul(2));
                continue;
            }
            return Err(CoreError::Platform(format!(
                "IP Helper table query failed with Win32 error {rc}"
            )));
        }

        Err(CoreError::Platform(
            "IP Helper table query exceeded buffer retry limit".to_string(),
        ))
    }

    pub(super) fn read_mib_table_rows<R>(
        buf: &[u64],
        row_offset: usize,
    ) -> Result<&[R], CoreError> {
        let buf_bytes = std::mem::size_of_val(buf);
        if buf_bytes < size_of::<u32>() {
            return Err(CoreError::Platform(format!(
                "MIB table buffer smaller than 4-byte count header: {buf_bytes} bytes"
            )));
        }

        // SAFETY: `buf` is 8-byte aligned and contains at least `size_of::<u32>()` bytes.
        let count = unsafe { std::ptr::read(buf.as_ptr().cast::<u32>()) } as usize;
        if count == 0 {
            return Ok(&[]);
        }

        if row_offset < size_of::<u32>() || !row_offset.is_multiple_of(align_of::<R>()) {
            return Err(CoreError::Platform(format!(
                "Invalid MIB table row offset {row_offset} for alignment {}",
                align_of::<R>()
            )));
        }
        let needed = count
            .checked_mul(size_of::<R>())
            .and_then(|n| row_offset.checked_add(n))
            .ok_or_else(|| CoreError::Platform("MIB table size overflow".to_string()))?;
        if needed > buf_bytes {
            return Err(CoreError::Platform(format!(
                "MIB table buffer truncated: need {needed} bytes, got {buf_bytes}"
            )));
        }
        // SAFETY: `row_offset` is aligned for `R` and `needed <= buf_bytes` guarantees `count` initialized `R` entries within `buf`.
        let first_row = unsafe { buf.as_ptr().cast::<u8>().add(row_offset).cast::<R>() };
        Ok(unsafe { std::slice::from_raw_parts(first_row, count) })
    }

    fn in_buf_range(addr: usize, len: usize, buf_start: usize, buf_end: usize) -> bool {
        addr >= buf_start && addr.checked_add(len).is_some_and(|end| end <= buf_end)
    }

    fn ipv4_from_be_dword(addr: u32) -> String {
        Ipv4Addr::from(addr.to_ne_bytes()).to_string()
    }

    fn port_from_be_dword(port: u32) -> u16 {
        let bytes = port.to_ne_bytes();
        u16::from_be_bytes([bytes[0], bytes[1]])
    }

    fn tcp_state_str(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RCVD",
            5 => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    fn oper_status_str(status: IF_OPER_STATUS) -> &'static str {
        if status == IfOperStatusUp {
            "Up"
        } else if status == IfOperStatusDown {
            "Down"
        } else if status == IfOperStatusTesting {
            "Testing"
        } else if status == IfOperStatusDormant {
            "Dormant"
        } else if status == IfOperStatusNotPresent {
            "NotPresent"
        } else if status == IfOperStatusLowerLayerDown {
            "LowerLayerDown"
        } else {
            "Unknown"
        }
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end]).trim().to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn unprivileged_ip_helper_returns_process_map_and_if_table() {
        // Bind temporary loopback TCP & UDP sockets owned by the current test process so
        // GetExtendedTcpTable and GetExtendedUdpTable observe sockets owned by std::process::id().
        let tcp_listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback TCP");
        let tcp_port = tcp_listener.local_addr().expect("tcp local addr").port();
        let udp_socket = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral loopback UDP");
        let udp_port = udp_socket.local_addr().expect("udp local addr").port();

        let (sockets, processes) = poll_sockets_and_processes_for_session("sess-telemetry")
            .expect("poll_sockets_and_processes should succeed");
        let current_pid = std::process::id();

        assert!(
            !processes.is_empty(),
            "processes must be non-empty on Windows"
        );
        let self_proc = processes
            .iter()
            .find(|p| p.pid == current_pid)
            .expect("current test PID must appear in Toolhelp process list");
        assert_eq!(self_proc.session_id, "sess-telemetry");
        assert_eq!(self_proc.source, "iphelper");
        assert!(self_proc.name.is_some());
        assert!(self_proc.exe_path.is_some());

        assert!(
            sockets.iter().any(|s| {
                s.protocol == "TCP"
                    && s.local_ip == "127.0.0.1"
                    && s.local_port == tcp_port
                    && s.remote_ip.is_none()
                    && s.remote_port.is_none()
                    && s.state.as_deref() == Some("LISTEN")
                    && s.pid == Some(current_pid)
                    && s.source == "iphelper"
            }),
            "expected bound loopback TCP listener on port {tcp_port} for PID {current_pid}"
        );
        assert!(
            sockets.iter().any(|s| {
                s.protocol == "UDP"
                    && s.local_ip == "127.0.0.1"
                    && s.local_port == udp_port
                    && s.pid == Some(current_pid)
                    && s.source == "iphelper"
            }),
            "expected bound loopback UDP socket on port {udp_port} for PID {current_pid}"
        );
        drop(tcp_listener);
        drop(udp_socket);

        let counters =
            poll_interface_counters().expect("poll_interface_counters should succeed unprivileged");
        assert!(
            !counters.is_empty(),
            "GetIfTable2 must return at least one interface"
        );
        assert!(counters.iter().all(|c| c.source == "iphelper_if_table"));
        assert!(counters.iter().all(|c| !c.alias.trim().is_empty()));

        let (ips, macs) =
            list_local_ips_and_macs().expect("list_local_ips_and_macs should succeed");
        assert!(
            ips.contains(&IpAddr::from([127, 0, 0, 1])),
            "local IPs should include 127.0.0.1: {ips:?}"
        );
        assert!(
            macs.iter()
                .all(|m| m.len() == 17 && m.chars().filter(|&c| c == ':').count() == 5),
            "MAC addresses must be colon-separated hex: {macs:?}"
        );

        let metas = list_local_adapter_metadata()
            .expect("list_local_adapter_metadata should succeed unprivileged");
        assert!(!metas.is_empty(), "expected at least 1 local adapter metadata entry");
        assert!(metas.iter().all(|m| !m.friendly_name.trim().is_empty()));
    }

    #[cfg(windows)]
    #[test]
    fn read_mib_table_rows_handles_empty_short_and_truncated_buffers_safely() {
        use std::mem::{offset_of, size_of};
        use windows::Win32::NetworkManagement::IpHelper::{
            MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
            MIB_TCPTABLE_OWNER_PID,
        };

        // 8-byte buffer with num_entries == 0 is smaller than MIB_TCPTABLE_OWNER_PID (28B)
        // and MIB_TCP6TABLE_OWNER_PID (60B), yet must safely yield an empty slice.
        let empty_table = [0u64; 1];
        let v4_rows = win_impl::read_mib_table_rows::<MIB_TCPROW_OWNER_PID>(
            &empty_table,
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
        )
        .expect("0-entry 8-byte buffer must succeed for TCP v4");
        assert!(v4_rows.is_empty());

        let v6_rows = win_impl::read_mib_table_rows::<MIB_TCP6ROW_OWNER_PID>(
            &empty_table,
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        )
        .expect("0-entry 8-byte buffer must succeed for TCP v6");
        assert!(v6_rows.is_empty());

        // Buffer smaller than 4-byte count header must error cleanly.
        assert!(matches!(
            win_impl::read_mib_table_rows::<MIB_TCPROW_OWNER_PID>(
                &[],
                offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            ),
            Err(CoreError::Platform(_))
        ));

        // Truncated count (claims 5 rows in an 8-byte buffer) must error cleanly.
        let truncated = [5u64; 1];
        assert!(matches!(
            win_impl::read_mib_table_rows::<MIB_TCPROW_OWNER_PID>(
                &truncated,
                offset_of!(MIB_TCPTABLE_OWNER_PID, table),
            ),
            Err(CoreError::Platform(_))
        ));

        // Valid 1-row buffer returns exact decoded row.
        let row_offset = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let words = (row_offset + size_of::<MIB_TCPROW_OWNER_PID>()).div_ceil(size_of::<u64>());
        let mut valid_buf = vec![0u64; words];
        let sample = MIB_TCPROW_OWNER_PID {
            dwState: 2,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: u32::from_ne_bytes([0x1f, 0x90, 0, 0]),
            dwRemoteAddr: 0,
            dwRemotePort: 0,
            dwOwningPid: 4242,
        };
        unsafe {
            std::ptr::write(valid_buf.as_mut_ptr().cast::<u32>(), 1);
            std::ptr::write(
                valid_buf
                    .as_mut_ptr()
                    .cast::<u8>()
                    .add(row_offset)
                    .cast::<MIB_TCPROW_OWNER_PID>(),
                sample,
            );
        }
        let parsed = win_impl::read_mib_table_rows::<MIB_TCPROW_OWNER_PID>(&valid_buf, row_offset)
            .expect("1-row buffer must parse");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].dwOwningPid, 4242);
    }
}
