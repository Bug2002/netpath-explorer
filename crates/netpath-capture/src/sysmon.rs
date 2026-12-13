//! Windows Sysmon Event Log (`Microsoft-Windows-Sysmon/Operational`) subscriber and XML parser.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use netpath_core::{CoreError, PipeEvent, SysmonEvent, SysmonEventKind};
use tokio::sync::mpsc;

const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
const SYSMON_XPATH_QUERY: &str = "*[System[(EventID=1 or EventID=3 or EventID=22)]]";

/// Active or degraded Windows Sysmon subscription handle.
pub struct SysmonSubscription {
    status: String,
    #[cfg(windows)]
    _guard: Option<win_impl::WinSysmonGuard>,
}

impl SysmonSubscription {
    /// Honest human-readable Sysmon availability status (`"Active"`, `"Disabled"`,
    /// `"Unavailable — requires Administrator"`, `"Unavailable — Sysmon channel not found"`, etc.).
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Returns `true` if a live `EvtSubscribe` subscription is currently active.
    #[cfg(test)]
    pub fn is_active(&self) -> bool {
        #[cfg(windows)]
        {
            self._guard.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

/// Attempts to subscribe to `Microsoft-Windows-Sysmon/Operational` for Event IDs 1, 3, and 22.
///
/// Never fails or aborts Npcap capture when unprivileged or when Sysmon is absent; instead,
/// returns a degraded [`SysmonSubscription`] whose [`SysmonSubscription::status`] reports
/// `"Unavailable — requires Administrator"` (on `ERROR_ACCESS_DENIED`),
/// `"Unavailable — Sysmon channel not found"` (when elevated and channel is absent), or the error.
pub fn start_sysmon_subscription(
    tx: mpsc::Sender<SysmonEvent>,
    error_tx: mpsc::Sender<PipeEvent>,
    channel_dropped: Arc<AtomicU64>,
) -> SysmonSubscription {
    #[cfg(windows)]
    {
        win_impl::start_sysmon_subscription(tx, error_tx, channel_dropped)
    }
    #[cfg(not(windows))]
    {
        let _ = (tx, error_tx, channel_dropped);
        SysmonSubscription {
            status: "Unavailable — Windows Event Log only".to_string(),
        }
    }
}

/// Returns `true` if the current Windows process holds an elevated Administrator token.
pub fn is_process_elevated() -> bool {
    #[cfg(windows)]
    {
        win_impl::is_process_elevated()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Maps Win32 `EvtSubscribe` failure codes and privilege level into an honest status string.
pub fn classify_sysmon_subscribe_error(
    win32_code: u32,
    elevated: bool,
    display_err: &str,
) -> String {
    const WIN32_ACCESS_DENIED: u32 = 5;
    const WIN32_EVT_CHANNEL_NOT_FOUND: u32 = 15007;

    match win32_code {
        WIN32_ACCESS_DENIED => "Unavailable — requires Administrator".to_string(),
        WIN32_EVT_CHANNEL_NOT_FOUND => {
            if elevated {
                "Unavailable — Sysmon channel not found".to_string()
            } else {
                "Unavailable — requires Administrator".to_string()
            }
        }
        _ => format!("Unavailable — {display_err}"),
    }
}

/// Formats a Win32 error delivered via `EvtSubscribeActionError` for non-fatal reporting.
pub fn format_sysmon_action_error(raw_code: isize) -> String {
    format!("Sysmon subscription reported Win32 error code {raw_code}")
}

/// Parses a rendered Windows Event XML payload for Sysmon Event IDs 1 (`ProcessCreate`),
/// 3 (`NetworkConnect`), and 22 (`DnsQuery`).
///
/// Returns `Ok(None)` for valid non-target event IDs, `None` for missing/`"-"` optional fields,
/// and `Err(CoreError::Parse(_))` for malformed XML missing `<Event>` or `<EventID>`.
pub fn parse_sysmon_xml(xml: &str) -> Result<Option<SysmonEvent>, CoreError> {
    if !xml.contains("<Event") {
        return Err(CoreError::Parse(
            "Sysmon XML missing <Event> root element".to_string(),
        ));
    }

    let event_id_raw = extract_element_text(xml, "EventID").ok_or_else(|| {
        CoreError::Parse("Sysmon XML missing <EventID> element".to_string())
    })?;
    let event_id: u16 = event_id_raw.trim().parse().map_err(|_| {
        CoreError::Parse(format!("Invalid Sysmon <EventID> value: '{event_id_raw}'"))
    })?;

    let kind = match event_id {
        1 => SysmonEventKind::ProcessCreate,
        3 => SysmonEventKind::NetworkConnect,
        22 => SysmonEventKind::DnsQuery,
        _ => return Ok(None),
    };

    let system_time_attr = extract_tag_attribute(xml, "TimeCreated", "SystemTime");
    let data_map = extract_event_data(xml);

    let timestamp_ns = system_time_attr
        .as_deref()
        .and_then(parse_utc_timestamp_ns)
        .or_else(|| {
            data_map
                .get("UtcTime")
                .map(String::as_str)
                .and_then(parse_utc_timestamp_ns)
        })
        .unwrap_or(0);

    let get_opt = |key: &str| -> Option<String> {
        data_map
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "-")
            .map(ToString::to_string)
    };

    let pid = get_opt("ProcessId").and_then(|v| v.parse::<u32>().ok());
    let parent_pid = get_opt("ParentProcessId").and_then(|v| v.parse::<u32>().ok());
    let image = get_opt("Image");
    let parent_image = get_opt("ParentImage");
    let user = get_opt("User");
    let protocol = get_opt("Protocol").map(|p| p.to_ascii_uppercase());
    let src_ip = get_opt("SourceIp");
    let src_port = get_opt("SourcePort").and_then(|v| v.parse::<u16>().ok());
    let dst_ip = get_opt("DestinationIp");
    let dst_port = get_opt("DestinationPort").and_then(|v| v.parse::<u16>().ok());
    let query_name = get_opt("QueryName");
    let query_status = get_opt("QueryStatus").and_then(|v| parse_u32_dec_or_hex(&v));
    let query_results = get_opt("QueryResults")
        .map(|raw| {
            raw.split(';')
                .map(str::trim)
                .filter(|item| !item.is_empty() && *item != "-")
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    Ok(Some(SysmonEvent {
        event_id,
        kind,
        timestamp_ns,
        pid,
        parent_pid,
        image,
        parent_image,
        user,
        protocol,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        query_name,
        query_status,
        query_results,
    }))
}

fn parse_u32_dec_or_hex(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex_body) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex_body, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

fn extract_element_text(xml: &str, tag_name: &str) -> Option<String> {
    let open_pat = format!("<{tag_name}");
    let start = xml.find(&open_pat)?;
    let after_name = start + open_pat.len();
    let next_byte = xml.as_bytes().get(after_name).copied()?;
    if next_byte != b'>' && !next_byte.is_ascii_whitespace() {
        return None;
    }
    let (tag_end, self_closing) = find_tag_end(xml, start)?;
    if self_closing {
        return Some(String::new());
    }
    let close_pat = format!("</{tag_name}>");
    let content_start = tag_end + 1;
    let rel_end = xml[content_start..].find(&close_pat)?;
    let raw_inner = &xml[content_start..content_start + rel_end];
    Some(decode_xml_text(raw_inner))
}

fn extract_tag_attribute(xml: &str, tag_name: &str, attr_name: &str) -> Option<String> {
    let open_pat = format!("<{tag_name}");
    let mut search_from = 0usize;
    while let Some(rel_idx) = xml[search_from..].find(&open_pat) {
        let idx = search_from + rel_idx;
        let after_name = idx + open_pat.len();
        let next_byte = xml.as_bytes().get(after_name).copied()?;
        if next_byte == b'>' || next_byte == b'/' || next_byte.is_ascii_whitespace() {
            let (tag_end, _) = find_tag_end(xml, idx)?;
            let tag_slice = &xml[after_name..tag_end];
            if let Some(val) = find_attr_value(tag_slice, attr_name) {
                return Some(val);
            }
            search_from = tag_end + 1;
        } else {
            search_from = after_name;
        }
    }
    None
}

fn extract_event_data(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cursor = 0usize;

    while let Some(rel_idx) = xml[cursor..].find("<Data") {
        let tag_start = cursor + rel_idx;
        let after_name = tag_start + "<Data".len();
        let Some(next_byte) = xml.as_bytes().get(after_name).copied() else {
            break;
        };
        if next_byte != b'>' && next_byte != b'/' && !next_byte.is_ascii_whitespace() {
            cursor = after_name;
            continue;
        }
        let Some((tag_end, self_closing)) = find_tag_end(xml, tag_start) else {
            break;
        };
        let attr_slice = &xml[after_name..tag_end];
        let name = find_attr_value(attr_slice, "Name");

        if self_closing {
            if let Some(key) = name {
                map.insert(key, String::new());
            }
            cursor = tag_end + 1;
            continue;
        }

        let content_start = tag_end + 1;
        let Some(rel_close) = xml[content_start..].find("</Data>") else {
            break;
        };
        let raw_val = &xml[content_start..content_start + rel_close];
        if let Some(key) = name {
            map.insert(key, decode_xml_text(raw_val));
        }
        cursor = content_start + rel_close + "</Data>".len();
    }

    map
}

fn find_tag_end(xml: &str, tag_start: usize) -> Option<(usize, bool)> {
    let bytes = xml.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = tag_start;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                } else if b == b'>' {
                    let self_closing = i > tag_start && bytes[i - 1] == b'/';
                    return Some((i, self_closing));
                }
            }
        }
        i += 1;
    }
    None
}

fn find_attr_value(attrs: &str, target: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let quote = bytes[i];
        if quote != b'\'' && quote != b'"' {
            continue;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let raw_val = &attrs[val_start..i];
        i += 1; // skip closing quote
        if attr_name == target {
            return Some(decode_xml_entities(raw_val));
        }
    }
    None
}

fn decode_xml_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("<![CDATA[") && trimmed.ends_with("]]>") && trimmed.len() >= 12 {
        return trimmed[9..trimmed.len() - 3].to_string();
    }
    decode_xml_entities(raw)
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            let decoded_char = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded_char {
                out.push(ch);
                rest = &after_amp[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    out
}

fn parse_utc_timestamp_ns(raw: &str) -> Option<i64> {
    let trimmed = raw.trim().trim_end_matches('Z');
    let (date_part, time_part) = trimmed
        .split_once('T')
        .or_else(|| trimmed.split_once(' '))?;

    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: u32 = date_iter.next()?.parse().ok()?;
    let day: u32 = date_iter.next()?.parse().ok()?;
    if date_iter.next().is_some() || year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hms_part, frac_part) = match time_part.split_once('.') {
        Some((hms, frac)) => (hms, Some(frac)),
        None => (time_part, None),
    };
    let mut hms_iter = hms_part.split(':');
    let hour: i64 = hms_iter.next()?.parse().ok()?;
    let min: i64 = hms_iter.next()?.parse().ok()?;
    let sec: i64 = hms_iter.next()?.parse().ok()?;
    if hms_iter.next().is_some() || !(0..24).contains(&hour) || !(0..60).contains(&min) || !(0..60).contains(&sec) {
        return None;
    }

    let frac_ns: i64 = match frac_part {
        Some(f) => {
            let digits: String = f.chars().take(9).take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                0
            } else {
                let mut val: i64 = digits.parse().ok()?;
                for _ in digits.len()..9 {
                    val *= 10;
                }
                val
            }
        }
        None => 0,
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)?;
    total_secs.checked_mul(1_000_000_000)?.checked_add(frac_ns)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn current_epoch_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, WIN32_ERROR,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::EventLog::{
        EvtClose, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver,
        EvtSubscribeActionError, EvtSubscribeToFutureEvents, EVT_HANDLE,
        EVT_SUBSCRIBE_NOTIFY_ACTION,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct SysmonCallbackContext {
        closed: AtomicBool,
        tx: mpsc::Sender<SysmonEvent>,
        error_tx: mpsc::Sender<PipeEvent>,
        channel_dropped: Arc<AtomicU64>,
    }

    pub(super) struct WinSysmonGuard {
        handle: EVT_HANDLE,
        raw_ctx: *const SysmonCallbackContext,
        context: Arc<SysmonCallbackContext>,
    }

    // SAFETY: `EVT_HANDLE` is an opaque Win32 event subscription handle closed once on drop,
    // and `SysmonCallbackContext` is `Send + Sync`.
    unsafe impl Send for WinSysmonGuard {}

    impl Drop for WinSysmonGuard {
        fn drop(&mut self) {
            self.context.closed.store(true, Ordering::SeqCst);
            // SAFETY: `self.handle` is a valid EVT_HANDLE acquired from `EvtSubscribe`;
            // `EvtClose` waits for active callbacks before returning.
            unsafe {
                let _ = EvtClose(self.handle);
                drop(Arc::from_raw(self.raw_ctx));
            }
        }
    }

    pub(super) fn is_process_elevated() -> bool {
        let mut token_handle = HANDLE::default();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token_handle` receives an owned token handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) }.is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token_handle,
                TokenElevation,
                Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        }
        .is_ok();
        unsafe {
            let _ = CloseHandle(token_handle);
        }
        ok && elevation.TokenIsElevated != 0
    }

    pub(super) fn start_sysmon_subscription(
        tx: mpsc::Sender<SysmonEvent>,
        error_tx: mpsc::Sender<PipeEvent>,
        channel_dropped: Arc<AtomicU64>,
    ) -> SysmonSubscription {
        let channel_w: Vec<u16> = SYSMON_CHANNEL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let query_w: Vec<u16> = SYSMON_XPATH_QUERY
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let context = Arc::new(SysmonCallbackContext {
            closed: AtomicBool::new(false),
            tx,
            error_tx,
            channel_dropped,
        });
        let raw_ctx = Arc::into_raw(Arc::clone(&context));

        // SAFETY: UTF-16 buffers remain null-terminated for the call, and `raw_ctx` stays valid
        // until after `EvtClose` completes in `WinSysmonGuard::drop` (or reclaimed on error below).
        let sub_res = unsafe {
            EvtSubscribe(
                None,
                None,
                PCWSTR(channel_w.as_ptr()),
                PCWSTR(query_w.as_ptr()),
                None,
                Some(raw_ctx.cast::<c_void>()),
                Some(sysmon_callback),
                EvtSubscribeToFutureEvents.0,
            )
        };

        match sub_res {
            Ok(handle) => SysmonSubscription {
                status: "Active".to_string(),
                _guard: Some(WinSysmonGuard {
                    handle,
                    raw_ctx,
                    context,
                }),
            },
            Err(err) => {
                // SAFETY: `EvtSubscribe` failed so no callback was registered; reclaim leaked Arc.
                unsafe {
                    drop(Arc::from_raw(raw_ctx));
                }
                let win32_code = WIN32_ERROR::from_error(&err)
                    .map(|c| c.0)
                    .unwrap_or_else(|| (err.code().0 as u32) & 0xFFFF);
                let status = classify_sysmon_subscribe_error(
                    win32_code,
                    super::is_process_elevated(),
                    &err.to_string(),
                );
                SysmonSubscription {
                    status,
                    _guard: None,
                }
            }
        }
    }

    unsafe extern "system" fn sysmon_callback(
        action: EVT_SUBSCRIBE_NOTIFY_ACTION,
        user_context: *const c_void,
        event: EVT_HANDLE,
    ) -> u32 {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if user_context.is_null() {
                return;
            }
            // SAFETY: `user_context` points to a live `SysmonCallbackContext` while `EvtSubscribe` is active.
            let ctx = unsafe { &*(user_context as *const SysmonCallbackContext) };
            if ctx.closed.load(Ordering::Acquire) {
                return;
            }
            if action == EvtSubscribeActionError {
                let _ = ctx.error_tx.try_send(PipeEvent::Error {
                    message: format_sysmon_action_error(event.0),
                    fatal: false,
                });
                return;
            }
            if action != EvtSubscribeActionDeliver || event.is_invalid() {
                return;
            }
            if let Some(xml) = render_event_xml(event) {
                if let Ok(Some(mut parsed)) = parse_sysmon_xml(&xml) {
                    if parsed.timestamp_ns == 0 {
                        parsed.timestamp_ns = current_epoch_ns();
                    }
                    if ctx.tx.try_send(parsed).is_err() {
                        ctx.channel_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
        0
    }

    fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
        let mut buf: Vec<u16> = vec![0u16; 2048];
        let mut buffer_used: u32 = 0;
        let mut property_count: u32 = 0;

        for _ in 0..3 {
            let cap_bytes = (buf.len() * size_of::<u16>()) as u32;
            // SAFETY: `buf` is writable for `cap_bytes` bytes and `event` is a valid EVT_HANDLE.
            let res = unsafe {
                EvtRender(
                    None,
                    event,
                    EvtRenderEventXml.0,
                    cap_bytes,
                    Some(buf.as_mut_ptr().cast()),
                    &mut buffer_used,
                    &mut property_count,
                )
            };
            match res {
                Ok(()) => {
                    let units = (buffer_used as usize / size_of::<u16>()).min(buf.len());
                    let end = buf[..units]
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(units);
                    return Some(String::from_utf16_lossy(&buf[..end]));
                }
                Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_INSUFFICIENT_BUFFER) => {
                    let needed_units = (buffer_used as usize).div_ceil(size_of::<u16>()).max(1);
                    buf.resize(needed_units, 0);
                }
                Err(_) => return None,
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sysmon_xml_extracts_event_1_3_and_22() {
        let ev1_xml = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>
    <EventID>1</EventID>
    <TimeCreated SystemTime='2026-12-13T07:10:00.1234567Z'/>
  </System>
  <EventData>
    <Data Name='UtcTime'>2026-12-13 07:10:00.123</Data>
    <Data Name='ProcessId'>4242</Data>
    <Data Name='Image'>C:\Tools\R&amp;D\client.exe</Data>
    <Data Name='CommandLine'>&quot;C:\Tools\R&amp;D\client.exe&quot; --url &lt;test&gt;</Data>
    <Data Name='User'>CORP\Alice &amp; Bob</Data>
    <Data Name='ParentProcessId'>1000</Data>
    <Data Name='ParentImage'>C:\Windows\System32\cmd.exe</Data>
  </EventData>
</Event>"#;

        let ev1 = parse_sysmon_xml(ev1_xml)
            .expect("Event ID 1 XML should parse")
            .expect("Event ID 1 should yield Some");
        assert_eq!(ev1.event_id, 1);
        assert_eq!(ev1.kind, SysmonEventKind::ProcessCreate);
        assert_eq!(ev1.pid, Some(4242));
        assert_eq!(ev1.parent_pid, Some(1000));
        assert_eq!(ev1.image.as_deref(), Some(r"C:\Tools\R&D\client.exe"));
        assert_eq!(
            ev1.parent_image.as_deref(),
            Some(r"C:\Windows\System32\cmd.exe")
        );
        assert_eq!(ev1.user.as_deref(), Some(r"CORP\Alice & Bob"));
        assert_eq!(ev1.protocol, None);
        assert_eq!(ev1.src_ip, None);
        assert_eq!(ev1.query_name, None);
        assert!(ev1.timestamp_ns > 0);

        let ev3_xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
    <EventID>3</EventID>
    <TimeCreated SystemTime="2026-12-13T07:11:00.5000000Z"/>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-12-13 07:11:00.500</Data>
    <Data Name="ProcessId">5150</Data>
    <Data Name="Image">C:\Windows\System32\curl.exe</Data>
    <Data Name="Protocol">tcp</Data>
    <Data Name="SourceIp">10.0.0.5</Data>
    <Data Name="SourcePort">54321</Data>
    <Data Name="DestinationIp">93.184.216.34</Data>
    <Data Name="DestinationHostname">-</Data>
    <Data Name="DestinationPort">443</Data>
  </EventData>
</Event>"#;

        let ev3 = parse_sysmon_xml(ev3_xml)
            .expect("Event ID 3 XML should parse")
            .expect("Event ID 3 should yield Some");
        assert_eq!(ev3.event_id, 3);
        assert_eq!(ev3.kind, SysmonEventKind::NetworkConnect);
        assert_eq!(ev3.pid, Some(5150));
        assert_eq!(ev3.image.as_deref(), Some(r"C:\Windows\System32\curl.exe"));
        assert_eq!(ev3.user, None);
        assert_eq!(ev3.protocol.as_deref(), Some("TCP"));
        assert_eq!(ev3.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(ev3.src_port, Some(54321));
        assert_eq!(ev3.dst_ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(ev3.dst_port, Some(443));
        let conn = ev3
            .to_connect_info()
            .expect("NetworkConnect maps to SysmonConnectInfo");
        assert_eq!(conn.pid, 5150);
        assert_eq!(conn.protocol, "TCP");
        assert_eq!(conn.dst_port, 443);

        let ev22_xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon" Guid="{5770385F-C22A-43E0-BF4C-06F5698FFBD9}"/>
    <EventID>22</EventID>
    <TimeCreated SystemTime="2026-12-13T07:12:00.0000000Z"/>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-12-13 07:12:00.000</Data>
    <Data Name="ProcessId">5150</Data>
    <Data Name="QueryName">api.example.org</Data>
    <Data Name="QueryStatus">0</Data>
    <Data Name="QueryResults">type:  5 edge.example.org;::ffff:93.184.216.34;93.184.216.34;</Data>
  </EventData>
</Event>"#;

        let ev22 = parse_sysmon_xml(ev22_xml)
            .expect("Event ID 22 XML should parse")
            .expect("Event ID 22 should yield Some");
        assert_eq!(ev22.event_id, 22);
        assert_eq!(ev22.kind, SysmonEventKind::DnsQuery);
        assert_eq!(ev22.pid, Some(5150));
        assert_eq!(ev22.image, None);
        assert_eq!(ev22.query_name.as_deref(), Some("api.example.org"));
        assert_eq!(ev22.query_status, Some(0));
        assert_eq!(
            ev22.query_results,
            vec![
                "type:  5 edge.example.org".to_string(),
                "::ffff:93.184.216.34".to_string(),
                "93.184.216.34".to_string(),
            ]
        );

        let ev11_xml = r#"<Event><System><EventID>11</EventID></System><EventData><Data Name="TargetFilename">foo</Data></EventData></Event>"#;
        assert_eq!(
            parse_sysmon_xml(ev11_xml).expect("unsupported Sysmon ID returns Ok(None)"),
            None
        );

        assert!(matches!(
            parse_sysmon_xml("<NotAnEvent/>"),
            Err(CoreError::Parse(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn sysmon_subscription_degrades_gracefully_when_unprivileged() {
        let (tx, _rx) = mpsc::channel(16);
        let (err_tx, _err_rx) = mpsc::channel(16);
        let dropped = Arc::new(AtomicU64::new(0));
        let sub = start_sysmon_subscription(tx, err_tx, dropped);
        if is_process_elevated() {
            assert!(
                sub.status() == "Active" || sub.status().starts_with("Unavailable"),
                "unexpected elevated Sysmon status: {}",
                sub.status()
            );
            assert_eq!(sub.is_active(), sub.status() == "Active");
        } else {
            assert_eq!(sub.status(), "Unavailable — requires Administrator");
            assert!(!sub.is_active());
        }
    }

    #[test]
    fn sysmon_subscribe_error_classification_and_action_error_formatting_are_honest() {
        assert_eq!(
            classify_sysmon_subscribe_error(5, false, "Access is denied"),
            "Unavailable — requires Administrator"
        );
        assert_eq!(
            classify_sysmon_subscribe_error(5, true, "Access is denied"),
            "Unavailable — requires Administrator"
        );
        assert_eq!(
            classify_sysmon_subscribe_error(15007, true, "Channel not found"),
            "Unavailable — Sysmon channel not found"
        );
        assert_eq!(
            classify_sysmon_subscribe_error(15007, false, "Channel not found"),
            "Unavailable — requires Administrator"
        );
        assert_eq!(
            classify_sysmon_subscribe_error(87, true, "Invalid parameter"),
            "Unavailable — Invalid parameter"
        );
        assert!(format_sysmon_action_error(15011).contains("15011"));
    }
}
