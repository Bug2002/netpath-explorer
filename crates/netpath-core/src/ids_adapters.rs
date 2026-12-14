//! Optional external Suricata (`eve.json`) and Zeek (`notice`, `dns`, `ssl`) log adapters
//! and bounded-timeout CLI runners.
//!
//! When Suricata or Zeek are not installed, availability checks and CLI runners report honest
//! unavailable statuses without failing core native detection.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use uuid::Uuid;

use crate::detection::is_suspicious_dns_query;
use crate::model::{
    AlertRecord, AlertSeverity, AlertSource, AlertStatus, Confidence, CoreError,
    ExternalIdsAvailability, IdsImportResult, MitreMapping,
};

const DEFAULT_SURICATA_WIN_PATHS: &[&str] = &[r"C:\Program Files\Suricata\suricata.exe"];
const DEFAULT_ZEEK_WIN_PATHS: &[&str] = &[r"C:\Program Files\Zeek\bin\zeek.exe"];
const DEFAULT_IDS_TIMEOUT_MS: u64 = 60_000;

/// Probes optional Suricata and Zeek executable availability cleanly and honestly.
pub fn detect_external_ids_availability(
    suricata_override: Option<&str>,
    zeek_override: Option<&str>,
) -> ExternalIdsAvailability {
    let (suricata_path, suricata_status) = resolve_tool(
        suricata_override,
        &["suricata.exe", "suricata"],
        DEFAULT_SURICATA_WIN_PATHS,
    );
    let (zeek_path, zeek_status) = resolve_tool(
        zeek_override,
        &["zeek.exe", "zeek"],
        DEFAULT_ZEEK_WIN_PATHS,
    );
    ExternalIdsAvailability {
        suricata_available: suricata_path.is_some(),
        suricata_path,
        suricata_status,
        zeek_available: zeek_path.is_some(),
        zeek_path,
        zeek_status,
    }
}

fn resolve_tool(
    override_path: Option<&str>,
    exe_names: &[&str],
    standard_paths: &[&str],
) -> (Option<String>, String) {
    if let Some(raw) = override_path.map(str::trim).filter(|s| !s.is_empty()) {
        let p = Path::new(raw);
        if p.is_file() {
            return (Some(raw.to_string()), "Available (configured path)".to_string());
        }
        return (
            None,
            format!("Unavailable — configured path not found: {raw}"),
        );
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in exe_names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return (
                        Some(candidate.to_string_lossy().into_owned()),
                        "Available".to_string(),
                    );
                }
            }
        }
    }

    for raw in standard_paths {
        let p = Path::new(raw);
        if p.is_file() {
            return (Some((*raw).to_string()), "Available".to_string());
        }
    }

    (None, "Unavailable — not installed".to_string())
}

/// Parses a Suricata `eve.json` file (line-delimited JSON), converting `event_type == "alert"`
/// records into [`AlertRecord`] items. Malformed lines increment `skipped_lines` safely.
pub fn parse_suricata_eve_file(
    path: &Path,
    session_id: Option<&str>,
) -> Result<IdsImportResult, CoreError> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut alerts = Vec::new();
    let mut skipped_lines = 0usize;
    let fallback_ts = now_ns();

    for (idx, line_res) in reader.lines().enumerate() {
        let mut line = match line_res {
            Ok(l) => l,
            Err(_) => {
                skipped_lines += 1;
                continue;
            }
        };
        if idx == 0 {
            if let Some(stripped) = line.strip_prefix('\u{feff}') {
                line = stripped.to_string();
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            skipped_lines += 1;
            continue;
        };
        if val.get("event_type").and_then(Value::as_str) != Some("alert") {
            continue;
        }
        let Some(alert_obj) = val.get("alert").and_then(Value::as_object) else {
            skipped_lines += 1;
            continue;
        };

        let signature = alert_obj
            .get("signature")
            .and_then(Value::as_str)
            .unwrap_or("Suricata Alert")
            .to_string();
        let sig_id = alert_obj
            .get("signature_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let category = alert_obj
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("IDS Signature");
        let sev_num = alert_obj
            .get("severity")
            .and_then(Value::as_u64)
            .unwrap_or(3);
        let severity = match sev_num {
            1 => AlertSeverity::Critical,
            2 => AlertSeverity::High,
            3 => AlertSeverity::Medium,
            _ => AlertSeverity::Low,
        };
        let src_ip = val.get("src_ip").and_then(Value::as_str).map(str::to_string);
        let dst_ip = val.get("dest_ip").and_then(Value::as_str).map(str::to_string);
        let dst_port = val
            .get("dest_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let protocol = val.get("proto").and_then(Value::as_str).map(str::to_string);
        let observed_at_ns = val
            .get("timestamp")
            .and_then(Value::as_str)
            .and_then(parse_iso8601_ns)
            .unwrap_or(fallback_ts);
        let mitre = extract_suricata_mitre(alert_obj);

        let fingerprint = format!(
            "suricata:{sig_id}:{}:{}:{}",
            src_ip.as_deref().unwrap_or(""),
            dst_ip.as_deref().unwrap_or(""),
            dst_port.unwrap_or(0)
        );
        alerts.push(AlertRecord {
            alert_id: Uuid::new_v4().to_string(),
            session_id: session_id.map(str::to_string),
            fingerprint,
            title: signature.clone(),
            description: format!("Suricata SID {sig_id} ({category}): {signature}"),
            severity,
            status: AlertStatus::Open,
            source: AlertSource::Suricata,
            rule_id: format!("suricata:{sig_id}"),
            mitre,
            confidence: Confidence::Verified,
            src_ip,
            dst_ip,
            dst_port,
            protocol,
            process_id: None,
            process_name: None,
            flow_ids: Vec::new(),
            packet_ids: Vec::new(),
            dns_ids: Vec::new(),
            conflict_ids: Vec::new(),
            evidence_summary: format!("suricata_sid={sig_id} category={category} sev={sev_num}"),
            analyst_note: None,
            observed_at_ns,
            updated_at_ns: fallback_ts,
        });
    }

    Ok(IdsImportResult {
        source: AlertSource::Suricata,
        alerts_imported: alerts.len(),
        skipped_lines,
        alerts,
    })
}

fn extract_suricata_mitre(alert_obj: &serde_json::Map<String, Value>) -> Option<MitreMapping> {
    let meta = alert_obj.get("metadata")?.as_object()?;
    let first_str = |key: &str| -> Option<String> {
        let v = meta.get(key)?;
        if let Some(s) = v.as_str() {
            return Some(s.to_string());
        }
        v.as_array()?.first()?.as_str().map(str::to_string)
    };
    let technique_id = first_str("mitre_technique_id")?;
    let tactic = first_str("mitre_tactic_name").unwrap_or_else(|| "Unknown".to_string());
    let technique_name = first_str("mitre_technique_name").unwrap_or_else(|| technique_id.clone());
    Some(MitreMapping {
        tactic,
        technique_id,
        technique_name,
    })
}

/// Parses a Zeek log file (JSON-lines or TSV `#fields` format) for `notice`, `dns`, and `ssl` logs.
pub fn parse_zeek_log_file(
    path: &Path,
    session_id: Option<&str>,
) -> Result<IdsImportResult, CoreError> {
    let content = fs::read_to_string(path)?;
    let trimmed_content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    let fallback_ts = now_ns();
    let filename_hint = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    let first_non_empty = trimmed_content
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty());

    let (alerts, skipped_lines) = match first_non_empty {
        None => (Vec::new(), 0),
        Some(line) if line.starts_with('{') => {
            parse_zeek_json_lines(trimmed_content, &filename_hint, session_id, fallback_ts)
        }
        Some(_) => parse_zeek_tsv_lines(trimmed_content, &filename_hint, session_id, fallback_ts),
    };

    Ok(IdsImportResult {
        source: AlertSource::Zeek,
        alerts_imported: alerts.len(),
        skipped_lines,
        alerts,
    })
}

fn parse_zeek_json_lines(
    content: &str,
    filename_hint: &str,
    session_id: Option<&str>,
    fallback_ts: i64,
) -> (Vec<AlertRecord>, usize) {
    let mut alerts = Vec::new();
    let mut skipped = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            skipped += 1;
            continue;
        };
        let Some(obj) = val.as_object() else {
            skipped += 1;
            continue;
        };
        let mut map = HashMap::new();
        for (k, v) in obj {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => continue,
                other => other.to_string(),
            };
            map.insert(k.clone(), s);
        }
        if let Some(alert) = zeek_record_to_alert(&map, filename_hint, session_id, fallback_ts) {
            alerts.push(alert);
        }
    }
    (alerts, skipped)
}

fn parse_zeek_tsv_lines(
    content: &str,
    filename_hint: &str,
    session_id: Option<&str>,
    fallback_ts: i64,
) -> (Vec<AlertRecord>, usize) {
    let mut sep = "\t".to_string();
    let mut unset_field = "-".to_string();
    let mut fields: Vec<String> = Vec::new();
    let mut path_hint = filename_hint.to_string();
    let mut alerts = Vec::new();
    let mut skipped = 0usize;

    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("#separator ") {
            if rest.trim() == r"\x09" {
                sep = "\t".to_string();
            } else if !rest.trim().is_empty() {
                sep = rest.trim().to_string();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#unset_field") {
            let v = rest.trim();
            if !v.is_empty() {
                unset_field = v.to_string();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#path") {
            let v = rest.trim();
            if !v.is_empty() {
                path_hint = v.to_ascii_lowercase();
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("#fields") {
            let trimmed = rest.strip_prefix(sep.as_str()).unwrap_or(rest.trim_start());
            fields = trimmed.split(sep.as_str()).map(|s| s.trim().to_string()).collect();
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        if fields.is_empty() {
            skipped += 1;
            continue;
        }
        let cols: Vec<&str> = line.split(sep.as_str()).collect();
        if cols.len() != fields.len() {
            skipped += 1;
            continue;
        }
        let mut map = HashMap::new();
        for (k, v) in fields.iter().zip(cols.iter()) {
            if *v != unset_field && !v.is_empty() {
                map.insert(k.clone(), (*v).to_string());
            }
        }
        if let Some(alert) = zeek_record_to_alert(&map, &path_hint, session_id, fallback_ts) {
            alerts.push(alert);
        }
    }
    (alerts, skipped)
}

fn zeek_record_to_alert(
    map: &HashMap<String, String>,
    hint: &str,
    session_id: Option<&str>,
    fallback_ts: i64,
) -> Option<AlertRecord> {
    let observed_at_ns = map
        .get("ts")
        .and_then(|t| parse_zeek_ts_ns(t))
        .unwrap_or(fallback_ts);
    let src_ip = map
        .get("src")
        .or_else(|| map.get("id.orig_h"))
        .cloned();
    let dst_ip = map
        .get("dst")
        .or_else(|| map.get("id.resp_h"))
        .cloned();
    let dst_port = map
        .get("p")
        .or_else(|| map.get("id.resp_p"))
        .and_then(|p| p.parse::<u16>().ok());

    // Zeek notice log.
    if let Some(note) = map.get("note") {
        let msg = map.get("msg").cloned().unwrap_or_else(|| note.clone());
        let sub = map.get("sub").cloned().unwrap_or_default();
        let fp = format!(
            "zeek:notice:{note}:{}:{}",
            src_ip.as_deref().unwrap_or(""),
            dst_ip.as_deref().unwrap_or("")
        );
        return Some(AlertRecord {
            alert_id: Uuid::new_v4().to_string(),
            session_id: session_id.map(str::to_string),
            fingerprint: fp,
            title: format!("Zeek Notice: {note}"),
            description: if sub.is_empty() { msg } else { format!("{msg} ({sub})") },
            severity: AlertSeverity::Medium,
            status: AlertStatus::Open,
            source: AlertSource::Zeek,
            rule_id: format!("zeek:{note}"),
            mitre: None,
            confidence: Confidence::Verified,
            src_ip,
            dst_ip,
            dst_port,
            protocol: map.get("proto").cloned(),
            process_id: None,
            process_name: None,
            flow_ids: Vec::new(),
            packet_ids: Vec::new(),
            dns_ids: Vec::new(),
            conflict_ids: Vec::new(),
            evidence_summary: format!("zeek_note={note} sub={sub}"),
            analyst_note: None,
            observed_at_ns,
            updated_at_ns: fallback_ts,
        });
    }

    // Zeek DNS log anomaly.
    if let Some(query) = map.get("query") {
        let (entropy, _, reason) = is_suspicious_dns_query(query)?;
        let fp = format!("zeek:dns:{query}");
        return Some(AlertRecord {
            alert_id: Uuid::new_v4().to_string(),
            session_id: session_id.map(str::to_string),
            fingerprint: fp,
            title: format!("Zeek DNS Anomaly ({query})"),
            description: format!("Zeek dns.log recorded suspicious query '{query}' ({reason}, entropy {entropy:.2})."),
            severity: AlertSeverity::High,
            status: AlertStatus::Open,
            source: AlertSource::Zeek,
            rule_id: "zeek:dns_anomaly".to_string(),
            mitre: Some(MitreMapping {
                tactic: "Command and Control".to_string(),
                technique_id: "T1071.004".to_string(),
                technique_name: "Application Layer Protocol: DNS".to_string(),
            }),
            confidence: Confidence::Estimated,
            src_ip,
            dst_ip,
            dst_port: dst_port.or(Some(53)),
            protocol: Some("DNS".to_string()),
            process_id: None,
            process_name: None,
            flow_ids: Vec::new(),
            packet_ids: Vec::new(),
            dns_ids: Vec::new(),
            conflict_ids: Vec::new(),
            evidence_summary: format!("zeek_dns query={query} entropy={entropy:.2}"),
            analyst_note: None,
            observed_at_ns,
            updated_at_ns: fallback_ts,
        });
    }

    // Zeek SSL log anomaly (validation failure or deprecated protocol version).
    if hint.contains("ssl") || map.contains_key("validation_status") || map.contains_key("version") {
        let version = map.get("version").map(String::as_str).unwrap_or("");
        let val_status = map.get("validation_status").map(String::as_str).unwrap_or("");
        let bad_val = !val_status.is_empty() && !val_status.eq_ignore_ascii_case("ok");
        let legacy = version.contains("TLSv10")
            || version.contains("TLSv11")
            || version.contains("SSLv3")
            || version.contains("TLS 1.0")
            || version.contains("TLS 1.1");
        if bad_val || legacy {
            let sni = map.get("server_name").map(String::as_str).unwrap_or("Unknown");
            let reason = if bad_val {
                format!("certificate validation failed ({val_status})")
            } else {
                format!("legacy TLS version {version}")
            };
            let fp = format!("zeek:ssl:{}:{sni}", dst_ip.as_deref().unwrap_or(""));
            return Some(AlertRecord {
                alert_id: Uuid::new_v4().to_string(),
                session_id: session_id.map(str::to_string),
                fingerprint: fp,
                title: format!("Zeek SSL Anomaly ({sni})"),
                description: format!("Zeek ssl.log flagged {reason} for '{sni}'."),
                severity: AlertSeverity::Medium,
                status: AlertStatus::Open,
                source: AlertSource::Zeek,
                rule_id: "zeek:ssl_anomaly".to_string(),
                mitre: Some(MitreMapping {
                    tactic: "Credential Access".to_string(),
                    technique_id: "T1557".to_string(),
                    technique_name: "Adversary-in-the-Middle".to_string(),
                }),
                confidence: Confidence::Verified,
                src_ip,
                dst_ip,
                dst_port: dst_port.or(Some(443)),
                protocol: Some("TLS".to_string()),
                process_id: None,
                process_name: None,
                flow_ids: Vec::new(),
                packet_ids: Vec::new(),
                dns_ids: Vec::new(),
                conflict_ids: Vec::new(),
                evidence_summary: format!("zeek_ssl sni={sni} version={version} validation={val_status}"),
                analyst_note: None,
                observed_at_ns,
                updated_at_ns: fallback_ts,
            });
        }
    }

    None
}

/// Runs Suricata offline on `pcap_path` if installed (returns `ExternalToolUnavailable` otherwise).
pub fn run_suricata_on_pcap(
    pcap_path: &Path,
    session_id: Option<&str>,
    suricata_override: Option<&str>,
    rules_path: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<IdsImportResult, CoreError> {
    let avail = detect_external_ids_availability(suricata_override, None);
    let bin = avail.suricata_path.ok_or_else(|| {
        CoreError::ExternalToolUnavailable(format!("Suricata unavailable: {}", avail.suricata_status))
    })?;
    if !pcap_path.is_file() {
        return Err(CoreError::InvalidConfig(format!(
            "PCAP file not found: {}",
            pcap_path.display()
        )));
    }

    let tmp_dir = std::env::temp_dir().join(format!("netpath-suricata-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp_dir)?;

    let mut cmd = Command::new(&bin);
    cmd.arg("-r").arg(pcap_path).arg("-l").arg(&tmp_dir);
    if let Some(rules) = rules_path.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("-S").arg(rules);
    }
    let res = run_with_timeout(&mut cmd, timeout_ms.unwrap_or(DEFAULT_IDS_TIMEOUT_MS), "Suricata");
    let parsed = match res {
        Ok(()) => {
            let eve = tmp_dir.join("eve.json");
            if eve.is_file() {
                parse_suricata_eve_file(&eve, session_id)
            } else {
                Err(CoreError::ExternalToolUnavailable(
                    "Suricata completed without producing eve.json".to_string(),
                ))
            }
        }
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir_all(&tmp_dir);
    parsed
}

/// Runs Zeek offline on `pcap_path` if installed (returns `ExternalToolUnavailable` otherwise).
pub fn run_zeek_on_pcap(
    pcap_path: &Path,
    session_id: Option<&str>,
    zeek_override: Option<&str>,
    timeout_ms: Option<u64>,
) -> Result<IdsImportResult, CoreError> {
    let avail = detect_external_ids_availability(None, zeek_override);
    let bin = avail.zeek_path.ok_or_else(|| {
        CoreError::ExternalToolUnavailable(format!("Zeek unavailable: {}", avail.zeek_status))
    })?;
    if !pcap_path.is_file() {
        return Err(CoreError::InvalidConfig(format!(
            "PCAP file not found: {}",
            pcap_path.display()
        )));
    }

    let tmp_dir = std::env::temp_dir().join(format!("netpath-zeek-{}", Uuid::new_v4()));
    fs::create_dir_all(&tmp_dir)?;
    let abs_pcap: PathBuf = fs::canonicalize(pcap_path).unwrap_or_else(|_| pcap_path.to_path_buf());

    let mut cmd = Command::new(&bin);
    cmd.current_dir(&tmp_dir).arg("-C").arg("-r").arg(&abs_pcap);
    let res = run_with_timeout(&mut cmd, timeout_ms.unwrap_or(DEFAULT_IDS_TIMEOUT_MS), "Zeek");
    let mut combined_alerts = Vec::new();
    let mut total_skipped = 0usize;
    let outcome = match res {
        Ok(()) => {
            for log_name in ["notice.log", "dns.log", "ssl.log"] {
                let log_path = tmp_dir.join(log_name);
                if log_path.is_file() {
                    if let Ok(part) = parse_zeek_log_file(&log_path, session_id) {
                        total_skipped += part.skipped_lines;
                        combined_alerts.extend(part.alerts);
                    }
                }
            }
            Ok(IdsImportResult {
                source: AlertSource::Zeek,
                alerts_imported: combined_alerts.len(),
                skipped_lines: total_skipped,
                alerts: combined_alerts,
            })
        }
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir_all(&tmp_dir);
    outcome
}

fn run_with_timeout(cmd: &mut Command, timeout_ms: u64, label: &str) -> Result<(), CoreError> {
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| CoreError::ExternalToolUnavailable(format!("Failed to launch {label}: {e}")))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(500));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(CoreError::Platform(format!(
                    "{label} exited with non-zero status: {status}"
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CoreError::ExternalToolTimeout(format!(
                        "{label} exceeded timeout ({timeout_ms} ms)"
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                return Err(CoreError::Platform(format!(
                    "Failed waiting on {label}: {e}"
                )));
            }
        }
    }
}

fn parse_zeek_ts_ns(raw: &str) -> Option<i64> {
    if let Ok(secs) = raw.parse::<f64>() {
        if secs.is_finite() && secs >= 0.0 {
            return Some((secs * 1_000_000_000.0) as i64);
        }
    }
    parse_iso8601_ns(raw)
}

/// Zero-dependency parser for ISO-8601 / Suricata timestamps (e.g. `2026-12-14T10:00:00.123456+0000` or `Z`).
fn parse_iso8601_ns(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.len() < 19 || &s[4..5] != "-" || &s[7..8] != "-" || (&s[10..11] != "T" && &s[10..11] != " ") {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut rest = &s[19..];
    let mut nanos: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_dot.len());
        let frac = &after_dot[..digits_len];
        let mut padded = frac.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded.parse::<i64>().unwrap_or(0);
        rest = &after_dot[digits_len..];
    }

    let mut tz_offset_secs: i64 = 0;
    if !rest.is_empty() && rest != "Z" && rest != "z" {
        let sign: i64 = if let Some(r) = rest.strip_prefix('+') {
            rest = r;
            1
        } else if let Some(r) = rest.strip_prefix('-') {
            rest = r;
            -1
        } else {
            return None;
        };
        let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 4 {
            let oh: i64 = digits[0..2].parse().ok()?;
            let om: i64 = digits[2..4].parse().ok()?;
            tz_offset_secs = sign * (oh * 3600 + om * 60);
        }
    }

    let days = days_from_civil(year, month, day)?;
    let epoch_secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)?
        .checked_sub(tz_offset_secs)?;
    epoch_secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let m_i = i64::from(m);
    let d_i = i64::from(d);
    let y_adj = y - i64::from(m_i <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = y_adj.rem_euclid(400);
    let mp = m_i + if m_i > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d_i - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_file(name: &str, body: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("netpath-test-{}-{name}", Uuid::new_v4()));
        fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn parses_suricata_eve_alerts_and_counts_malformed_lines() {
        let eve_body = concat!(
            "\u{feff}{\"timestamp\":\"2026-12-14T10:00:00.500000+0000\",\"event_type\":\"flow\",\"src_ip\":\"10.0.0.1\"}\n",
            "{broken json line\n",
            "{\"timestamp\":\"2026-12-14T10:00:01.000000+0000\",\"event_type\":\"alert\",\"src_ip\":\"10.0.0.5\",\"dest_ip\":\"203.0.113.10\",\"dest_port\":443,\"proto\":\"TCP\",\"alert\":{\"signature\":\"ET SCAN Potential Nmap\",\"signature_id\":2000123,\"category\":\"Attempted Information Leak\",\"severity\":2,\"metadata\":{\"mitre_technique_id\":[\"T1046\"],\"mitre_tactic_name\":[\"Discovery\"],\"mitre_technique_name\":[\"Network Service Discovery\"]}}}\n"
        );
        let path = temp_test_file("eve.json", eve_body);
        let res = parse_suricata_eve_file(&path, Some("sess-1")).unwrap();
        let _ = fs::remove_file(&path);

        assert_eq!(res.source, AlertSource::Suricata);
        assert_eq!(res.alerts_imported, 1);
        assert_eq!(res.skipped_lines, 1);
        let a = &res.alerts[0];
        assert_eq!(a.rule_id, "suricata:2000123");
        assert_eq!(a.severity, AlertSeverity::High);
        assert_eq!(a.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(a.dst_ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(a.dst_port, Some(443));
        assert_eq!(a.mitre.as_ref().unwrap().technique_id, "T1046");
    }

    #[test]
    fn parses_zeek_tsv_notice_and_json_dns_ssl_logs() {
        let notice_tsv = concat!(
            "#separator \\x09\n",
            "#unset_field\t-\n",
            "#path\tnotice\n",
            "#fields\tts\tsrc\tdst\tp\tnote\tmsg\tsub\n",
            "1700000000.25\t10.0.0.2\t198.51.100.4\t22\tSSH::Password_Guessing\tMultiple failed SSH logins\t5 failures\n",
            "bad\trow\n"
        );
        let p_notice = temp_test_file("notice.log", notice_tsv);
        let r_notice = parse_zeek_log_file(&p_notice, Some("sess-1")).unwrap();
        let _ = fs::remove_file(&p_notice);
        assert_eq!(r_notice.alerts_imported, 1);
        assert_eq!(r_notice.skipped_lines, 1);
        assert_eq!(r_notice.alerts[0].rule_id, "zeek:SSH::Password_Guessing");

        let dns_json = "{\"ts\":1700000001.0,\"id.orig_h\":\"10.0.0.3\",\"id.resp_h\":\"8.8.8.8\",\"id.resp_p\":53,\"query\":\"a9f8e7d6c5b4a3f29182736455zxyw.exfil.example\"}\n";
        let p_dns = temp_test_file("dns.log", dns_json);
        let r_dns = parse_zeek_log_file(&p_dns, Some("sess-1")).unwrap();
        let _ = fs::remove_file(&p_dns);
        assert_eq!(r_dns.alerts_imported, 1);
        assert_eq!(r_dns.alerts[0].rule_id, "zeek:dns_anomaly");

        let ssl_json = "{\"ts\":1700000002.0,\"id.orig_h\":\"10.0.0.4\",\"id.resp_h\":\"93.184.216.34\",\"id.resp_p\":443,\"server_name\":\"badcert.example\",\"version\":\"TLSv12\",\"validation_status\":\"self signed certificate\"}\n";
        let p_ssl = temp_test_file("ssl.log", ssl_json);
        let r_ssl = parse_zeek_log_file(&p_ssl, Some("sess-1")).unwrap();
        let _ = fs::remove_file(&p_ssl);
        assert_eq!(r_ssl.alerts_imported, 1);
        assert_eq!(r_ssl.alerts[0].rule_id, "zeek:ssl_anomaly");
    }

    #[test]
    fn detect_ids_availability_and_missing_binary_error_are_honest() {
        let fake = r"C:\definitely\missing\suricata.exe";
        let avail = detect_external_ids_availability(Some(fake), Some(r"C:\definitely\missing\zeek.exe"));
        assert!(!avail.suricata_available);
        assert!(avail.suricata_status.contains("configured path not found"));
        assert!(!avail.zeek_available);

        let dummy_pcap = temp_test_file("empty.pcap", "");
        let err = run_suricata_on_pcap(&dummy_pcap, None, Some(fake), None, Some(500)).unwrap_err();
        let _ = fs::remove_file(&dummy_pcap);
        assert!(matches!(err, CoreError::ExternalToolUnavailable(_)));
    }
}
