//! Stage 6 Incident Management, dual-method outage confirmation, topology blast radius,
//! and explicit opt-in external integrations (read-only GitHub/Jira/PagerDuty + explicit Slack/Teams webhooks).
//!
//! Secret hygiene: tokens and webhook URLs are never echoed in error strings or audit payloads.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::model::{
    BlastRadiusSummary, CoreError, Device, ExternalCommitRef, IncidentRecord, IntegrationConfig,
    IntegrationKind, IntegrationSyncResult, OutageCheckResult, OutageHealthStatus, TopologyGraph,
};
use crate::traceroute::{probe_tcp_reachability, traceroute_target, TracerouteConfig};

const HTTP_TIMEOUT: Duration = Duration::from_secs(6);
const DEGRADED_ICMP_RTT_MS: f64 = 250.0;
const DEGRADED_TCP_MS: f64 = 500.0;

/// Classifies dual ICMP + TCP probe outcomes honestly without mistaking ICMP silence for an outage.
pub fn classify_outage_status(
    icmp_reachable: bool,
    icmp_rtt_ms: Option<f64>,
    tcp_reachable: Option<bool>,
    tcp_connect_ms: Option<f64>,
) -> (OutageHealthStatus, String) {
    match (icmp_reachable, tcp_reachable) {
        (true, Some(true)) => {
            if icmp_rtt_ms.is_some_and(|r| r > DEGRADED_ICMP_RTT_MS)
                || tcp_connect_ms.is_some_and(|t| t > DEGRADED_TCP_MS)
            {
                (
                    OutageHealthStatus::Degraded,
                    "ICMP and TCP reachable, but latency exceeds degradation threshold.".to_string(),
                )
            } else {
                (
                    OutageHealthStatus::Healthy,
                    "Both ICMP and TCP probes succeeded within normal latency.".to_string(),
                )
            }
        }
        (false, Some(true)) => (
            OutageHealthStatus::IcmpFilteredTcpUp,
            "ICMP replies were silent/filtered, but TCP connected — NOT confirmed as a full outage."
                .to_string(),
        ),
        (true, Some(false)) => (
            OutageHealthStatus::Degraded,
            "ICMP reachable, but requested TCP port refused or timed out (service outage / firewall)."
                .to_string(),
        ),
        (true, None) => {
            if icmp_rtt_ms.is_some_and(|r| r > DEGRADED_ICMP_RTT_MS) {
                (
                    OutageHealthStatus::Degraded,
                    "ICMP reachable with elevated RTT (no TCP port specified).".to_string(),
                )
            } else {
                (
                    OutageHealthStatus::Healthy,
                    "ICMP echo succeeded (no TCP port specified for dual verification).".to_string(),
                )
            }
        }
        (false, Some(false)) => (
            OutageHealthStatus::Unreachable,
            "Both ICMP and TCP probes failed — target appears unreachable.".to_string(),
        ),
        (false, None) => (
            OutageHealthStatus::Degraded,
            "ICMP silent and no TCP port provided — confirm with a TCP probe before declaring outage."
                .to_string(),
        ),
    }
}

/// Runs a dual ICMP + TCP outage confirmation probe against `target_ip`.
pub fn run_dual_outage_check(
    target_ip: IpAddr,
    tcp_port: Option<u16>,
    timeout_ms: u32,
) -> Result<OutageCheckResult, CoreError> {
    let clamped_ms = timeout_ms.clamp(200, 5_000);
    let trace_cfg = TracerouteConfig {
        max_hops: 16,
        timeout_ms: clamped_ms,
        probes_per_hop: 1,
        max_concurrency: 4,
        tcp_probe_port: None,
        resolve_rdns: false,
    };
    let trace = traceroute_target(
        target_ip,
        None,
        None,
        None,
        &trace_cfg,
        &crate::enrichment::EnrichmentEngine::default(),
    );
    let (icmp_reachable, icmp_rtt_ms) = match trace {
        Ok(t) => {
            let rtt = t
                .hops
                .iter()
                .rev()
                .find(|h| h.hop_ip.as_deref() == Some(target_ip.to_string().as_str()))
                .and_then(|h| h.rtt_avg_ms);
            (t.reached_target, rtt)
        }
        Err(_) => (false, None),
    };

    let (tcp_reachable, tcp_connect_ms) = if let Some(port) = tcp_port {
        let tcp = probe_tcp_reachability(target_ip, port, Duration::from_millis(u64::from(clamped_ms)));
        (Some(tcp.reachable), tcp.connect_ms)
    } else {
        (None, None)
    };

    let (status, diagnosis) =
        classify_outage_status(icmp_reachable, icmp_rtt_ms, tcp_reachable, tcp_connect_ms);

    Ok(OutageCheckResult {
        target_ip: target_ip.to_string(),
        tcp_port,
        icmp_reachable,
        icmp_rtt_ms,
        tcp_reachable,
        tcp_connect_ms,
        status,
        diagnosis,
        checked_at_ns: now_ns(),
    })
}

/// Computes downstream dependency blast radius strictly from observed [`TopologyGraph`] edges.
pub fn compute_blast_radius(
    root_id_or_ip: &str,
    graph: &TopologyGraph,
) -> Option<BlastRadiusSummary> {
    let needle = root_id_or_ip.trim();
    if needle.is_empty() {
        return None;
    }
    let dev_by_id: HashMap<&str, &Device> = graph
        .devices
        .iter()
        .map(|d| (d.device_id.as_str(), d))
        .collect();

    let root = graph.devices.iter().find(|d| {
        d.device_id == needle
            || d.ips.iter().any(|ip| ip == needle)
            || d.name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(needle))
    })?;

    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for link in &graph.links {
        adj.entry(link.src_device_id.as_str())
            .or_default()
            .push(link.dst_device_id.as_str());
    }

    let mut visited: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    visited.insert(root.device_id.as_str());
    queue.push_back(root.device_id.as_str());

    let mut impacted_ids = Vec::new();
    let mut impacted_names = Vec::new();
    let mut countries = BTreeSet::new();
    let mut services = BTreeSet::new();

    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = adj.get(cur) {
            for &nxt in neighbors {
                if visited.insert(nxt) {
                    queue.push_back(nxt);
                    if let Some(dev) = dev_by_id.get(nxt) {
                        impacted_ids.push(dev.device_id.clone());
                        impacted_names.push(
                            dev.name
                                .clone()
                                .or_else(|| dev.ips.first().cloned())
                                .unwrap_or_else(|| dev.device_id.clone()),
                        );
                        if let Some(c) = dev.country.as_deref().filter(|s| !s.is_empty()) {
                            countries.insert(c.to_string());
                        }
                        if let Some(org) = dev.as_org.as_deref().filter(|s| !s.is_empty()) {
                            services.insert(org.to_string());
                        }
                    }
                }
            }
        }
    }

    let root_label = root
        .name
        .clone()
        .or_else(|| root.ips.first().cloned())
        .unwrap_or_else(|| root.device_id.clone());

    Some(BlastRadiusSummary {
        root_device_id: root.device_id.clone(),
        root_label,
        impacted_device_ids: impacted_ids,
        impacted_device_names: impacted_names,
        impacted_countries: countries.into_iter().collect(),
        impacted_services: services.into_iter().collect(),
    })
}

/// Performs an explicit operator-triggered read-only fetch against GitHub, PagerDuty, or Jira.
pub fn sync_readonly_integration(
    config: &IntegrationConfig,
) -> Result<IntegrationSyncResult, CoreError> {
    if !config.enabled {
        return Err(CoreError::InvalidConfig(format!(
            "Integration '{}' is disabled",
            config.name
        )));
    }
    let secret = config.token_or_webhook.trim();
    let agent = build_http_agent();
    let ts = now_ns();

    match config.kind {
        IntegrationKind::Github => {
            let repo = config
                .project_or_repo
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::InvalidConfig("GitHub integration requires owner/repo".to_string())
                })?;
            let base = config
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://api.github.com")
                .trim_end_matches('/');
            validate_integration_url(base, secret)?;
            let url = format!("{base}/repos/{repo}/commits?per_page=10");
            let mut req = agent
                .get(&url)
                .header("Accept", "application/vnd.github+json");
            if !secret.is_empty() {
                req = req.header("Authorization", &format!("Bearer {secret}"));
            }
            let json = call_json(req, secret, "GitHub")?;
            let mut commits = Vec::new();
            let mut refs = Vec::new();
            if let Some(arr) = json.as_array() {
                for item in arr.iter().take(10) {
                    let sha = item
                        .get("sha")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .chars()
                        .take(10)
                        .collect::<String>();
                    let msg = item
                        .get("commit")
                        .and_then(|c| c.get("message"))
                        .and_then(Value::as_str)
                        .and_then(|m| m.lines().next())
                        .unwrap_or("commit")
                        .to_string();
                    let author = item
                        .get("commit")
                        .and_then(|c| c.get("author"))
                        .and_then(|a| a.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let url_str = item
                        .get("html_url")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let timestamp = item
                        .get("commit")
                        .and_then(|c| c.get("author"))
                        .and_then(|a| a.get("date"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if !sha.is_empty() {
                        refs.push(format!("{repo}@{sha}"));
                        commits.push(ExternalCommitRef {
                            sha,
                            message: msg,
                            author,
                            url: url_str,
                            timestamp,
                        });
                    }
                }
            }
            Ok(IntegrationSyncResult {
                integration_id: config.integration_id.clone(),
                kind: config.kind,
                items_fetched: commits.len(),
                summary: format!("Fetched {} recent commit(s) from {repo}", commits.len()),
                commits,
                external_refs: refs,
                synced_at_ns: ts,
            })
        }
        IntegrationKind::Pagerduty => {
            if secret.is_empty() {
                return Err(CoreError::InvalidConfig(
                    "PagerDuty read-only API token is required".to_string(),
                ));
            }
            let base = config
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://api.pagerduty.com")
                .trim_end_matches('/');
            validate_integration_url(base, secret)?;
            let url = format!("{base}/incidents?limit=10");
            let req = agent
                .get(&url)
                .header("Accept", "application/vnd.pagerduty+json;version=2")
                .header("Authorization", &format!("Token token={secret}"));
            let json = call_json(req, secret, "PagerDuty")?;
            let mut refs = Vec::new();
            if let Some(arr) = json.get("incidents").and_then(Value::as_array) {
                for item in arr.iter().take(10) {
                    let id = item.get("id").and_then(Value::as_str).unwrap_or("?");
                    let title = item.get("title").and_then(Value::as_str).unwrap_or("Incident");
                    refs.push(format!("PD:{id} — {title}"));
                }
            }
            Ok(IntegrationSyncResult {
                integration_id: config.integration_id.clone(),
                kind: config.kind,
                items_fetched: refs.len(),
                summary: format!("Fetched {} PagerDuty incident(s)", refs.len()),
                commits: Vec::new(),
                external_refs: refs,
                synced_at_ns: ts,
            })
        }
        IntegrationKind::Jira => {
            let base = config
                .base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CoreError::InvalidConfig("Jira integration requires a base URL".to_string())
                })?
                .trim_end_matches('/');
            validate_integration_url(base, secret)?;
            let url = format!("{base}/rest/api/3/search?maxResults=10");
            let mut req = agent.get(&url).header("Accept", "application/json");
            if !secret.is_empty() {
                req = req.header("Authorization", &format!("Bearer {secret}"));
            }
            let json = call_json(req, secret, "Jira")?;
            let mut refs = Vec::new();
            if let Some(arr) = json.get("issues").and_then(Value::as_array) {
                for item in arr.iter().take(10) {
                    let key = item.get("key").and_then(Value::as_str).unwrap_or("ISSUE");
                    let summary = item
                        .get("fields")
                        .and_then(|f| f.get("summary"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    refs.push(if summary.is_empty() {
                        key.to_string()
                    } else {
                        format!("{key}: {summary}")
                    });
                }
            }
            Ok(IntegrationSyncResult {
                integration_id: config.integration_id.clone(),
                kind: config.kind,
                items_fetched: refs.len(),
                summary: format!("Fetched {} Jira issue(s)", refs.len()),
                commits: Vec::new(),
                external_refs: refs,
                synced_at_ns: ts,
            })
        }
        IntegrationKind::SlackWebhook | IntegrationKind::TeamsWebhook => Err(
            CoreError::InvalidConfig(
                "Webhook integrations do not support read-only sync; use explicit incident export."
                    .to_string(),
            ),
        ),
    }
}

/// Explicitly sends a formatted incident summary to an operator-configured Slack/Teams webhook URL.
pub fn send_incident_webhook(
    config: &IntegrationConfig,
    incident: &IncidentRecord,
) -> Result<String, CoreError> {
    if !config.enabled {
        return Err(CoreError::InvalidConfig(format!(
            "Webhook '{}' is disabled",
            config.name
        )));
    }
    if !matches!(
        config.kind,
        IntegrationKind::SlackWebhook | IntegrationKind::TeamsWebhook
    ) {
        return Err(CoreError::InvalidConfig(
            "Only Slack or Teams webhook integrations accept outbound exports".to_string(),
        ));
    }
    let webhook = config.token_or_webhook.trim();
    validate_integration_url(webhook, webhook)?;

    let body_text = format!(
        "[NETPATH {:?}] {} ({:?})\nTarget: {}\nSummary: {}",
        incident.severity,
        incident.title,
        incident.status,
        incident.target_ip.as_deref().unwrap_or("N/A"),
        incident.summary
    );
    let payload = serde_json::json!({ "text": body_text });

    let agent = build_http_agent();
    let resp = agent
        .post(webhook)
        .send_json(&payload)
        .map_err(|e| {
            CoreError::Platform(format!(
                "Webhook export failed: {}",
                sanitize_secret(&e.to_string(), webhook)
            ))
        })?;
    Ok(format!(
        "Exported incident '{}' to '{}' (HTTP {})",
        incident.title,
        config.name,
        resp.status()
    ))
}

fn build_http_agent() -> ureq::Agent {
    let cfg = ureq::config::Config::builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .user_agent("netpath-explorer/0.1")
        .build();
    ureq::Agent::new_with_config(cfg)
}

fn validate_integration_url(url: &str, secret: &str) -> Result<(), CoreError> {
    let lower = url.to_ascii_lowercase();
    let allowed = lower.starts_with("https://")
        || lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost");
    if !allowed {
        return Err(CoreError::InvalidConfig(format!(
            "Integration URL must use HTTPS (or loopback HTTP for local testing): {}",
            sanitize_secret(url, secret)
        )));
    }
    Ok(())
}

fn call_json(
    req: ureq::RequestBuilder<ureq::typestate::WithoutBody>,
    secret: &str,
    label: &str,
) -> Result<Value, CoreError> {
    let mut resp = req.call().map_err(|e| {
        CoreError::Platform(format!(
            "{label} request failed: {}",
            sanitize_secret(&e.to_string(), secret)
        ))
    })?;
    resp.body_mut().read_json::<Value>().map_err(|e| {
        CoreError::Parse(format!(
            "Invalid JSON from {label}: {}",
            sanitize_secret(&e.to_string(), secret)
        ))
    })
}

fn sanitize_secret(text: &str, secret: &str) -> String {
    let mut out = text.to_string();
    if !secret.is_empty() {
        out = out.replace(secret, "***");
    }
    out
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use crate::model::{
        AlertSeverity, Confidence, Device, DeviceType, IncidentStatus, LinkRecord, LinkStatus,
        TopologyLayer,
    };

    #[test]
    fn dual_outage_check_distinguishes_icmp_filtered_from_true_outage() {
        let (st1, _) = classify_outage_status(false, None, Some(true), Some(15.0));
        assert_eq!(st1, OutageHealthStatus::IcmpFilteredTcpUp);

        let (st2, _) = classify_outage_status(false, None, Some(false), None);
        assert_eq!(st2, OutageHealthStatus::Unreachable);

        let (st3, _) = classify_outage_status(true, Some(10.0), Some(true), Some(20.0));
        assert_eq!(st3, OutageHealthStatus::Healthy);

        let (st4, _) = classify_outage_status(true, Some(300.0), Some(true), Some(20.0));
        assert_eq!(st4, OutageHealthStatus::Degraded);
    }

    #[test]
    fn blast_radius_bfs_computes_downstream_devices_and_countries() {
        let graph = TopologyGraph {
            generated_at_ns: 1,
            devices: vec![
                Device {
                    device_id: "ip:192.168.1.1".to_string(),
                    device_type: DeviceType::Gateway,
                    name: Some("hq-gw".to_string()),
                    ips: vec!["192.168.1.1".to_string()],
                    discovery_method: "iphelper".to_string(),
                    confidence: Confidence::Exact,
                    ..Default::default()
                },
                Device {
                    device_id: "ip:198.51.100.1".to_string(),
                    device_type: DeviceType::TransitHop,
                    name: Some("isp-core".to_string()),
                    ips: vec!["198.51.100.1".to_string()],
                    as_org: Some("ISP-A".to_string()),
                    country: Some("DE".to_string()),
                    discovery_method: "icmp".to_string(),
                    confidence: Confidence::Verified,
                    ..Default::default()
                },
                Device {
                    device_id: "ip:203.0.113.10".to_string(),
                    device_type: DeviceType::CloudServer,
                    name: Some("api-prod".to_string()),
                    ips: vec!["203.0.113.10".to_string()],
                    as_org: Some("CloudCorp".to_string()),
                    country: Some("US".to_string()),
                    discovery_method: "flow".to_string(),
                    confidence: Confidence::Verified,
                    ..Default::default()
                },
            ],
            links: vec![
                LinkRecord {
                    link_id: "l1".to_string(),
                    layer: TopologyLayer::Network,
                    src_device_id: "ip:192.168.1.1".to_string(),
                    dst_device_id: "ip:198.51.100.1".to_string(),
                    status: LinkStatus::Up,
                    confidence: Confidence::Verified,
                    source: "icmp".to_string(),
                    ..Default::default()
                },
                LinkRecord {
                    link_id: "l2".to_string(),
                    layer: TopologyLayer::Service,
                    src_device_id: "ip:198.51.100.1".to_string(),
                    dst_device_id: "ip:203.0.113.10".to_string(),
                    status: LinkStatus::Up,
                    confidence: Confidence::Verified,
                    source: "flow".to_string(),
                    ..Default::default()
                },
            ],
            arp_conflicts: vec![],
            active_traces: vec![],
        };

        let br = compute_blast_radius("192.168.1.1", &graph).expect("blast radius");
        assert_eq!(br.root_label, "hq-gw");
        assert_eq!(br.impacted_device_ids.len(), 2);
        assert_eq!(br.impacted_countries, vec!["DE", "US"]);
        assert_eq!(br.impacted_services, vec!["CloudCorp", "ISP-A"]);
    }

    #[test]
    fn loopback_github_sync_and_slack_webhook_never_leak_tokens_in_errors() {
        let secret = "ghp_SUPER_SECRET_TOKEN_XYZ";
        let gh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let gh_addr = gh_listener.local_addr().unwrap();
        let gh_thread = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = gh_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf);
                let body = r#"[{"sha":"1234567890abcdef","html_url":"https://github.com/org/repo/commit/123456","commit":{"message":"Fix BGP flap\ndetails","author":{"name":"Alice","date":"2026-12-14T10:00:00Z"}}}]"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });

        let gh_cfg = IntegrationConfig {
            integration_id: "gh-1".to_string(),
            kind: IntegrationKind::Github,
            name: "NetOps Repo".to_string(),
            base_url: Some(format!("http://{gh_addr}")),
            project_or_repo: Some("org/repo".to_string()),
            token_or_webhook: secret.to_string(),
            enabled: true,
            read_only: true,
            last_sync_ns: None,
            last_status: None,
        };
        let sync_res = sync_readonly_integration(&gh_cfg).expect("github sync");
        let _ = gh_thread.join();
        assert_eq!(sync_res.items_fetched, 1);
        assert_eq!(sync_res.commits[0].sha, "1234567890");
        assert_eq!(sync_res.commits[0].message, "Fix BGP flap");

        // Webhook loopback test.
        let wh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let wh_addr = wh_listener.local_addr().unwrap();
        let wh_thread = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = wh_listener.accept() {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            }
        });
        let wh_cfg = IntegrationConfig {
            integration_id: "sl-1".to_string(),
            kind: IntegrationKind::SlackWebhook,
            name: "NOC Alerts".to_string(),
            base_url: None,
            project_or_repo: None,
            token_or_webhook: format!("http://{wh_addr}/hooks/SECRET_HOOK_123"),
            enabled: true,
            read_only: false,
            last_sync_ns: None,
            last_status: None,
        };
        let inc = IncidentRecord {
            incident_id: "inc-1".to_string(),
            title: "Core Down".to_string(),
            summary: "Both probes failed".to_string(),
            severity: AlertSeverity::Critical,
            status: IncidentStatus::Open,
            target_ip: Some("10.0.0.1".to_string()),
            affected_device_ids: vec![],
            affected_flow_ids: vec![],
            linked_alert_ids: vec![],
            commit_refs: vec![],
            external_refs: vec![],
            postmortem_note: None,
            blast_radius: None,
            created_at_ns: 1,
            updated_at_ns: 1,
            resolved_at_ns: None,
            timeline: vec![],
        };
        let wh_res = send_incident_webhook(&wh_cfg, &inc).expect("webhook export");
        let _ = wh_thread.join();
        assert!(wh_res.contains("200"));
        assert!(!wh_res.contains("SECRET_HOOK_123"));

        // Unencrypted non-loopback URL error must sanitize secret.
        let bad_wh = IntegrationConfig {
            token_or_webhook: "http://example.com/hooks/LEAK_ME_NOT".to_string(),
            ..wh_cfg
        };
        let err = send_incident_webhook(&bad_wh, &inc).unwrap_err().to_string();
        assert!(!err.contains("LEAK_ME_NOT"));
    }
}
