# Stage 6: Incidents & Integrations — Design Specification

## Goal
Implement **Stage 6** of **NETPATH EXPLORER**: structured outage detection (dual ICMP + TCP check), incident lifecycle & chronological timeline replay, topology-derived blast-radius calculation, postmortem notes, and explicit opt-in integrations (read-only GitHub/Jira/PagerDuty sync + explicit operator-triggered Slack/Teams webhook export).

## Core Principles
- **Dual-Method Outage Confirmation:** Never treat ICMP silence alone as an outage or attack. `run_dual_outage_check` runs both ICMP and TCP probes and explicitly reports `icmp_filtered_tcp_up` when ICMP is dropped but TCP connects.
- **Evidence-Based Blast Radius:** Compute impacted devices, countries, and services strictly by BFS traversal over the current observed `TopologyGraph`.
- **Explicit Opt-In Integrations & Secret Hygiene:** Zero ambient outbound traffic. Tokens and webhook URLs are entered in password-masked inputs, displayed as `••••••••`, masked as `"***"` in `audit_logs`, and never echoed in HTTP error messages.

## Domain Model (`crates/netpath-core/src/model.rs`)
- `IncidentStatus`: `open | acknowledged | investigating | mitigated | resolved`
- `IncidentEventKind`: `detected | outage_check | acknowledged | note | commit_link | integration_sync | status_change | postmortem | alert_linked | recovered`
- `IncidentTimelineEvent`, `BlastRadiusSummary`, `IncidentRecord`
- `OutageHealthStatus`: `healthy | degraded | icmp_filtered_tcp_up | unreachable`
- `OutageCheckResult`
- `IntegrationKind`: `github | jira | pagerduty | slack_webhook | teams_webhook`
- `IntegrationConfig`, `ExternalCommitRef`, `IntegrationSyncResult`

## Engine (`crates/netpath-core/src/incidents.rs`)
- `classify_outage_status` and `run_dual_outage_check` (reusing `traceroute_target` and `probe_tcp_reachability`).
- `compute_blast_radius` (BFS over `TopologyGraph.links`).
- `sync_readonly_integration` (`ureq 3.x` HTTP GET for GitHub commits, PagerDuty incidents, Jira issues) and `send_incident_webhook` (explicit Slack/Teams POST).

## Persistence (`SQLite v6`)
- `incidents` and `incident_timeline` (`ON DELETE CASCADE`, cleared on `reset_session_data()`).
- `integrations` (preserved across `reset_session_data()`).

## UI (`src/components/IncidentCenterView.tsx`)
- New **Incidents** tab in `App.tsx` with open-incident count badge, dual outage check bar, blast radius view, interactive timeline replay scrubber, investigation notes, postmortem editor, and opt-in secret-masked integration panel.
