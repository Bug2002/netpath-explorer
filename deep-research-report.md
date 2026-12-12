# NETPATH EXPLORER – Master Technical Plan

## Overview

**NETPATH EXPLORER** is a comprehensive network intelligence, observability and cybersecurity forensics platform. It continuously monitors local endpoints and network traffic, reconstructs every packet/connection path, enriches infrastructure and threat intelligence, and presents an interactive, educational view of the entire journey.  The core principles are: **“nothing silently discarded, nothing falsely claimed, everything evidence-based.”** No hop, device or change is assumed – unknown values are explicitly marked unknown. High-fidelity data from endpoint sensors, network captures, OS telemetry and external sources are stitched together into three linked topologies (physical, network, service) and a unified incident investigation timeline. User interactions open “microscope” panels showing all observed evidence (packets, logs, config), confidence and missing information. Animations and a learning academy teach how requests traverse the world and how attacks are detected. 

This document specifies the architecture, data models, modules, UI, animations, integrations, and development roadmap. It consolidates every requirement from our discussion and validates technical assumptions with authoritative sources. It is meant as a developer-ready blueprint.

## Architecture Overview

```mermaid
flowchart LR
    subgraph Local Sensors
      A[Npcap (packet capture)] 
      B[Windows ETW/WFP] 
      C[Sysmon]
      D[IP Helper API]
      E[Application Agents]
      A --> F[Capture Pipeline] 
      B --> F
      C --> F
      D --> F
      E --> F
    end
    subgraph Distributed Sensors (optional)
      Z[Zeek / Suricata Sensor] 
      Y[Cloud/K8s Agents] 
      Z --> F
      Y --> F
    end
    F[Data Ingestion & Processing] --> G[Flow Correlator] 
    F --> H[Packet Store (PCAPNG)] 
    F --> I[SQLite Event DB]
    F --> J[Log/Event Store (ClickHouse)]
    G --> I
    G --> H
    G --> J
    subgraph Enrichment/Detection
      K[Route Discovery (traceroute/Atlas)]
      L[ASN/BGP Lookup]
      M[Reverse DNS/GeoIP]
      N[Threat Engines (Suricata/Zeek/Wazuh)]
      O[Anonymizer Detection]
      K --> G
      L --> G
      M --> G
      N --> G
      O --> G
    end
    subgraph UI [NETPATH EXPLORER UI (Tauri + React)]
      P[Packet Inspector]
      Q[Topology / Global Map]
      R[Connection & Process View]
      S[Incident & Alerts]
      T[Analytics Dashboard]
      U[Security Academy]
      I --> P & Q & R & S & T & U
      J --> R & S & T
      G --> P & R & S
    end
```

**Components:** Local **Windows Agent** collects network and system data (Npcap for raw packets, WFP/ETW for per-socket events, Sysmon for DNS & connection logs, IP Helper API for TCP/UDP tables). Optional sensors like **Zeek** or **Suricata** can run on-prem or in cloud to capture mirrored traffic. A **Data Ingestion Pipeline** decodes packets (e.g. via TShark/Wireshark libraries), reconstructs flows and application requests (HTTP/DNS/TLS/etc.), and stores raw PCAPs and metadata in an efficient store (e.g. PCAPNG files plus time-series DB). A **Correlation Engine** links packets⇔connections⇔processes⇔files, associates with routes and devices. **Threat Intelligence Modules** (IDS/IPS rulesets, anomaly detectors, Wazuh/Sysmon correlation, MITRE ATT&CK mapping) analyze the stream. **Anonymizer Intelligence** (VPN/proxy/Tor detection) processes tunnel logs and IP geodata. All components annotate data with source/sensor, timestamp, confidence and evidence pointers. 

The **UI** (Tauri/Rust back-end + React frontend) presents multiple interactive views (packet inspector, tree topology, globe, timelines, dashboards, learning labs). Each node/link/packet is clickable to reveal detailed evidence panels. Animations (3D globe with ocean cables, traffic flow, attack highlights) are grounded in actual data. Nothing is shown without basis: unknown hops/links are labeled “unidentified” rather than fabricated.

All communications (e.g. agent⇔backend, integrations) use secure channels. Data at rest is encrypted; sensitive PII is not stored unless explicitly permitted and redacted. Every datum has audit lineage and retention metadata.

## Data Model and Evidence Schema

We define unified schemas for *observed items*, ensuring every packet/flow/process is traceable. 

- **PacketRecord**: captures each frame sniffed. Key fields: timestamp, interface, direction, src/dst MAC/IP, ports, protocol, length, TCP flags/seq/ack, payload hash, sensor ID, capture status (dropped?).
- **FlowRecord (Connection)**: groups packets by 5-tuple+protocol and reconstructs session metadata. Fields: start/end time, total bytes, packet count, retransmits, latency/jitter stats, process PID (if known), sequence of PacketRecord refs.
- **RequestRecord**: application-level transactions (e.g. HTTP, DNS query, DB query). Fields: request ID, flow ID, headers, payload metadata, duration, related PacketRecords.
- **DnsEvent**: query and response with query name, type, answers, timing.
- **TlsSession**: client/server hello details, cipher, certificate fingerprints, SNI, handshake time.
- **ProcessRecord**: OS process event with PID, executable path, user, parent PID, network handles (bound sockets), hostnames.
- **FileEvent**: file read/write with path, process, hashes, encryption/compression events.
- **EndpointEvent**: Sysmon/ETW events (like net session created, file accessed, DNS query). 
- **Device/Link Model** (Inventory): each discovered network component (router, switch, AP, cable, etc) has an identity record with UID, type, vendor, model, interfaces, firmware, MACs/IPs, location, first/last seen, discovery method, confidence. Each **LinkRecord** connects two ports: fields for medium, negotiated speed, duplex, errors, optical readings, cable label.
- **GeoRecord**: GeoIP lookup with lat/long (plus accuracy radius), ASN, ISP.
- **AlertRecord**: each security or outage alert with ID, time window, severity, description, MITRE mapping, affected flows/devices, evidence pointers (to Packet/Flow IDs, EndpointEvents).
- **IncidentRecord**: Collates related alerts into an incident timeline, with root-cause hypothesis and status.
- **TopologyGraph**: computed relationships among discovered components (adjacency lists).

```mermaid
classDiagram
  class PacketRecord {
    +string Timestamp
    +string SensorID
    +string Interface
    +enum Direction {Ingress,Egress}
    +ip SrcIP, DstIP
    +int SrcPort, DstPort
    +string Protocol
    +int Length
    +int TCPFlags
    +int SeqNum, AckNum
    +bool Captured
    +string PayloadHash
    +ref FlowID
  }
  class FlowRecord {
    +string FlowID
    +string Protocol
    +ip SrcIP, DstIP
    +int SrcPort, DstPort
    +Timestamp StartTime, EndTime
    +int BytesTx, BytesRx
    +int PacketCount
    +int Retransmits
    +float AvgLatency, Jitter
    +ref ProcessID
  }
  class ProcessRecord {
    +int PID
    +string ExecutablePath
    +string User
    +ref ParentPID
    +list(SrcIP, DstIP, Port)
  }
  class Device {
    +string DeviceID
    +enum Type {Router,Switch,AP,Modem,Server,...}
    +string Name
    +string Vendor, Model, Firmware
    +list(IP/MAC addresses)
    +list(Port IDs)
    +string Location, Owner
    +datetime FirstSeen, LastSeen
    +enum Confidence {Exact,Verified,Estimated,Unknown}
  }
  class LinkRecord {
    +string LinkID
    +ref EndDeviceA, EndPortA
    +ref EndDeviceB, EndPortB
    +string Medium
    +int SpeedMbps
    +string Duplex, MTU
    +float RX_Power, TX_Power (optical)
    +int RX_Errors, TX_Errors
    +enum Status {Up,Down,Unknown}
  }
  class AlertRecord {
    +string AlertID
    +string Type
    +enum Severity {Info,Low,Medium,High}
    +string Description
    +list(ref EvidenceIDs)
    +list(ref AffectedFlowIDs)
    +list(ref AffectedDeviceIDs)
    +string MITRE_Techniques
    +enum Confidence
  }
  PacketRecord --> FlowRecord
  FlowRecord --> ProcessRecord
  LinkRecord --> Device
  AlertRecord --> FlowRecord
  AlertRecord --> PacketRecord
  AlertRecord --> Device
```

All relationships are stored so any packet can be traced to its flow, process, device and vice versa. Entries include source (e.g. “Npcap”, “Zeek agent”, “Sysmon”), capture confidence and any unknown fields. For example, a traceroute hop with no reverse-DNS is stored as an `UnknownDevice` entry with IP but missing name/manufacturer.

## Modules and Components

### 1. Endpoint Observability

- **Npcap Packet Capture (Windows):** Use Npcap (WinPcap successor) driver to capture raw packets on all NICs. Configure promiscuous or monitor mode as needed. Ensure capturing loopback and wireless if available.  
- **WinPcap/Npcap SDK:** Use Npcap’s API (libpcap compatible) for packet filtering and capture. Npcap supports capturing 802.11 in monitor mode.  
- **Windows Filtering Platform (WFP) & ETW:** Employ WFP callouts (ALE layers) to capture socket creation, connect/listen calls, and filter per-connection traffic. WFP can label traffic with process identity (via normalized filename) at connection time. Use ETW (Event Tracing) to collect lower-level network stack events if needed (e.g. NDIS).  
- **Sysmon Agent (optional):** Use Sysinternals Sysmon to log key endpoint events: 
  - **Network Connections (Event ID 3):** logs every TCP/UDP connect with process GUID/ID, image, source/dest IP & ports, protocol.  
  - **DNS Queries (Event ID 22):** logs each DNS query by process, domain, answer.  
  - **File create/Delete, process start, etc.** for data exfiltration correlation.  
  These supplement WFP with persistent logs linking processes to network activity.  
- **IP Helper API:** Periodically call `GetExtendedTcpTable`/`GetExtendedUdpTable` to retrieve lists of current TCP/UDP endpoints with owning PID. Supports IPv4/IPv6 and can give owning process IDs. Use this for fallback on missed connections.  
- **Firewall Hook (optional):** With user consent, install a WFP transparent filter for basic blocking or custom alerting (e.g. isolate suspicious process).

All endpoint data (packet captures, WFP/ETW events, Sysmon logs) feed into the Data Ingestion Pipeline. Each network packet is timestamped, and interfaces (including virtual VPN adapters) are tracked. This allows distinguishing an encrypted tunnel’s “outer” packets from any decrypted “inner” flows (if captured). WFP’s ALE allows tagging flows with ProcessID and Image path, so we know which app generated each flow. Sysmon provides high-fidelity event logs for process-network correlation. 

### 2. Packet Decoding & Flow Reconstruction

- **Protocol Dissection:** Use Wireshark’s TShark libraries or an embedded packet parsing library (via `pcap_sendpacket()`, etc) to decode packet contents up the stack: Ethernet/IP, TCP/UDP, then application protocols (HTTP, DNS, TLS, etc.).  
- **Flow Correlator:** Group packets into “flows” (bidirectional 5-tuple sessions) and “requests” (e.g. an HTTP request spanning multiple segments) with precise timing. Record metrics: throughput, retransmission count, RTT. Identify new vs existing flows; handle out-of-order and dropped packets.  
- **Packet & Flow Linking:** Each PacketRecord has a pointer to its FlowRecord. If a packet begins a new flow (SYN), the Correlator creates a new FlowRecord with PID from WFP/Sysmon if available. This preserves that *one request may span multiple packets* and *multiple requests may share one connection*.  
- **TCP State Tracking:** Compute TCP round-trip times, handshake times, window sizes. Measure TCP connect time and SYN/ACK latency. Mark flow as TLS or HTTP based on port or initial packets.  
- **Loss & Retransmission:** Track sequence gaps to detect losses/retransmits. Mark suspicious resets or injection.  
- **DNS Resolution Tracking:** Match DNS queries/responses to flows. Record latency and any mismatches (possible DNS spoofing).  
- **TLS Metrics:** Capture TLS handshake details: certificate issuer and validity, ciphersuite, TLS version. Log certificate fingerprint and issuer for anomaly detection.  
- **Web Request Timing:** If endpoint instrumentation (browser devtools/proxy) is available, correlate HTTP request/response events with flows for detailed timing (e.g. DNS lookup time, TCP handshake time, TLS handshake time, first byte, full body).  

The pipeline stores all this in the event database. E.g.: “Flow #1234: TCP from 10.0.0.5:52104 → 93.184.216.34:443, started 14:03:01.200, ended 14:03:02.500, bytes 8000→8000, RTT 120ms, User: Alice, Process: chrome.exe (PID 5678)”. Every piece of metadata (timestamps, bytes, user, process) comes from combining packet capture with OS telemetry.

### 3. Infrastructure & Topology Discovery

To show a complete path, NETPATH must discover and identify every network component on the route.

- **ARP/NDP Scans:** On the LAN, use ARP and IPv6 Neighbor Discovery to map switches/routers. Conflicting ARP (same IP, different MAC) is flagged (possible spoofing).  
- **LLDP/CDP:** Poll network devices for link-layer discovery info (via SNMP or LLDP frames) to enumerate neighbor ports and device identity.  
- **SNMP / RESTCONF / NETCONF:** Where credentials are configured, pull interface tables, ARP tables, routing tables, VLANs, MAC forwarding tables and even physical chassis info from routers/switches/firewalls. This provides device names, interface mapping, link speeds and errors. Use SNMP MIB-II (RFC3418) and Interface MIB (RFC2863) for standard counters (speed, status, in/out octets, errors).  
- **Network Inventory (CMDB):** Integrate any existing asset inventory to seed device names, serials, location. Use it to cross-validate discovered devices.  
- **Traceroute Probing:** Perform ICMP/UDP/TCP traceroutes to remote destinations and CDN endpoints. Collect each responding hop’s IP, RTT and reverse-DNS. Enrich with ASN/BGP data via whois/RIR databases. Note that traceroute only reveals “friendly” routers that send TTL-exceeded; many ISP/core routers may not reply, so gaps are normal. Mark *“missing hops”* if continuous.  
- **RIPE Atlas & Public Probes:** When investigating an external path, query RIPE Atlas measurements (or run our own Atlas probes) to get multi-angle traceroutes and geolocations. This provides independent confirmation of routes, latency, and identifies where the likely submarine-cable transitions occur. (However, we still label anything that cannot be confirmed as *“estimated route”*.)  
- **Submarine Cables & IXPs:** Maintain a database of known undersea cable systems and Internet Exchange Points (e.g. from TeleGeography or public APIs). If traceroute endpoints align with a cable landing or known IXP IP range, annotate the hop accordingly (with a confidence flag). Use ocean and country boundaries to draw cables on the globe (as estimated paths, not precise).  
- **Cloud & CDN Discovery:** Use DNS (e.g. EDNS client subnet, whois) to identify if a destination is a CDN edge (Cloudflare, Akamai, AWS CloudFront) or cloud datacenter. Enrich with provider/region metadata (via IP2Location or IPInfo API).  
- **Server Inventory:** For known endpoints under management (on-prem servers, VMs, containers, Kubernetes nodes), use agent or API integration to map service names, roles and infrastructure. Correlate these to observed IPs.  

All discovered devices and links form the **Physical Topology** (Layer 1). Independently, we build the **Network Topology** (Layer 2) showing subnets, VLANs, BGP domains, ASNs and route paths. Application and microservice dependencies form the **Service Topology** (Layer 3). RFC8345’s multi-layer model is a useful reference for structuring these layers (nodes, links, layers) – treat our topology as a layered graph of ports/interfaces and virtual nodes. 

**Component Profiles:** Every router/switch/AP gets a profile (identity panel) with fields like hostname, vendor/model, firmware, interfaces, BGP status, CPU/memory (from SNMP), etc. Every link shows type (copper/fiber/wireless), negotiated speed/duplex, error counters, cable ID if known, and optical metrics if fiber (laser power, wavelength). We never guess: e.g., if LLDP isn’t present, we show “Device: Unknown router (IP 203.0.113.5)”. Unknown fields remain blank. For Internet transit hops, we show ASN owner and RIR geolocation (with a broad accuracy range).  

## Routing & Geography

- **ICMP/UDP/TCP Traceroute:** Actively probe target IPs (internal servers, CDN IPs) with TTL-limited probes. Record each hop’s IP, RTT. Attempt TCP traceroute on common ports to elicit responses through firewalls.  
- **Reverse DNS/BGP Lookup:** For each responding hop IP, perform a reverse DNS lookup and WHOIS/RIR query to get hostname and AS owner. We do not trust a hostname as authoritative device name, but display it if known. AS number gives network operator and country.  
- **IP Geolocation:** Use GeoIP databases (e.g. MaxMind) to get approximate lat/long of each hop IP, but present the result as a region with accuracy radius, not a false precise pin. Many IPs map only to a country or city-level accuracy.  
- **Route Visualization:** On the world map/globe, draw a line following the geo-path of each router hop (with curved great-circle segments). Overlay known submarine cable routes for visualization context, but label them “estimated cable path” to avoid implying certainty. For oceanic segments, highlight as “undersea” with cable name if evidence supports it.  
- **Asymmetric Routes:** If forward and return paths differ (detected via two traceroutes), either annotate both or highlight divergence.  User can toggle “follow reply path” to trace responses back (using ICMP echo replies or symmetric flows). 

*Key point:* Router replies in traceroute do not reveal their model or link medium. We only show what we have evidence for (IP, RTT, ASN). “Ghost routes” are common; any hop we cannot identify is shown as “Unknown network hop (IP x.x.x.x)”.

## Threat Detection & Security Forensics

NETPATH integrates **signature and behavior-based detection** across all layers (endpoint, LAN, WAN, cloud). It correlates any anomaly with the actual packet/flow evidence. The system aims to detect suspicious actions **even if the technique is unknown a priori**, via anomalies and multi-signal correlation.

**Detection Engines:**  
- **Suricata IDS/IPS:** Run Suricata in parallel on captured traffic. Use up-to-date rulesets (Emerging Threats, ETPro) for known signatures (malware, exploits, C2, lateral movement, exfil patterns). Suricata can log HTTP, DNS, SMB, TLS events and extract files, providing alerts for traffic-based threats. It outputs JSON (EVE) which we ingest as AlertRecords.  
- **Zeek (Bro):** Use Zeek for deep protocol analysis: it excels at analyzing unknown or custom protocols and detecting subtle anomalies (DNS tunneling, HTTP anomalies, C2 heuristics). Zeek’s logs (conn, dns, http, tls, etc.) feed the pipeline and can trigger custom scripts (Zeek scripts) for suspicious patterns.  
- **Wazuh/OSSEC (Endpoint):** For host-based logs (Windows Event Log, Linux audit). Correlate these with network events. Example: Wazuh can alert on unusual file-access or process creation, which we link to network flows.  
- **Behavioral/Anomaly:** Baseline normal behavior per host/network: usual traffic volumes, standard services, known destinations. Flag deviations (e.g. sudden outbound to new IP, or DNS spikes) even without a signature.  
- **MITRE ATT&CK Mapping:** Classify every alert by MITRE Tactic/Technique to provide context (e.g. T1071.001 for DNS exfiltration). Use this for education and completeness, but an alert is driven by observed activity, not simply filling a matrix.  

**What We Detect:**  
- **Local Network Attacks:** ARP/DHCP spoofing, rogue APs, MAC/IP conflicts, DNS hijacking. E.g. if gateway MAC suddenly changes, generate an ARP spoof alert and mark affected flows.  
- **MitM Indicators:** Unusual HTTP/TLS certificate mismatches, proxies detected (proxy server network patterns, or unexpected HTTP Via headers). TLS interception will show as a different cert issuer in Zeek logs; repeated certificate changes may indicate a proxy.  
- **Malicious Scanning:** Port scanning (many connection attempts in short time) triggers IDS alert. Service enumeration patterns.  
- **Brute-Force & Auth Anomalies:** Repeated failed login attempts flagged via IDS/Zeek on application logs.  
- **Web Attacks:** SQLi/XSS signatures via Suricata (WAF rules), odd HTTP URIs. Unusual header injection or cookie events.  
- **Lateral Movement:** New SMB connections between internal machines, RDP attempts, ssh to unusual hosts. Suricata/Zeek logs internal flows, Wazuh logs login events.  
- **Malware & C2:** Known C2 domains/IPs detection, DNS tunneling (Zeek’s `dns_tunnel` plugin). Beaconing patterns (regular small DNS or HTTPS to unknown endpoints). Suricata’s ET opens inline scanners can catch known malware signatures.  
- **Data Exfiltration:** Outbound large data transfers, especially over uncommon protocols (DNS, ICMP, FTP, new HTTPS endpoints). E.g. if a client reads many sensitive files then opens a new SSL connection to a cloud storage IP, flag for investigation. Correlate file hash logs with network flow logs.  

Every alert includes technical evidence (packet snippets, flow IDs, process name, etc.), confidence level, and explanation. For example:

```
SECURITY EVENT #NX-0452
Possible DNS Exfiltration (MITRE T1071.004)
Source: Workstation-01 (PID 1234 firefox.exe)
Observed: 230 DNS queries with high entropy subdomains to 203.0.113.50 (a new external resolver), total 1.2MB data in 15s.
Evidence: Packet logs of queries with encoded data, Zeek dns.log entries, Sysmon Event 22 with process attribution.
Confidence: Medium (uncommon behavior, but could be large software update).
Action: Further file & SSL logs needed to confirm.
```

Citations: The attack patterns draw on known frameworks (MITRE ATT&CK) and best practices. For example, Suricata is documented as an IDS/IPS engine that logs HTTP, DNS, SMB, TLS sessions; Zeek provides detailed protocol analysis. We use both to ensure broad coverage.

**Correlation Rules:** Build rule sets that link events. For instance, if a process reads sensitive files *and then* a large TLS upload starts, join those events into one incident with end-to-end context. Use unique flow/process IDs to trace across logs. 

**Adaptive Learning:** The system can allow an admin to label an alert as benign or true compromise; use this feedback to refine behavioral baselines. All alert metadata (source logs, rule triggered, packet snippet) is stored to prevent black-box decisions.

## Anonymizer & Destination Intelligence (ANON TRACE)

When traffic is tunneled through VPNs, proxies or Tor, NETPATH identifies what it can **without breaking encryption**:

- **Protocol/Port Analysis:** Detect common VPN protocols (IKEv2/IPsec, OpenVPN UDP/TCP, WireGuard) by observing UDP tunnels or characteristic port/IP combos. Recognize SSL/TLS tunnels (OpenVPN, Cloud VPN).  
- **Endpoint Fingerprinting:** At the endpoint agent, if a VPN client interface exists, note its remote endpoint IP and protocol.  E.g., a tun0 interface sending all traffic to 198.51.100.34:51820 suggests WireGuard to that IP.  
- **Public Anonymizer Lists:** Use APIs like MaxMind Anonymous IP, IPinfo, AbuseIPDB and Tor relay lists to classify an IP as VPN, datacenter, Tor exit, public proxy, or residential proxy. For example, 198.51.100.34 might be in the MaxMind VPN list.  
- **Tor Detection:** If a destination is a known Tor exit (on Tor project public list), or if the connection behaves like Tor (entry to Tor network can be seen as TLS to an IP flagged as “Tor”), mark it.  
- **Multi-Hop Inference:** If we observe traffic from endpoint to VPN server A, and then separately see traffic from A to B without matching NAT, we infer a chain (VPN A -> proxy B). Show each observed hop. According to MITRE, defenders often only see “last proxy” before traffic enters their network. NETPATH will report “Last Observed Infrastructure: VPN server at ASN X (ISP Y) – no further relay detected.”  
- **Inner vs Outer Flow:** On Windows, monitor both the physical adapter (encrypted outer flow) and the virtual (tun/tap) adapter or Sysmon logs for the inner connections. For instance, if chrome.exe connects to 203.0.113.5 on virtual adapter, record that inner destination as “observed via VPN interface.” Zeek’s `tunnel.log` can help correlate inner/outer flows when capturing on Linux.  
- **Destination Tracing:** If a flow goes through an anonymizer, attempt to detect the *final destination*:
  - If unencrypted (DNS/HTTP cleartext), simply log it as usual.
  - If HTTPS, log the SNI from the ClientHello (if any) and final IP.  
  - If traffic is end-to-end encrypted (e.g. an encrypted file upload to unknown IP), note bytes and timestamp, but cannot see content.  
  - Attempt a parallel resolution: e.g. if a DNS query followed the data, link those.  
- **Reporting:** In the “Anon Trace” panel, display: 
  1. **Last Observed Host:** e.g. “WireGuard VPN server – 198.51.100.34 (ASN 12345, Country)”.  
  2. **Inferred Relay (if any):** e.g. “Suspected residential proxy (unverified) – no direct observation.”  
  3. **Final Visible Destination:** e.g. “Final host 203.0.113.200 (Cloud Storage S3, AWS us-east-1)”.  
  4. **Data Correlation:** Amount of data, originating process, files involved (file hashes/sizes if known).  
  5. **Unknowns:** Mark where the path was opaque (e.g. traffic inside VPN was encrypted, or proxy details hidden).  

**Important:** *We do not claim to “deanonymize” beyond the last visible hop.* The user identity behind a VPN or Tor entry is not revealed without out-of-band data. Our job is to show what is visible and what isn’t. For example: “Connection from PC->VPN->(??)->final server. The VPN provider IP is known, but we have no record of what happened inside that tunnel.”

## Incident & Outage Investigation

When an outage or anomaly is detected, NETPATH tracks the event through the entire network-service chain:

- **End-to-End Flow Check:** On any failure (packet loss, no response), automatically run traceroutes and ping to isolate failure point. If a request fails, compare to historical success paths.  
- **Monitoring Correlation:** Integrate authorized telemetry (SNMP traps, server health API, cloud status, Kubernetes health). For instance, if a web server container crashed, SNMP alert or Kubernetes event correlates with observed lost traffic.  
- **Outage Alerts:** If packet loss or 100% RTT spikes on a link/device, raise an outage alert on that component (e.g. “Local gateway unreachable”). Do not mistake monitoring silence for an attack; have dual methods (ICMP pings + TCP probes) to confirm.  
- **Incident Timeline:** For each incident, record timeline: detection time, acknowledgement, investigation steps, fix applied, recovery time. Link to commit IDs or config changes that caused or fixed it (via GitHub/Jira integration). For example, if a BGP route flapped, note the config commit in the router’s repo that changed the prefix.  
- **Dependency Graph:** Use stored topology and service mapping to compute blast radius. E.g. if an ISP link is down, highlight all dependent services/countries.  
- **Postmortem and Lessons:** After resolution, allow attaching a postmortem note to the incident. Store for historical replay (“time machine” mode) so engineers can play back what the system saw at each step.  

## UI & Visualization

The UI is a modern desktop app (Rust/Tauri back end with React/TypeScript front end) for Windows. It has these major screens:

- **Live Network Monitor:** Summary of incoming/outgoing throughput, top talkers, current alerts.  
- **Packet Inspector:** A Wireshark-like view: raw packet list and detail pane. Packets color-coded by protocol; users can filter by flow or protocol. Drag a flow here to see its packets and timeline.  
- **Connection/Process View:** Table of active connections (like `netstat`), showing local/remote, process, bytes, duration. Clicking a connection zooms to its flow graph and device path.  
- **Infrastructure Explorer:** An expandable tree: _This PC_ → _Local Router_ → _ISP Node_ → … → _Destination Server_. Each node is clickable to inspect its identity panel. The tree uses actual discovered components. Unidentified hops appear as “Unknown hop”. Users can expand or collapse branches.  
- **Topology Diagram:** 2D force-directed graph of components: devices as nodes (with icons for routers, switches, servers), links as edges. Layers can be toggled (physical vs logical). Nodes are clickable.  
- **Global Map/Globe:** World map with animated lines showing actual data flow. For a selected flow/incident, highlight the route overlaid on the globe. Undersea cables and AS outlines provide context (lightly drawn).  
- **Packet Timeline:** For a given flow or incident, show a timeline chart of events (packet send/receive, alerts triggered, route probes) with zoomable view.  
- **Incident Center:** Lists active incidents/alerts. Each alert expands into full forensic detail: timeline of relevant events, packet captures, impacted flows/devices, recommended actions.  
- **Data Leak Investigator:** Specialized view for suspicious transfers: shows file metadata, process chain, network flow, destination, and allows stepping through packets in the transfer.  
- **Anonymizer Trace:** When a VPN/proxy is detected, a dedicated panel shows the chain (end-user → VPN → [inferred proxy] → final host) with evidence levels.  
- **Academy & Simulation:** Interactive tutorials: Users can run simulated scenarios (ARP spoofing, DNS attack, MITM) in a sandbox. The UI then shows the anomaly in realtime with annotations. A “Learning Mode” overlays explanations and quizzes on each UI element.  
- **Settings & Logs:** Configuration of sensors, capture filters, integration credentials (read-only tokens for cloud APIs, no direct writing by default), and viewable audit logs.

**Interactivity:** All nodes/packets/alerts have context menus (“Inspect”, “Mark Benign”, “View Raw Log”). Drill-down interactions must show both the human-readable explanation and the underlying evidence (e.g. raw packet hex with offset). Animation (e.g. an alert blast icon) should originate from the actual component in the topology, not be purely decorative.

**Acceptance Criteria:** Each UI element must link to real data. For example, the “ISP Link Down” alert must link to the actual flow record that timed out, not just a guessed artifact. No placeholder values in the UI: if something is unknown, the interface shows a question mark or “N/A (no data)”.

## Integrations & Data Pipelines

- **Databases:** Local use SQLite (embedded) for fast metadata store (user settings, config, lightweight logs) and ClickHouse (or TimescaleDB) for large-volume event/flow storage. PCAPNG files for raw packets.  
- **OpenTelemetry:** Use an OpenTelemetry Collector pipeline for app and UI telemetry (for performance monitoring, not packet data). Could optionally forward select metrics/logs to Prometheus/Grafana for custom dashboards.  
- **Message Queues:** Architect for optional distributed sensors: use Kafka or Redpanda to stream events from probes. Core architecture should run on single machine, with queue abstracted (even an in-memory queue) but be ready for scale-out.  
- **Incident Management APIs:** Integrate with PagerDuty/Jira/GitHub/GitLab APIs (read-only at first). For example, automatically tag a network incident in Jira with related device and timestamp. Link to a commit diff via GitHub if a config change is correlated.  
- **Cloud/API Connectors:** Use AWS/Azure/GCP SDKs (with user’s credentials) to fetch cloud network info: VPC subnets, security groups, gateway logs, load balancer health, etc. Similarly, Kubernetes API (or Cilium/Hubble) to map pod networking.  
- **ChatOps:** Allow exporting alerts to Slack/Teams via webhook; notification channels can be configured per severity.  
- **SAML/OAuth2:** Optionally integrate with corporate SSO for user authentication in the UI.  

All integrations must be explicit opt-in. For example, the user manually enters a PagerDuty token to enable incident ticketing. No ambient data is exfiltrated.

## Roadmap & Phasing

We recommend an incremental development approach with clear MVP boundaries:

1. **MVP (Endpoint Explorer)** – Window-level agent capturing local packets (Npcap), processes, sockets and flows. A basic UI showing local process-to-IP map, packet list, and simple stats. No remote traceroute yet, minimal threat rules.
2. **Stage 2 (Network & Routing)** – Add traceroute/Atlas route discovery, AS info, expand UI to show LAN devices (gateway) and remote hops. Map showing path and globe visualization.  
3. **Stage 3 (Infrastructure Inventory)** – Integrate device discovery (SNMP/LLDP), building physical topology. Link components.  
4. **Stage 4 (Threat Detection Core)** – Integrate Suricata and Zeek; initial set of signature rules and anomaly detectors. Build Alert Center UI. Include Sysmon/DNS logging correlation.  
5. **Stage 5 (Data Leak & Anonymization)** – Process file/network correlation, show large outbound flow incidents, anonymizer chain tracing.  
6. **Stage 6 (Incidents & Integrations)** – Full incident timeline feature, connect to PagerDuty/Github, outage detection.  
7. **Stage 7 (Visual/Academy)** – Polish animations, globe underlay, simulation lab scenarios, interactive tutorials.  
8. **Stage 8 (Scale & Hardening)** – Optimize performance (multi-threading, C++/Rust heavy parts), Docker/Linux port, high-availability clustering.  

**Milestones & Acceptance:** Each stage should have testable features. E.g. Stage 4: “Sysmon event 3 triggers alert in UI” or “Suricata alerts for simulated scan.” Use PCAP fixtures and VM labs for integration tests. Measure performance (e.g. 1 Gbps traffic handling) and ensure UI update latency is within 1 second for normal loads.

## Implementation Details

- **Tech Stack:** Rust for performance-critical agents and back-end services; Tauri (Rust) + React/TypeScript for cross-platform desktop UI. On Windows, use the official Npcap driver and Windows APIs. Plan a Linux/eBPF agent later (Cilium/Hubble as reference for container visibility).  
- **Capture Pipeline:** Use libpcap (via Npcap) to capture, then hand off to a Rust parsing library (e.g. `pnet` or native). For deep parsing, embed TShark’s packet_dissection (if licensing allows) or use Rust packet libraries.  
- **Data Storage:** PCAPNG for raw packets (segment by hour/day, ring buffer to limit disk). Use SQLite for config/index, and ClickHouse (or similar column store) for flows and logs (supports high ingest and SQL).  
- **Back-end Architecture:** Modular Rust services/processes (or threads) for Capture, Decode, Correlate, Detection, Enrichment. Use message-passing (channels) between modules.  
- **Frontend:** Tauri app spawns background Rust processes and communicates via JSON over localhost or via WebSockets. UI uses React with Cytoscape.js for topology graphs, Three.js or MapLibre for 3D globe.  
- **APIs/Data Contracts:** Define JSON schemas for events (Packet, Flow, Alert). All inter-module communication should use protobuf or flatbuffers to minimize overhead (proto best for cross-language and versioning). Document these schemas in a shared module.  
- **Deploy:** Single EXE installer on Windows. Include Npcap installer silently. Defaults to monitor mode only. Provide service/daemon for headless mode.  

## Security, Privacy & Compliance

- **Data Handling:** All captured data is treated sensitive. Raw payloads beyond header are not stored by default (except optionally HTTPS SNI). Users can choose to store application data (e.g. URLs) but by default only metadata.  
- **Encryption:** All persistent data at rest must be encrypted (Disk encryption for PCAP/DB). Network communications (e.g. atlas API calls) use TLS. UI login uses OS user auth.  
- **Access Control:** Local app can run as admin/privilege to capture, but UI enforces its own user roles (e.g. a “viewer” vs “admin” mode).  
- **Audit:** All significant actions (start capture, delete log, config change) are logged with timestamp and user. Provide audit log view.  
- **Regulatory:** Do not capture passwords or personal data inadvertently. For example, if sniffing Wi-Fi, avoid collecting any encryption keys. Adhere to any legal requirements for packet capture (user must have permission on network).  
- **Open Source Compliance:** Use only open-source libraries with compatible licenses (MIT/Apache/GPL for UI, PCAP libraries) or obtain commercial licenses. Npcap is free for open source and has commercial license for enterprise.  

## Testing Strategy

- **Unit Tests:** For parsing (PCAP → PacketRecord), for flow correlation logic, for data model classes.  
- **Integration Tests:** Use pcap fixture files to simulate complex scenarios (multi-hop traceroute, VPN traffic, ARP spoof, multi-stage attack) and verify UI output. Tools: Python for PCAP generation, virtual networks.  
- **Performance Tests:** Stress-test packet capture (simulate 1G/10G NIC via pcap replay) to measure CPU/memory. Ensure our pipeline can keep up and drop conditions are reported.  
- **End-to-End Security Tests:** Penetration testing in a lab: run known exploits (e.g. SQLi, Metasploit) to confirm detection and no data leak.  
- **Usability:** Verify that every UI action (e.g. “Expand router node”) correctly fetches data and shows evidence.  

## Key References

- **Npcap:** Modern WinPCap for Windows packet sniffing.  
- **Windows Filtering Platform (WFP):** Kernel API for socket filtering and per-process network context.  
- **Microsoft IP Helper API:** `GetExtendedTcpTable` to enumerate TCP connections with PIDs.  
- **Sysmon Documentation:** Sysmon Event ID 3 logs connections with ProcessId and IP. Sysmon Event ID 22 logs DNS queries with process attribution.  
- **Suricata:** High-performance NIDS/NIPS that logs JSON events (HTTP, DNS, TLS, etc.).  
- **Zeek (Bro):** Network analysis framework for protocol logging (conn.log, http.log, dns.log, tls.log).  
- **MITRE ATT&CK:** Framework for threat technique classification (Exfiltration T1071, etc). Use for educational mapping.  
- **RIPE Atlas:** Global probe network for traceroute/ping measurements. Useful for multi-vantage path analysis.  
- **MaxMind GeoIP & Anonymous IP Databases:** For IP ownership, location, and VPN/proxy classification.  
- **Tor Project:** Volunteer-run anonymizing network; “traffic is relayed and encrypted three times… thousands of Tor relays”.  
- **LLDP/Cisco CDP, SNMP MIB-II (RFC3418), IF-MIB (RFC2863):** For device discovery and interface counters.  
- **Prometheus/Grafana:** For collecting metrics/logs/traces if scaling to an observability stack (Tempo, Loki).  
- **Cilium Hubble:** Example of service-level network observability in Kubernetes.  
- **Educational Labs:** CTF guides for ARP spoofing, DNS poisoning to construct Academy content (e.g. MITRE Enclave, TryHackMe modules).  

Each external dependency or protocol is checked for license compatibility (e.g., Npcap’s clause, Suricata’s GPL, Docker usage policy for any images).  

## Conclusion

This specification provides the detailed blueprint for building NETPATH EXPLORER as an enterprise-grade solution. It covers every component from packet capture to cloud integration, ensures full data lineage, and embeds educational context. The final product will allow learners and operators to watch a packet travel through networks and infrastructure, see exactly what is observed at each step, and understand the underlying networking and security principles, all at “top level” fidelity. 

**Nothing is assumed; everything is observed, logged, and explained**. 

