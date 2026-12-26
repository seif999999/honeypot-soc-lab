# Architecture

![Architecture diagram](architecture.png)

## How it fits together

1. **Attackers** connect to port 22 on a cloud server.
2. **Cowrie** answers instead of a real SSH server and writes every action to `cowrie.json`, one JSON object per line.
3. **Logs move to a local workstation** over a private Tailscale network, so the SIEM is never exposed to the internet.
4. **Wazuh** stores and displays the events.
5. **Python scripts** work on the raw log to produce the report, charts and indicator lists.

## Two ways to get logs into Wazuh

| | Live (Wazuh agent) | Bulk (`push_to_opensearch.py`) |
|---|---|---|
| Path | Agent on the honeypot → Wazuh manager → indexer | Log file → indexer |
| Dashboard | Yes | Yes |
| Detection rules and alerts | Yes | No, it skips the manager |
| Used for the published report | No | Yes |

## Components

| Component | Where | Role |
|---|---|---|
| Cowrie 2.9.19 | Oracle Cloud VM, Ubuntu 22.04, Frankfurt | Imitates SSH and records activity |
| Tailscale | Both machines | Private encrypted link |
| Wazuh 4.9.0 | Windows 11 workstation, Docker | Storage, dashboard, detection rules |
| `analysis/` | Workstation | Campaign grouping, charts, indicators, report numbers |

## Ports

| Port | Use | Reachable from |
|---|---|---|
| 22 | Redirected to Cowrie | Internet |
| 2222 | Cowrie itself | Redirected traffic only |
| 22222 | Real admin SSH, key only | Restrict to your own IP or Tailscale |
| 1514, 1515 | Wazuh agent to manager | Tailscale only |
| 443 | Wazuh dashboard | Workstation only |
| 9200 | Wazuh indexer | Workstation only |
| 55000 (or 56000 on Windows) | Wazuh API | Workstation only |

## Safety

- Use a separate cloud account or compartment with no route to anything important.
- Keep no real credentials on the honeypot.
- Treat captured files as live malware: never run them on a normal machine.
- Raw logs contain real IP addresses, so `.gitignore` keeps them out of this repository.
