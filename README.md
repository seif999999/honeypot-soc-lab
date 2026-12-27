# Honeypot + SOC Lab

[![Tests](https://github.com/seif999999/honeypot-soc-lab/actions/workflows/tests.yml/badge.svg)](https://github.com/seif999999/honeypot-soc-lab/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

I put a fake SSH server on the internet, recorded who attacked it, and traced the traffic back to five automated campaigns.

**[Read the report (PDF)](docs/threat-report.pdf)** · [Markdown version](docs/threat-report.md)

## What I found

In 13 days the honeypot logged **698,309 events** from **2,685 IP addresses**. The first malware arrived in under six minutes.

| Campaign | What it does | IPs | Share of events |
|---|---|---:|---:|
| Go brute-forcer | Guesses root passwords at very high speed | 4 | 59.5% |
| mdrfckr | Plants an SSH key so it can come back later | 1,354 | 21.2% |
| bendi.py worm | Copies itself between servers, installs a remote agent | 34 | 2.4% |
| Redtail | Uploads a cryptominer and plants its own SSH key | 2 | 0.1% |
| 10Gbins dropper | Downloads malware for several processor types | 1 | under 0.1% |

- **Changing the password is not enough.** Two campaigns plant an SSH key that survives it.
- **The worm came only from Oracle Cloud.** All 34 of its IPs are Oracle addresses, and so was my server.
- **The loudest attacker was not the most dangerous.** Two IPs made 57.2% of the noise and installed nothing.

![Events per day](docs/attack-timeline-daily.png)
![Map of the 500 busiest source IPs](docs/attacker-map.png)

## How it works

![Architecture diagram](docs/architecture.png)

Cowrie runs on an Oracle Cloud server in Frankfurt. Logs travel over Tailscale to Wazuh on a local machine, and Python scripts turn the raw log into the report. More in [docs/architecture.md](docs/architecture.md).

The collection ran for 21 days, and Wazuh indexed 939,329 events in total. The logs for the last eight days were not kept, so the report covers the 13 days that can still be checked.

![Wazuh dashboard with all 939,329 events](docs/wazuh-all-events.png)

## Try it

Needs Python 3.10 or newer. The basic scripts use only the standard library and run on the bundled 100-event sample:

```bash
git clone https://github.com/seif999999/honeypot-soc-lab.git
cd honeypot-soc-lab
python analysis/parse_logs.py
python analysis/campaigns.py
```

Add `-i your-cowrie.json` to use your own log. Charts, the map, indexing and the PDF also need `pip install -r requirements.txt`.

```bash
python -m unittest discover tests     # code and documentation tests
python siem/tests/test_rules.py       # detection rules on real Wazuh 4.9.0 (needs Docker)
```

## What is in the repository

| Path | Contents |
|---|---|
| `docs/` | Report, architecture, runbook, charts, indicator lists (`ioc-*.csv`, `campaign-ips.csv`) |
| `analysis/campaigns.py` | Groups sessions into campaigns using explicit rules |
| `analysis/report_facts.py` | Recomputes every number in the report |
| `analysis/` (others) | Credentials, commands, geography, MITRE mapping, charts, IOC export, OpenSearch upload |
| `siem/rules/` | 21 Wazuh detection rules |
| `siem/tests/` | 25 test cases, run on the real Wazuh engine |
| `honeypot/`, `siem/setup.md` | Setup guides, and an anonymised log sample |

## Build your own

1. [Set up the honeypot](honeypot/setup.md)
2. [Set up Wazuh](siem/setup.md)
3. [Run it day to day](docs/runbook.md)

Only do this on infrastructure you own, and check your cloud provider's terms first.

## Author

**Seif Allah Nazmy**, Computer Science student (Cybersecurity), German International University, Cairo
[LinkedIn](https://www.linkedin.com/in/seif-allah-nazmy-a80a75241) · [GitHub](https://github.com/seif999999)

For education and research. Released under the [MIT License](LICENSE). IP geolocation by [DB-IP](https://db-ip.com). World outline from [Natural Earth](https://www.naturalearthdata.com).
