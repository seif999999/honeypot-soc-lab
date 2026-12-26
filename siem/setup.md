# Wazuh setup

How to run Wazuh 4.9.0 on a Windows computer with Docker and receive honeypot alerts.

The agent connection, the rules and live alerts were tested in December 2026 with a real Cowrie, a Wazuh 4.9.0 agent and a Wazuh 4.9.0 manager. The Tailscale link was not part of that test.

## What you need

- Docker Desktop and Git
- 16 GB of RAM (this lab's machine; the indexer uses a lot)
- [Tailscale](https://tailscale.com/download), signed in to the same account as the honeypot

## 1. Install Wazuh

```powershell
git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.0
cd wazuh-docker\single-node
docker compose -f generate-indexer-certs.yml run --rm generator
```

**On Windows, port 55000 may be reserved.** If Docker reports a port error, change the manager's API port in `docker-compose.yml` from `"55000:55000"` to `"56000:55000"`.

```powershell
docker compose up -d
docker compose ps
```

Wait a few minutes, then open `https://localhost`. The browser warns about the certificate because it is self-signed.

## 2. Change the default password

The first login is `admin` / `SecretPassword`. **That password is public, so change it before loading data.**

It cannot be changed from the dashboard, because `admin` is a reserved user. Follow "Change the password of Wazuh users" in the [Wazuh Docker guide](https://documentation.wazuh.com/4.9/deployment-options/docker/wazuh-container.html).

## 3. Install the detection rules

From this repository's folder:

```powershell
docker cp siem\rules\cowrie-baseline-rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/
docker cp siem\rules\cowrie-phase2-rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/
docker exec single-node-wazuh.manager-1 sh -c "chown wazuh:wazuh /var/ossec/etc/rules/cowrie-*.xml && chmod 660 /var/ossec/etc/rules/cowrie-*.xml"
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

Load both files: the campaign rules build on the baseline rules. If the container has another name, find it with `docker ps`.

To test the rules without touching your own Wazuh:

```powershell
python siem\tests\test_rules.py
```

## 4. Get events in

### Live, with alerts

The honeypot runs a Wazuh agent that connects over Tailscale on ports **1514** (events) and **1515** (enrolment). Find this computer's address with `tailscale ip -4`, and use it as `SIEM_TAILSCALE_IP` in [honeypot/setup.md](../honeypot/setup.md#7-send-logs-to-wazuh-optional).

In Windows Firewall, allow incoming TCP 1514 and 1515 from `100.64.0.0/10` only, which is Tailscale's range. Never forward these ports on your router.

Check that the agent is active:

```powershell
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_control -l
```

Then log in to the honeypot yourself. In the dashboard, open **Discover**, choose `wazuh-alerts-*` and search for `rule.groups: honeypot`.

### In bulk, without alerts

To load an old log file into the dashboard:

```powershell
$env:OPENSEARCH_USER = "admin"
$env:OPENSEARCH_PASSWORD = "<your password>"
python analysis\push_to_opensearch.py -i C:\path\to\cowrie-all.json.gz --insecure
```

Then create an index pattern for `cowrie-honeypot` in the dashboard. This skips the Wazuh manager, so **no rules run on this data**.

## Problems

| Problem | Try |
|---|---|
| Port error on 55000 | Use `56000:55000`, as in step 1 |
| Dashboard not ready | Wait a few minutes, then `docker compose logs wazuh.indexer` |
| Agent not listed | From the honeypot: `nc -zv SIEM_TAILSCALE_IP 1514` |
| Agent active, but no honeypot alerts | Restart the manager (last command of step 3). If that fails, restart the agent, and make sure `cowrie.json` existed before it started |
| Alerts pause around midnight | Normal. Cowrie changes file, and the agent notices within about a minute. Nothing is lost |

> **Older versions of this guide used Filebeat on port 5044. That does not work:** the Wazuh manager does not listen there. Remove any `5044:5044` mapping you added.

## Stop, start and reset

Run these in `wazuh-docker\single-node`:

```powershell
docker compose down      # stop, keeps data
docker compose up -d     # start
docker compose down -v   # stop and DELETE all data
```
