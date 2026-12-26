# Runbook

Short instructions for running the lab. First-time setup is in [honeypot/setup.md](../honeypot/setup.md) and [siem/setup.md](../siem/setup.md).

Addresses and secrets are placeholders. Never write real ones in this file.

## Connect

```powershell
ssh -i C:\path\to\your-key.key -p 22222 ubuntu@VPS_IP
```

Wazuh dashboard: `https://localhost`

## Daily check

On the honeypot:

```bash
sudo ss -tlnp | grep 2222                                               # Cowrie is listening
sudo tail -n 1 /home/cowrie/cowrie/var/log/cowrie/cowrie.json           # the last event is recent
sudo systemctl is-active wazuh-agent                                    # the agent runs (live mode only)
df -h /                                                                 # there is free disk space
```

An open port 22 is attacked constantly. If the last event is hours old, something is wrong.

## Start, stop, restart Cowrie

```bash
sudo su - cowrie
cd cowrie && . cowrie-env/bin/activate
cowrie status     # or: start, stop, restart
```

## Back up the logs

**Do this every week, and always before deleting the server.** The last eight days of this project's own collection were lost because the logs were not kept.

Cowrie starts a new file each day, so copy all of them:

```bash
sudo sh -c 'cat /home/cowrie/cowrie/var/log/cowrie/cowrie.json*' | gzip > ~/cowrie-$(date +%F).json.gz
```

Then, on your computer:

```powershell
scp -i C:\path\to\your-key.key -P 22222 "ubuntu@VPS_IP:cowrie-*.json.gz" C:\path\to\backup\
python analysis\parse_logs.py -i C:\path\to\backup\cowrie-YYYY-MM-DD.json.gz
```

Check that the first and last dates are what you expect before you delete anything.

Captured files are in `/home/cowrie/cowrie/var/lib/cowrie/downloads/`. **Treat them as live malware.** If you copy them, use a password-protected archive and open it only in an isolated virtual machine.

## When something breaks

| Symptom | First steps |
|---|---|
| Cowrie stopped | `cowrie start`, then read `var/log/cowrie/cowrie.log`. Check `df -h` and `free -m` |
| No events, but Cowrie is running | `sudo iptables -t nat -L PREROUTING -n`. The redirect from 22 to 2222 must be there |
| Dashboard does not open | `docker compose ps`, then `docker compose up -d` |
| No live alerts | See [Problems](../siem/setup.md#problems) in the Wazuh guide |
| Tailscale down | `sudo tailscale up` |

## If the honeypot itself is compromised

Signs: an unknown process outside the `cowrie` user, a login you do not recognise in `last`, or unexpected outgoing traffic.

1. Stop the instance in the Oracle console. Do not try to clean it.
2. Remove it from Tailscale.
3. Replace the admin SSH key and any other key that was on it.
4. Build a new server from the setup guide.

## Update

Cowrie, as the `cowrie` user in `~/cowrie` with the environment active:

```bash
git fetch --tags
git checkout <new version tag>
pip install --upgrade -e .
cowrie restart
```

Wazuh: follow the [official upgrade guide](https://documentation.wazuh.com/current/deployment-options/docker/upgrading-wazuh-docker.html). Upgrade the manager before the agent, then run `python siem\tests\test_rules.py`.

## Refresh the report

```powershell
python analysis\report_facts.py -i <log>    # prints every number
python docs\build_pdf.py                    # rebuilds the PDF
python -m unittest discover tests           # checks that the documents match the data
```
