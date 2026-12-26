# Honeypot setup

How to build the Cowrie honeypot used in this project on an Oracle Cloud server.

The Cowrie, agent and auto-start steps were tested in December 2026 on Ubuntu 22.04 with Cowrie 2.9.19 and Wazuh 4.9.0. The Oracle Cloud steps were not re-run.

> **This server will be attacked within minutes.** Keep nothing valuable on it, reuse no keys or passwords, and give it no access to your other systems.

## How the ports work

| Port | What answers | Open to |
|---|---|---|
| 22 | Cowrie (redirected to 2222) | Everyone |
| 2222 | Cowrie itself | Redirected traffic |
| 22222 | Your real admin SSH, key only | Your own IP |

## 1. Create the server

In the Oracle Cloud console, create an instance:

- **Image:** Ubuntu 22.04
- **Shape:** `VM.Standard.E2.1.Micro` (Always Free)
- **SSH key:** upload your public key

In its security list, allow incoming TCP **22** from `0.0.0.0/0`, and **22222** from your own IP only.

Connect:

```powershell
ssh -i C:\path\to\your-key.key ubuntu@VPS_IP
```

## 2. Move your own SSH to port 22222

Oracle's Ubuntu images come with their own firewall rules, so open the ports there too. **Do not use UFW:** Oracle warns that it can stop the server from booting.

```bash
sudo apt-get update
sudo apt-get install -y iptables-persistent
sudo iptables -I INPUT 1 -p tcp -m multiport --dports 22222,2222 -j ACCEPT
echo "Port 22222" | sudo tee /etc/ssh/sshd_config.d/10-admin-port.conf
sudo sshd -t && sudo systemctl restart ssh
```

**Keep this window open** and test the new port in a second one:

```powershell
ssh -i C:\path\to\your-key.key -p 22222 ubuntu@VPS_IP
```

Continue only when that works.

## 3. Install Cowrie

```bash
sudo apt-get install -y git python3 python3-venv python3-dev build-essential libssl-dev libffi-dev
sudo adduser --disabled-password --gecos "" cowrie
sudo su - cowrie
```

As the `cowrie` user:

```bash
git clone https://github.com/cowrie/cowrie.git
cd cowrie
git checkout v2.9.19
python3 -m venv cowrie-env
. cowrie-env/bin/activate
pip install --upgrade pip
pip install -e .

cat > etc/cowrie.cfg <<'EOF'
[honeypot]
hostname = webserver01

[ssh]
listen_endpoints = tcp:2222:interface=0.0.0.0
EOF

cowrie start
exit
```

Newer Cowrie releases exist. This version is pinned because it is the one tested here.

`cowrie.cfg` only needs the settings you change. Command recording and the JSON log are on by default. Do not give the `cowrie` user `sudo` rights.

## 4. Send port 22 to Cowrie

```bash
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
sudo netfilter-persistent save
```

From now on, port 22 is the honeypot. Always use 22222 for yourself.

## 5. Start Cowrie after a reboot

```bash
sudo crontab -u cowrie -e
```

Add this line:

```cron
@reboot cd /home/cowrie/cowrie && . cowrie-env/bin/activate && cowrie start >> var/log/cowrie/startup.log 2>&1
```

Use `.` and not `source`: cron runs `sh`, which has no `source` command.

## 6. Check that it works

From your own computer, log in to the honeypot with any password except `123456`, which Cowrie rejects by default, and run a command:

```powershell
ssh -p 22 root@VPS_IP
```

Then look at the log on the server:

```bash
sudo tail -n 5 /home/cowrie/cowrie/var/log/cowrie/cowrie.json
```

You should see your login and your command. Reboot once and check again.

## 7. Send logs to Wazuh (optional)

Set up Wazuh first: [siem/setup.md](../siem/setup.md). Cowrie must already have created `cowrie.json`, so finish step 6 before this.

Join the private network:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

Install the Wazuh agent, using the Tailscale IP of the Wazuh machine:

```bash
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo WAZUH_MANAGER="SIEM_TAILSCALE_IP" apt-get install -y wazuh-agent=4.9.0-1
sudo apt-mark hold wazuh-agent
```

The agent must not be newer than the manager, which is why the version is fixed.

Add this to `/var/ossec/etc/ossec.conf`, just before a closing `</ossec_config>` tag:

```xml
<localfile>
  <log_format>json</log_format>
  <location>/home/cowrie/cowrie/var/log/cowrie/cowrie.json</location>
</localfile>
```

Start it:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo grep -E "Connected to the server|cowrie" /var/ossec/logs/ossec.log
```

## Copy the logs for analysis

**Cowrie starts a new file every day.** `cowrie.json` holds only today, and older days are named `cowrie.json.YYYY-MM-DD`. Always collect them all:

```bash
sudo sh -c 'cat /home/cowrie/cowrie/var/log/cowrie/cowrie.json*' | gzip > ~/cowrie-all.json.gz
```

On your computer, from the repository folder:

```powershell
scp -i C:\path\to\your-key.key -P 22222 ubuntu@VPS_IP:cowrie-all.json.gz honeypot\sample-logs\
python analysis\campaigns.py -i honeypot\sample-logs\cowrie-all.json.gz
```

Git ignores raw logs in that folder, because they contain real IP addresses.

## Problems

| Problem | Try |
|---|---|
| Cannot reach your own shell | Use port 22222; port 22 is the honeypot |
| Port 22 refuses connections | `sudo ss -tlnp \| grep 2222`. If empty, start Cowrie |
| Port 22 times out | Check the security list and `sudo iptables -L INPUT -n --line-numbers` |
| Cowrie does not start after a reboot | Read `var/log/cowrie/startup.log` |
| No events in Wazuh | See [siem/setup.md](../siem/setup.md#problems) |

## References

[Cowrie documentation](https://docs.cowrie.org/) · [Oracle known issues (UFW)](https://docs.oracle.com/en-us/iaas/Content/Compute/known-issues.htm) · [Wazuh agent on Linux](https://documentation.wazuh.com/4.9/installation-guide/wazuh-agent/wazuh-agent-package-linux.html)
