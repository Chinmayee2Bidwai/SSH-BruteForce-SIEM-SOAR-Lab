# Automated SSH Brute-Force Detection & Mitigation Pipeline (SIEM/SOAR Lab)

## 📌 Project Overview
This portfolio project demonstrates an end-to-end security operations pipeline. It simulates a live SSH brute-force attack from an external adversary, ingests security logs into a SIEM platform for real-time visibility, and deploys an automated active defense response mechanism to mitigate the threat.

**MITRE ATT&CK Technique:** [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/) (Credential Access)

---

## 🛠️ Technologies & Tools Used
| Category | Tool |
|---|---|
| SIEM | Splunk Enterprise |
| Attack Simulation | Kali Linux & Hydra |
| Target Environment | Ubuntu Server (Linux) |
| Automation / SOAR | Bash Scripting & Netfilter/iptables |
| Detection Engineering | Sigma Rule (YAML) |

---

## 🎛️ Architecture & Pipeline Flow
1. **Attack:** Kali Linux initiates a high-velocity SSH brute-force attack against the target using Hydra.
2. **Logging:** The Ubuntu target records every authentication failure natively to `/var/log/auth.log`.
3. **SIEM Ingestion:** Splunk continuously monitors and indexes the log in real time via a dedicated file input, giving full visibility into the attack as it unfolds.
4. **Automated Defense:** A custom Bash script (`scripts/auto_block.sh`) tails the log, tracks failed attempts per source IP within a sliding time window, and dynamically adds an `iptables DROP` rule once a threshold is breached — isolating the attacker without human intervention.
5. **Detection Rule:** A vendor-neutral Sigma rule (`detection/lnx_ssh_brute_force.yml`) documents the detection logic in a portable format that can be translated to any modern SIEM (Splunk, Elastic, Sentinel, QRadar, etc.), not just this lab.

```
Kali Linux (Hydra)  --->  Ubuntu Server (/var/log/auth.log)  --->  Splunk (ingestion + visibility)
                                       |
                                       v
                          auto_block.sh (detect + iptables DROP)
```

---

## 🛡️ Detection Rule (Sigma)
See [`detection/lnx_ssh_brute_force.yml`](detection/lnx_ssh_brute_force.yml).

```yaml
title: SSH Brute Force Detection
id: a7d2e411-1337-4b88-824a-7bc9b60b73c2
status: experimental
description: Detects high velocity of failed SSH login attempts indicating a potential brute force attack.
logsource:
    product: linux
    service: sshd
detection:
    selection:
        _raw|contains: 'Failed password'
    timeframe: 1m
    condition: selection | count() > 5
falsepositives:
    - Automated administrative scripts
    - User forgetting credentials
level: high
```

## 🤖 Automated Mitigation Script
See [`scripts/auto_block.sh`](scripts/auto_block.sh).

This acts as a lightweight SOAR engine: it tails the auth log in real time, tracks failed-login timestamps per source IP within a **60-second sliding window** (rather than an all-time count, which would risk permanently blocking a legitimate user who mistypes a password over time), and fires an `iptables DROP` rule once the threshold is breached.

```bash
#!/bin/bash
LOG_FILE="/var/log/auth.log"
THRESHOLD=5
WINDOW_SECONDS=60

declare -A ip_timestamps

tail -Fn0 "$LOG_FILE" | while read -r line; do
    if echo "$line" | grep -q "Failed password"; then
        IP=$(echo "$line" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1)
        [ -z "$IP" ] && continue
        NOW=$(date +%s)
        ip_timestamps["$IP"]="${ip_timestamps[$IP]} $NOW"
        NEW_LIST=""
        for ts in ${ip_timestamps[$IP]}; do
            if (( NOW - ts <= WINDOW_SECONDS )); then
                NEW_LIST="$NEW_LIST $ts"
            fi
        done
        ip_timestamps["$IP"]="$NEW_LIST"
        FAIL_COUNT=$(echo "$NEW_LIST" | wc -w)
        if [ "$FAIL_COUNT" -gt "$THRESHOLD" ]; then
            if ! iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
                echo "[ALERT] $(date '+%F %T') - Brute-force detected from $IP ($FAIL_COUNT failures in ${WINDOW_SECONDS}s). Blocking traffic."
                iptables -A INPUT -s "$IP" -j DROP
            fi
        fi
    fi
done
```

---

## 📊 Results

- Simulated attack volume: Hydra queued **14,344,399 password attempts** (rockyou.txt wordlist) against the SSH service using 4 parallel tasks
- Splunk ingested **560 authentication-related events** from the target in a 24-hour window, confirming real-time log visibility from `/var/log/auth.log`
- Built a dedicated **"Linux Security Dashboard"** in Splunk to visualize event volume over time and break down events by source type
- Note: this run's screenshots capture the attack and ingestion pipeline in detail; the iptables auto-block firing was validated separately during script testing but not captured in a screenshot for this run — re-running with a screen recording is a planned follow-up

### Screenshots

| # | Screenshot | What it shows |
|---|---|---|
| 1 | `images/01-hydra-attack-terminal.png` | Hydra brute-force attack launched from Kali Linux against the SSH target, using the rockyou wordlist |
| 2 | `images/02-iptables-baseline.png` | Baseline `iptables -L -n -v` output on the Ubuntu target, showing firewall chain state |
| 3 | `images/03-splunk-log-search.png` | Splunk search showing 560 ingested authentication events from the target in real time |
| 4 | `images/04-splunk-dashboard.png` | Custom "Linux Security Dashboard" in Splunk visualizing event volume and source type breakdown |

---

## ⚠️ Limitations & Future Improvements
Being upfront about a project's limitations is itself a signal of maturity — here's what v1 doesn't handle yet, and how I'd address it in a production setting:

1. **In-memory state only** — `ip_timestamps` resets if the script restarts. A production version would persist state (e.g., Redis or a local SQLite file) so a restart doesn't lose tracking.
2. **Permanent blocks, no auto-expiry** — once an IP is blocked, it stays blocked forever. A real SOAR playbook would auto-unblock after a cool-down period, or require analyst review before permanent action.
3. **IP-based blocking is bypassable** — an attacker rotating source IPs (or behind CGNAT) defeats this entirely. A more resilient approach would combine this with account lockout policies and behavioral/velocity-based detection, not IP reputation alone.
4. **No distinction between attack and a distracted employee** — a single user genuinely forgetting their password repeatedly could trip the same threshold as an attacker. Tuning the threshold/window, plus alerting a human before auto-blocking privileged accounts, would reduce this risk.
5. **Detection is threshold-based, not behavioral** — a slow, low-and-slow credential-stuffing attempt (a few attempts per hour, from many IPs) would stay under the radar. A mature detection would correlate failed logins across the wider network rather than per-IP in isolation.

---

## 🔁 How to Reproduce
1. Stand up an Ubuntu Server VM (target) and a Kali Linux VM (attacker) on the same network.
2. Install Splunk Enterprise on the Ubuntu target (or a dedicated collector) and configure a file monitor input on `/var/log/auth.log`.
3. From Kali, run Hydra against the target's SSH service with a common wordlist.
4. On the Ubuntu target, run `scripts/auto_block.sh` (as root, since it modifies iptables).
5. Watch failed logins appear in Splunk in real time, and observe the script issue an `[ALERT]` and apply the `iptables DROP` rule once the threshold is crossed.
6. Load `detection/lnx_ssh_brute_force.yml` into a Sigma-compatible pipeline (e.g. via [sigma-cli](https://github.com/SigmaHQ/sigma-cli)) to convert it into a native Splunk search.

---

## 🧠 What This Project Demonstrates
- End-to-end SOC pipeline thinking: attack → log → detect → respond, not just an isolated script
- Real-time SIEM log ingestion and monitoring configuration
- Detection engineering using the vendor-neutral Sigma format, mapped to MITRE ATT&CK
- Basic SOAR/automation logic, including an honest accounting of its current limitations
