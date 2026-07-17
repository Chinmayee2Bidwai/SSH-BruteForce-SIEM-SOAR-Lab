#!/bin/bash
# =============================================================================
# SSH Brute-Force Detection & Mitigation Script (v2)
# Lightweight SOAR-style responder: watches auth.log in real time and blocks
# any source IP that exceeds a failed-login threshold within a sliding
# time window (instead of an all-time cumulative count).
# =============================================================================

LOG_FILE="/var/log/auth.log"
THRESHOLD=5          # failed attempts allowed
WINDOW_SECONDS=60     # sliding window, in seconds

declare -A ip_timestamps   # tracks recent failure timestamps per source IP

tail -Fn0 "$LOG_FILE" | while read -r line; do
    if echo "$line" | grep -q "Failed password"; then
        IP=$(echo "$line" | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -n 1)
        [ -z "$IP" ] && continue

        NOW=$(date +%s)

        # Append this failure's timestamp to the IP's history
        ip_timestamps["$IP"]="${ip_timestamps[$IP]} $NOW"

        # Prune timestamps that have aged out of the window
        NEW_LIST=""
        for ts in ${ip_timestamps[$IP]}; do
            if (( NOW - ts <= WINDOW_SECONDS )); then
                NEW_LIST="$NEW_LIST $ts"
            fi
        done
        ip_timestamps["$IP"]="$NEW_LIST"

        FAIL_COUNT=$(echo "$NEW_LIST" | wc -w)

        if [ "$FAIL_COUNT" -gt "$THRESHOLD" ]; then
            # Only block if not already blocked
            if ! iptables -C INPUT -s "$IP" -j DROP 2>/dev/null; then
                echo "[ALERT] $(date '+%F %T') - Brute-force detected from $IP ($FAIL_COUNT failures in ${WINDOW_SECONDS}s). Blocking traffic."
                iptables -A INPUT -s "$IP" -j DROP
            fi
        fi
    fi
done

# -----------------------------------------------------------------------------
# Known limitations (documented deliberately - see README "Limitations" section):
#   1. State (ip_timestamps) is held in memory only; a script restart clears it.
#   2. Blocks are permanent until manually cleared - no auto-expiry/cool-down.
#   3. IP-based blocking can be bypassed by an attacker rotating source IPs.
#   4. Does not yet distinguish a slow/low-volume credential-stuffing pattern
#      from a single legitimate user mistyping a password repeatedly.
# -----------------------------------------------------------------------------
