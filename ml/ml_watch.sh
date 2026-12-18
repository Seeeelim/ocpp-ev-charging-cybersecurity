#!/usr/bin/env bash
# Near-real-time detection: capture in 60s segments and score each one.
set -euo pipefail
KIT=~/ocpp_xir_ml; VENV=~/ocpp_ml_venv/bin/python; IFACE=${IFACE:-enp0s8}
CAPDIR=/var/lib/ocpp-ml/captures; LOG=/var/log/ocpp_ml_alerts.json
mkdir -p "$CAPDIR"
tcpdump -Z root -i "$IFACE" -s0 -G 60 -w "$CAPDIR/seg-%s.pcap" "host 192.168.100.20 and tcp port 8180" &
while true; do
  for f in "$CAPDIR"/seg-*.pcap; do
    [ -e "$f" ] || continue
    # only score completed (no longer being written) segments
    if [ -z "$(sudo lsof -t "$f" 2>/dev/null)" ]; then
      "$VENV" "$KIT/ml_to_wazuh.py" "$KIT/detector2.joblib" "$f" "$LOG" && rm -f "$f"
    fi
  done
  sleep 5
done
