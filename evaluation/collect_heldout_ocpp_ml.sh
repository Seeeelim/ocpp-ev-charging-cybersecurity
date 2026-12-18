#!/usr/bin/env bash
# Collect independent OCPP ML validation PCAPs on ocpp-csms (.20).
# A4 files contain ONLY one attack-client Faulted attempt; status reset is
# performed AFTER the PCAP is closed, so benign reset is not mislabeled attack.
set -Eeuo pipefail
MODE=${1:-}
COUNT=${2:-1}
IFACE=${IFACE:-enp0s8}
OUT="$HOME/ml_validation_pcaps"
META="$HOME/ml_validation_ground_truth"
REMOTE=selim@192.168.100.30

if [[ "$MODE" != normal && "$MODE" != a4 ]]; then
  echo 'Usage: bash collect_heldout_ocpp_ml.sh {normal|a4} [number-of-runs]' >&2; exit 2
fi
[[ "$COUNT" =~ ^[1-9][0-9]*$ ]] || { echo 'Count must be positive integer' >&2; exit 2; }
for bin in sudo tcpdump timeout ssh date sha256sum; do
  command -v "$bin" >/dev/null || { echo "Missing $bin" >&2; exit 1; }
done
mkdir -p "$OUT" "$META"
sudo -v
sudo -n true || { echo 'sudo authorization unavailable' >&2; exit 1; }

for ((i=1; i<=COUNT; i++)); do
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  if [[ "$MODE" == normal ]]; then
    PREFIX="NORMAL-VAL"; DUR=80
  else
    PREFIX="A4-VAL"; DUR=35
  fi
  name="${PREFIX}-${stamp}-${i}"
  pcap="$OUT/${name}__ocpp.pcap"
  log="$META/${name}.log"
  echo "RUN $i/$COUNT -> $pcap"
  echo "scenario=$MODE UTC_start=$(date -u +%FT%TZ)" > "$log"
  sudo -v

  # Full OCPP port capture: includes both legitimate station and attacker.
  sudo -n timeout --signal=INT "$DUR" tcpdump -Z selim \
    -i "$IFACE" -nn -s 0 -U \
    -w "$pcap" 'host 192.168.100.20 and tcp port 8180' \
    > "$META/${name}.tcpdump.log" 2>&1 &
  pid=$!
  sleep 2
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" || true
    echo "FAIL tcpdump did not start: $name" >&2
    exit 1
  fi

  ok=1
  if [[ "$MODE" == normal ]]; then
    echo 'NORMAL: With SAP XIR-CP01 connected, use SteVe Manager to start'
    echo 'connector 1 with XIR-TAG01, let it charge, and remotely stop it.'
    if read -r -t 65 -p 'Press ENTER after the charge completes: ' _; then
      echo 'manual_charge_finished_operator=yes' >> "$log"
    else
      echo 'manual_charge_finished_operator=no' >> "$log"
      ok=0
    fi
  else
    echo 'A4: sending ONE forged Faulted from .30 (no reset inside this capture)'
    if ssh -o ConnectTimeout=10 "$REMOTE" \
      'cd "$HOME/ocpp-a4-tools" && ./venv/bin/python -u a4_impact.py status --connector 1 --status Faulted --error-code GroundFailure --info ml-heldout' \
      >> "$log" 2>&1; then
      echo 'attack_command_ok=yes' >> "$log"
    else
      echo 'attack_command_ok=no' >> "$log"
      ok=0
    fi
  fi

  # Let timeout close the file regardless of packet arrivals.
  wait "$pid" 2>/dev/null || true
  echo "UTC_capture_closed=$(date -u +%FT%TZ)" >> "$log"

  if [[ "$MODE" == a4 ]]; then
    echo 'Restoring Available AFTER capture closed (this reset is NOT in the test PCAP).'
    if ssh -o ConnectTimeout=10 "$REMOTE" \
      'cd "$HOME/ocpp-a4-tools" && ./venv/bin/python -u a4_impact.py status --connector 1 --status Available --error-code NoError --info ml-heldout-reset' \
      >> "$log" 2>&1; then
      echo 'reset_command_ok=yes' >> "$log"
    else
      echo 'WARNING: status reset failed; check connector state in SteVe' >&2
      echo 'reset_command_ok=no' >> "$log"
      ok=0
    fi
  fi

  if [[ "$ok" -ne 1 ]]; then
    echo "INVALID RUN, exclude from evaluation: $name" >&2
    mv "$pcap" "$pcap.INVALID" 2>/dev/null || true
    exit 1
  fi
  if ! tcpdump -r "$pcap" -c 1 >/dev/null 2>&1; then
    echo "EMPTY PCAP: $name" >&2
    mv "$pcap" "$pcap.INVALID" 2>/dev/null || true
    exit 1
  fi
  echo "sha256=$(sha256sum "$pcap" | cut -d' ' -f1)" >> "$log"
  echo "CAPTURED: $name"
  echo 'Verify the event in the corresponding attack transcript / SteVe records before using labels.'
done
