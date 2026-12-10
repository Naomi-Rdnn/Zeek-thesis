#!/usr/bin/env bash
# service_outage.sh — run on the SERVER during captures A, B and C.
# Alsaleh & van Oorschot (2011) show that TRW's false positives come from benign
# hosts failing against services that are TEMPORARILY unavailable. This script
# makes such outages happen at random times and logs them, so the evaluation
# contains these hard negatives and every false positive can be explained.
#
#   sudo DURATION=5h ./service_outage.sh
set -u
SERVICES=${SERVICES:-"nginx ssh"}          # systemd units to stop for a while
DURATION=${DURATION:-5h}
MIN_GAP=${MIN_GAP:-1200}; MAX_GAP=${MAX_GAP:-3600}   # 20-60 min between outages
MIN_LEN=${MIN_LEN:-60};   MAX_LEN=${MAX_LEN:-600}    # outage 1-10 min
LOG=${LOG:-./outages.csv}
[ -f "$LOG" ] || echo "service,start_ts,end_ts" > "$LOG"

case $DURATION in *h) secs=$(( ${DURATION%h} * 3600 ));; *m) secs=$(( ${DURATION%m} * 60 ));; *) secs=$DURATION;; esac
end=$(( $(date +%s) + secs ))
while [ "$(date +%s)" -lt "$end" ]; do
  sleep $(( MIN_GAP + RANDOM % (MAX_GAP - MIN_GAP + 1) ))
  svc=$(echo $SERVICES | tr ' ' '\n' | shuf -n1)
  len=$(( MIN_LEN + RANDOM % (MAX_LEN - MIN_LEN + 1) ))
  t0=$(date +%s.%N); systemctl stop "$svc"; echo "[outage] $svc down for ${len}s"
  sleep "$len"
  systemctl start "$svc"; t1=$(date +%s.%N)
  echo "$svc,$t0,$t1" >> "$LOG"
done
