#!/usr/bin/env bash
# scenarios_portscan.sh — port-scan experiment (run on KALI as root).
#
# Design follows the three papers:
#   * Jung et al. 2004 (TRW): horizontal scans (many addresses), N = attempts to detect,
#     evasion by mixing in successful connections (EV1), distributed scans (DS1).
#   * Alsaleh & van Oorschot 2011: benign failures to temporarily-down services
#     are done on the SERVER side with service_outage.sh (run it during the test).
#   * Ring et al. 2018: slow scans — nmap -T1 (a probe every 15 s) and -T0
#     (every 5 min); UDP scans (ICMP unreachable indicator).
#
# EVERY run uses a NEW source address from KALI_POOL, so the state that TRW/UPSD
# keep per source cannot carry over from one run to the next (independent trials).
# Add the pool once:  for i in $(seq 101 119); do ip addr add 10.0.151.$i/24 dev eth1; done
#
#   sudo REPS=1 ./scenarios_portscan.sh          # validation capture (B)
#   sudo REPS=5 ./scenarios_portscan.sh          # test capture (C), ~10 h
#   sudo REPS=1 ONLY="V1 H1" ./scenarios_portscan.sh
set -u
cd "$(dirname "$0")"

# ---------- your lab (from ip -br a, 22 Nov) ----------
IFACE=eth1
SERVER=10.0.151.20
CLIENT=10.0.151.142
SUBNET=10.0.151.0/24
KALI_POOL=$(seq -f "10.0.151.%g" 100 119)
REPS=${REPS:-1}
GAP_MIN=${GAP_MIN:-240}; GAP_MAX=${GAP_MAX:-480}
ONLY=${ONLY:-}
export GT_FILE=${GT_FILE:-./gt_portscan.csv}
# ------------------------------------------------------

for a in $KALI_POOL; do
  ip -br addr show dev "$IFACE" | grep -q "$a/" || { echo "missing alias $a on $IFACE (see header)"; exit 1; }
done
POOL=($KALI_POOL); next=0
pick_src() { SRC=${POOL[$next]}; next=$(( (next + 1) % ${#POOL[@]} )); }

TOP100=$(nmap -oG - -v --top-ports 100 2>/dev/null | sed -n 's/.*TCP(100;\([^)]*\)).*/\1/p' | tr ',' ' ')
[ -z "$TOP100" ] && TOP100="21 22 23 25 53 80 110 111 135 139 143 443 445 993 995 1723 3306 3389 5900 8080"

connect_scan() {   # full TCP connects like nmap -sT, from address $1
  for p in $TOP100; do nc -z -w 1 -s "$1" $SERVER "$p" 2>/dev/null; done
}
evasion_mix() {    # Jung 2004: a scanner that knows one open service and keeps
                   # touching it between probes to drive the walk towards "benign"
  for p in $(seq 1000 1030); do
    curl -s -m 3 --interface "$1" -o /dev/null http://$SERVER/ ; sleep 2
    nc -z -w 1 -s "$1" $SERVER "$p" 2>/dev/null ; sleep 8
  done
}
distributed() {    # 3 sources, each slowly scans one third of ports 1-90
  local s1=$1 s2=$2 s3=$3
  nmap -sS -n -Pn -e $IFACE -S $s1 --scan-delay 20s -p 1-30  $SERVER >/dev/null 2>&1 &
  nmap -sS -n -Pn -e $IFACE -S $s2 --scan-delay 20s -p 31-60 $SERVER >/dev/null 2>&1 &
  nmap -sS -n -Pn -e $IFACE -S $s3 --scan-delay 20s -p 61-90 $SERVER >/dev/null 2>&1 &
  wait
}

# id | dst | variant | command  ($S = source address of this run)
SCENARIOS=$(cat <<'EOF'
V1|SERVER|syn-T4-top1000|nmap -sS -T4 -n -Pn -e $IFACE -S $S --top-ports 1000 $SERVER
V2|SERVER|connect-top100|connect_scan $S
V3|SERVER|syn-T2-p1-100 (0.4 s/probe)|nmap -sS -T2 -n -Pn -e $IFACE -S $S -p 1-100 $SERVER
V4|SERVER|syn-T1-p1-20 (15 s/probe)|nmap -sS -T1 -n -Pn -e $IFACE -S $S -p 1-20 $SERVER
V5|SERVER|syn-T0-p1-6 (5 min/probe)|nmap -sS -T0 -n -Pn -e $IFACE -S $S -p 1-6 $SERVER
V6|SERVER|masscan-p1-1000-rate300|masscan -p1-1000 $SERVER --rate 300 --wait 5 --adapter $IFACE --adapter-ip $S
V7|SERVER|udp-T4-top50|nmap -sU -T4 -n -Pn -e $IFACE -S $S --top-ports 50 $SERVER
H1|SUBNET|horizontal-T4-p22,80,443|nmap -sS -T4 -n -Pn -e $IFACE -S $S -p 22,80,443 $SUBNET
H2|SUBNET|horizontal-T1-p22-.1-.40|nmap -sS -T1 -n -Pn -e $IFACE -S $S -p 22 10.0.151.1-40
EV1|SERVER|evasion-mix-open80|evasion_mix $S
DS1|SERVER|distributed-3src-20s|distributed $S $S2 $S3
EOF
)

RUNLIST=$(for r in $(seq 1 "$REPS"); do echo "$SCENARIOS"; done | shuf)
total=$(echo "$RUNLIST" | grep -c .); n=0
while IFS='|' read -r id dstvar variant cmd; do
  [ -z "$id" ] && continue
  if [ -n "$ONLY" ] && [[ " $ONLY " != *" $id "* ]]; then continue; fi
  n=$((n+1))
  pick_src; S=$SRC; srcs=$S
  if [ "$id" = DS1 ]; then pick_src; S2=$SRC; pick_src; S3=$SRC; srcs="$S;$S2;$S3"; else S2=; S3=; fi
  dst=$( [ "$dstvar" = SUBNET ] && echo "$SUBNET" || echo "$SERVER" )
  echo "=== [$n/$total] $id ($variant) from $srcs"
  ./gt_run.sh "$id" portscan "$srcs" "$dst" "$variant" -- bash -c "
      $(declare -f connect_scan evasion_mix distributed)
      IFACE=$IFACE SERVER=$SERVER TOP100='$TOP100' S=$S S2=$S2 S3=$S3 SUBNET=$SUBNET
      $cmd" < /dev/null > "logs_${id}_$n.txt" 2>&1
  gap=$(( GAP_MIN + RANDOM % (GAP_MAX - GAP_MIN + 1) ))
  echo "    done, sleeping ${gap}s"; sleep "$gap"
done <<< "$RUNLIST"
echo "Finished. Ground truth: $GT_FILE"
