#!/usr/bin/env bash
# gt_run.sh — run ONE attack and record its ground truth.
#
# Usage:
#   ./gt_run.sh <scenario_id> <attack_type> <src_ip> <dst_ip_or_cidr> <variant> -- <command ...>
#
#   attack_type: portscan | ssh_bruteforce | dns_tunnel | exfil
#   src_ip     : the host whose traffic the detector should flag
#                (Kali for scans / brute force, the CLIENT for dns_tunnel / exfil)
#   dst_ip     : victim IP, a CIDR for horizontal scans, or "-" if not relevant
#   variant    : free text describing the intensity, e.g. "T4", "c=30s", "rate=50k"
#
# Appends one line to $GT_FILE (default ./ground_truth.csv):
#   run_id,scenario,attack_type,src_ip,dst_ip,variant,start_ts,end_ts,exit_code,host,command
#
# IMPORTANT: all VMs must have synchronised clocks (chrony/NTP), otherwise the
# ground truth cannot be matched with Zeek's timestamps.

set -u
GT_FILE="${GT_FILE:-./ground_truth.csv}"

if [ "$#" -lt 7 ] || [ "$6" != "--" ]; then
  echo "usage: $0 <scenario_id> <attack_type> <src_ip> <dst_ip> <variant> -- <command ...>" >&2
  exit 2
fi

scenario="$1"; attack_type="$2"; src_ip="$3"; dst_ip="$4"; variant="$5"
shift 6

if [ ! -f "$GT_FILE" ]; then
  echo "run_id,scenario,attack_type,src_ip,dst_ip,variant,start_ts,end_ts,exit_code,host,command" > "$GT_FILE"
fi

run_id="${scenario}-$(date +%Y%m%d-%H%M%S)-$RANDOM"
start_ts=$(date +%s.%N)
echo "[gt] $run_id START $(date -Is) : $*" >&2

"$@"
rc=$?

end_ts=$(date +%s.%N)
echo "[gt] $run_id END   $(date -Is) rc=$rc" >&2

# quote the command so commas do not break the CSV
cmd=$(printf '%s ' "$@" | sed 's/"/""/g')
q() { printf '"%s"' "$(printf '%s' "$1" | sed 's/"/""/g')"; }   # CSV-quote a field
echo "${run_id},${scenario},${attack_type},${src_ip},${dst_ip},$(q "$variant"),${start_ts},${end_ts},${rc},$(hostname),\"${cmd% }\"" >> "$GT_FILE"
