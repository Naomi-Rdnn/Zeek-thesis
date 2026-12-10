#!/usr/bin/env bash
# run_grid.sh - run Zeek on ONE recorded pcap with several parameter settings and
# evaluate every setting against the same ground truth.
#
# Alsaleh & van Oorschot (2011): results of TRW-like detectors change strongly
# with small parameter changes -> report a range, not one hand-picked setting.
#
#   PCAP=C.pcap GT="gt_kali.csv" NETINFO=netinfo.zeek NETS=10.0.151.0/24 \
#     ./run_grid.sh                       # uses the default grid below
#   GRID=my_grid.txt ./run_grid.sh        # one "name|zeek redefs" per line
#
# Output: grid/<name>/{notice.log,thesis_features.log,res/} and grid/summary.csv
set -eu
cd "$(dirname "$0")"
ZEEK=${ZEEK:-zeek}
: "${PCAP:?set PCAP=...}" "${GT:?set GT=...}" "${NETS:?set NETS=10.0.151.0/24}"
NETINFO=${NETINFO:-}
OUT=${OUT:-grid}
PKG=${PKG:-$(cd ../zeek && pwd)/thesis}

DEFAULT_GRID=$(cat <<'EOF'
default|
trw_eta9|Thesis::trw_pd=0.9 Thesis::trw_pf=0.1
trw_eta999|Thesis::trw_pd=0.999 Thesis::trw_pf=0.001
upsd_minFP|Thesis::upsd_eta1=999.0 Thesis::upsd_eta0=0.001
upsd_binary|Thesis::upsd_alpha_weighted=F
upsd_window30s|Thesis::upsd_window=30sec
EOF
)
GRID_TXT=$( [ -n "${GRID:-}" ] && cat "$GRID" || echo "$DEFAULT_GRID" )

mkdir -p "$OUT"
PCAP_ABS=$(readlink -f "$PCAP")
NETINFO_ABS=$( [ -n "$NETINFO" ] && readlink -f "$NETINFO" || true )
GT_ABS=$(for g in $GT; do readlink -f "$g"; done)

while IFS='|' read -r name redefs; do
  [ -z "$name" ] && continue
  echo "=== $name  ($redefs)"
  d="$OUT/$name"; rm -rf "$d"; mkdir -p "$d"
  ( cd "$d" && $ZEEK -C -r "$PCAP_ABS" "$PKG" $NETINFO_ABS policy/tuning/json-logs \
        "Site::local_nets={$NETS}" $redefs > zeek_stdout.txt 2>&1 )
  python3 evaluate.py alerts --gt $GT_ABS --notices "$d/notice.log" --outdir "$d/res" \
        > "$d/res.txt" 2>&1 || true
done <<< "$GRID_TXT"

python3 - "$OUT" <<'PY'
import csv, glob, os, sys
out = sys.argv[1]; rows = []; header = None
for f in sorted(glob.glob(os.path.join(out, "*", "res", "alerts_summary.csv"))):
    name = f.split(os.sep)[-3]
    with open(f) as fh:
        r = list(csv.reader(fh))
    header = ["config"] + r[0]
    rows += [[name] + x for x in r[1:]]
if header:
    with open(os.path.join(out, "summary.csv"), "w", newline="") as fh:
        w = csv.writer(fh); w.writerow(header); w.writerows(rows)
    print(f"-> {out}/summary.csv ({len(rows)} rows)")
PY
