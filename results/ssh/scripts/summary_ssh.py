#!/usr/bin/env python3
import csv, os, subprocess
from collections import OrderedDict
B = os.path.expanduser("~/thesis-lab/results/ssh")
ZC = "/opt/zeek/bin/zeek-cut"
GRACE = 120

def notices(path, note):
    if not os.path.exists(path):
        return []
    out = subprocess.run([ZC, "ts", "note"], stdin=open(path), capture_output=True, text=True).stdout
    return sorted(float(l.split("\t")[0]) for l in out.splitlines()
                  if len(l.split("\t")) >= 2 and l.split("\t")[1] == note)

eps = []
for r in csv.DictReader(open(os.path.join(B, "gt/gt_ssh.csv"))):
    eps.append({"s": r["scenario"], "v": r["variant"], "start": float(r["start_ts"]),
                "end": float(r["end_ts"]), "first": None})
eps.sort(key=lambda e: e["start"])

cnote = os.path.join(B, "logs/ssh_C_final/notice.log")
outside = 0
for ts in notices(cnote, "Thesis::SSH_Bruteforce"):
    hit = next((e for e in eps if e["start"] <= ts <= e["end"] + GRACE), None)
    if hit is None:
        outside += 1
    elif hit["first"] is None:
        hit["first"] = ts

print("=== 1. Per-source rule (Thesis::SSH_Bruteforce, threshold 10) on ssh_C ===")
by = OrderedDict()
for e in eps:
    d = by.setdefault(e["s"], {"v": e["v"], "runs": 0, "det": 0, "lat": []})
    d["runs"] += 1
    if e["first"] is not None:
        d["det"] += 1
        d["lat"].append(str(int(round(e["first"] - e["start"]))))
for k, d in by.items():
    print("%-5s %-22s runs=%d detected=%d latency_s=%s" % (k, d["v"], d["runs"], d["det"], ",".join(d["lat"]) or "-"))
TP = sum(1 for e in eps if e["first"] is not None)
FN = len(eps) - TP
print("notices outside attack windows on ssh_C (FP events): %d" % outside)

bfp = len(notices(os.path.join(B, "logs/ssh_benign180_thr10/notice.log"), "Thesis::SSH_Bruteforce"))
print("\n=== 2. Benign 3h (ssh_benign_180m) ===")
print("SSH_Bruteforce notices on benign: %d" % bfp)

FP = outside + bfp
P = TP / (TP + FP) if TP + FP else 0.0
R = TP / (TP + FN) if TP + FN else 0.0
F1 = 2 * P * R / (P + R) if P + R else 0.0
print("\n=== 3. Metrics (per-source rule) ===")
print("TP=%d FN=%d FP=%d Precision=%.3f Recall=%.3f F1=%.3f" % (TP, FN, FP, P, R, F1))

print("\n=== 4. Success rule (Thesis::SSH_Bruteforce_Success) on ssh_C ===")
print("success notices: %d" % len(notices(cnote, "Thesis::SSH_Bruteforce_Success")))

print("\n=== 5. Distributed rule (Thesis::SSH_Distributed_Bruteforce) on SB08 ===")
for name in ("ssh_SB08b_logs", "ssh_SB08d_logs"):
    p = os.path.join(B, "logs", name, "notice.log")
    dn = len(notices(p, "Thesis::SSH_Distributed_Bruteforce"))
    sn = len(notices(p, "Thesis::SSH_Bruteforce"))
    print("%-16s distributed_notices=%d per_source_notices=%d -> %s" % (name, dn, sn, "detected" if dn else "missed"))

print("\n=== 6. Wireshark (tshark) cross-check on ssh_C ===")
cc = os.path.join(B, "eval/wireshark_crosscheck.txt")
print(open(cc).read().strip() if os.path.exists(cc) else "crosscheck file missing")
