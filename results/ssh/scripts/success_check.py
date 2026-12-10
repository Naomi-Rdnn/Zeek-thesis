#!/usr/bin/env python3
import csv, os, subprocess
B = os.path.expanduser("~/thesis-lab/results/ssh")
ZC = "/opt/zeek/bin/zeek-cut"
GRACE = 120

def cut(path, *f):
    out = subprocess.run([ZC] + list(f), stdin=open(path), capture_output=True, text=True).stdout
    return [l.split("\t") for l in out.splitlines() if l]

eps = list(csv.DictReader(open(os.path.join(B, "gt/gt_ssh.csv"))))
attackers = {e["src_ip"] for e in eps}
ssh = cut(os.path.join(B, "logs/ssh_C_final/ssh.log"), "ts", "id.orig_h", "auth_success")
nts = [float(r[0]) for r in cut(os.path.join(B, "logs/ssh_C_final/notice.log"), "ts", "note", "src")
       if r[1] == "Thesis::SSH_Bruteforce_Success"]
nsrc = [r[2] for r in cut(os.path.join(B, "logs/ssh_C_final/notice.log"), "ts", "note", "src")
        if r[1] == "Thesis::SSH_Bruteforce_Success"]

print("=== 4b. Success rule check on ssh_C (SB06 runs) ===")
real = 0
for e in eps:
    if e["scenario"] != "SB06":
        continue
    s, t = float(e["start_ts"]), float(e["end_ts"]) + GRACE
    ok = sum(1 for r in ssh if r[1] == e["src_ip"] and r[2] == "T" and s <= float(r[0]) <= t)
    n = sum(1 for x in nts if s <= x <= t)
    real += ok
    print("%s exit_code=%s attacker_successful_logins=%d success_notices=%d" % (e["run_id"], e["exit_code"], ok, n))
benign_ok = sum(1 for r in ssh if r[2] == "T" and r[1] not in attackers)
fp = sum(1 for x in nsrc if x not in attackers)
print("real attacker logins=%d success_notices=%d" % (real, len(nts)))
print("benign successful logins=%d success_notices_on_benign_sources=%d" % (benign_ok, fp))
