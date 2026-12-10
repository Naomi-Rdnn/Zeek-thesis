#!/usr/bin/env python3
import subprocess, os, csv
ZEEK = "/opt/zeek/bin/zeek"
PKG = os.path.expanduser("~/thesis-lab/zeek/thesis/exfil.zeek")
PCAP_DIR = "/data/exfil_exp"
CFG = "/data/exfil_exp/exfil_cfg.zeek"
CFG_WL = "/data/exfil_exp/exfil_cfg_wl.zeek"
GT = os.path.expanduser("~/thesis-lab/results/exfil/eval/gt_exfil.csv")
WORK = "/tmp/exfil_score"
def detected(pcap, cfg):
    os.makedirs(WORK, exist_ok=True)
    for f in os.listdir(WORK):
        p = os.path.join(WORK, f)
        if os.path.isfile(p): os.remove(p)
    subprocess.run([ZEEK, "-r", os.path.join(PCAP_DIR, pcap), PKG, cfg],
                   cwd=WORK, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    nl = os.path.join(WORK, "notice.log"); n = 0
    if os.path.exists(nl):
        for line in open(nl):
            if not line.startswith("#") and "Thesis::Exfil" in line: n += 1
    return n
rows = list(csv.DictReader(open(GT)))
TP = FN = 0
print("=== Per-episode detection ===")
for r in rows:
    if r["label"] != "attack": continue
    n = detected(r["pcap"], CFG); det = n > 0
    TP += int(det); FN += int(not det)
    print("%-26s dst=%-16s notices=%d -> %s" % (r["episode"], r["dst"], n, "TP" if det else "FN"))
hn = [r for r in rows if r["label"] == "benign"][0]
hn_a = detected(hn["pcap"], CFG) > 0
hn_b = detected(hn["pcap"], CFG_WL) > 0
print("%-26s dst=%-16s no-allowlist=%s allowlist=%s" % (hn["episode"], hn["dst"], "FP" if hn_a else "TN", "FP" if hn_b else "TN"))
benign_fp = 0
def prf(tp, fn, fp):
    p = tp/(tp+fp) if tp+fp else 0.0
    r = tp/(tp+fn) if tp+fn else 0.0
    return p, r, (2*p*r/(p+r) if p+r else 0.0)
print("=== Metrics (benign 3h run: %d Exfil false positives) ===" % benign_fp)
for label, det in (("WITHOUT allowlist", hn_a), ("WITH allowlist", hn_b)):
    fp = int(det) + benign_fp
    p, r, f1 = prf(TP, FN, fp)
    print("%-18s TP=%d FN=%d FP=%d Precision=%.3f Recall=%.3f F1=%.3f" % (label, TP, FN, fp, p, r, f1))
