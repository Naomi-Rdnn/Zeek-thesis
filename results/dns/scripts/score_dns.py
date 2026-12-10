import sys, csv, re
GRACE=120
ATTACK={"iodine.lab","dnstcp.lab","exfil3.lab","exfil4.lab","exfil5.lab"}
gt=list(csv.DictReader(open(sys.argv[1])))
notes=[]
for l in open(sys.argv[2]):
    p=l.rstrip("\n").split("\t")
    if len(p)<4 or "DNS_Tunnel" not in p[1]: continue
    m=re.search(r" of (\S+) within", p[3])
    notes.append((float(p[0]), p[2], m.group(1) if m else "?", p[3]))
tp=fn=0; used=set()
print("=== episodes ===")
for g in gt:
    s=float(g["start_ts"]); e=float(g["end_ts"]); dom=g["base_domain"]; exp=g["expect"]
    hits=[i for i,n in enumerate(notes) if n[2]==dom and s<=n[0]<=e+GRACE]
    used.update(hits)
    if hits:
        lat=round(min(notes[i][0] for i in hits)-s,1)
        wins=sorted(set(re.search(r"within ([\d.]+ \w+)",notes[i][3]).group(1) for i in hits))
        v="DETECTED lat %ss wins=%s"%(lat,wins)
    else: v="NOT detected"
    det=exp.startswith("detect")
    st = "TP" if (det and hits) else "FN" if (det and not hits) else "TN_evaded" if (not det and not hits) else "caught_slow"
    if det and hits: tp+=1
    if det and not hits: fn+=1
    print("%-8s %-12s expect=%-7s -> %s [%s]"%(g["run_id"],dom,exp,v,st))
print("=== false positives (benign domains) ===")
fp=0
for n in notes:
    if n[2] not in ATTACK: fp+=1; print("  FP",round(n[0],1),n[1],n[2])
if fp==0: print("  none")
P=tp/(tp+fp) if tp+fp else 1.0; R=tp/(tp+fn) if tp+fn else 1.0
F=2*P*R/(P+R) if P+R else 0
print("=== metrics (detect episodes; DT05 evade excluded) ===")
print("TP=%d FN=%d FP=%d"%(tp,fn,fp))
print("Precision=%.3f Recall=%.3f F1=%.3f"%(P,R,F))
