import sys, csv, re
GRACE=120
MULTI={"com.mn","gov.mn","edu.mn","org.mn","net.mn","co.uk","ac.uk","com.au","co.jp","com.cn"}
ATTACK={"iodine.lab","dnstcp.lab","exfil3.lab","exfil4.lab","exfil5.lab","exfil31.lab","exfil32.lab","exfil41.lab","exfil42.lab"}
THR={60:30,300:60,1800:150}
def base(q):
    p=q.split(".")
    if len(p)<=2: return q
    l2=p[-2]+"."+p[-1]
    return p[-3]+"."+l2 if l2 in MULTI else l2
def sub(q,b): return q[:-(len(b)+1)] if len(q)>len(b) else ""
gt=list(csv.DictReader(open(sys.argv[1])))
Q=[]
for l in open(sys.argv[2]):
    p=l.rstrip("\n").split("\t")
    if len(p)<4: continue
    try: Q.append((float(p[0]),p[1],p[2].lower()))
    except: pass
NT=[]; LL=0
for l in open(sys.argv[3]):
    p=l.rstrip("\n").split("\t")
    if len(p)<4: continue
    if "DNS_Long_Label" in p[1]: LL+=1; continue
    if "DNS_Tunnel" not in p[1]: continue
    md=re.search(r" of (\S+) within",p[3]); mw=re.search(r"within ([\d.]+ \w+)",p[3])
    NT.append((float(p[0]),p[2],md.group(1) if md else "?",mw.group(1) if mw else "?"))
print("DNS_Long_Label (separate, NOT tunnel):",LL," DNS_Tunnel total:",len(NT),"\n")
print("=== 1. per-run validity ===")
for g in gt:
    s,e,dom,src=float(g["start_ts"]),float(g["end_ts"]),g["base_domain"],g["src"]
    qs=[q for (ts,h,q) in Q if h==src and base(q)==dom and s<=ts<=e]
    u=len(set(sub(q,dom) for q in qs))
    print("%-8s %-11s queries=%-4d unique=%-4d valid=%s"%(g["run_id"],dom,len(qs),u,len(qs)>0))
print("\n=== 2. per-run alert match ===")
for g in gt:
    s,e,dom,src=float(g["start_ts"]),float(g["end_ts"]),g["base_domain"],g["src"]
    h=sorted((ts,w) for (ts,sr,d,w) in NT if sr==src and d==dom and s<=ts<=e+GRACE)
    if h: print("%-8s %-11s first+%ss win=%s allwins=%s n=%d"%(g["run_id"],dom,round(h[0][0]-s,1),h[0][1],sorted(set(w for _,w in h)),len(h)))
    else: print("%-8s %-11s NO ALERT"%(g["run_id"],dom))
print("\n=== 3. alerts matching >1 run (double-count risk) ===")
dup=0
for (ts,sr,d,w) in NT:
    mm=[g["run_id"] for g in gt if g["src"]==sr and g["base_domain"]==d and float(g["start_ts"])<=ts<=float(g["end_ts"])+GRACE]
    if len(mm)>1: dup+=1; print("  ",round(ts,1),d,w,"->",mm)
if not dup: print("  none")
print("\n=== 4. unmatched DNS_Tunnel alerts (FP check) ===")
fp=0
for (ts,sr,d,w) in NT:
    if not any(g["src"]==sr and g["base_domain"]==d and float(g["start_ts"])<=ts<=float(g["end_ts"])+GRACE for g in gt):
        cls="attack-dom/outside-window(not FP)" if d in ATTACK else "BENIGN-DOMAIN (TRUE FP)"
        fp+=1; print("  ",round(ts,1),sr,d,w,cls)
if not fp: print("  none")
print("\n=== 5. DT05 measured unique per window ===")
g=[x for x in gt if x["run_id"]=="DT05-1"][0]
s,e,dom,src=float(g["start_ts"]),float(g["end_ts"]),g["base_domain"],g["src"]
ev=sorted((ts,sub(q,dom)) for (ts,h,q) in Q if h==src and base(q)==dom and s<=ts<=e)
for w in (60,300,1800):
    best=max([len(set(x[1] for x in ev if t0<=x[0]<t0+w)) for t0,_ in ev] or [0])
    print("  window %ds max_unique=%d threshold=%d -> %s"%(w,best,THR[w],"cross" if best>=THR[w] else "below"))
det=[g for g in gt if g["expect"].startswith("detect")]
TP=sum(1 for g in det if any(sr==g["src"] and d==g["base_domain"] and float(g["start_ts"])<=ts<=float(g["end_ts"])+GRACE for (ts,sr,d,w) in NT))
FN=len(det)-TP
g5=[x for x in gt if x["run_id"]=="DT05-1"][0]
d5=any(sr==g5["src"] and d==g5["base_domain"] and float(g5["start_ts"])<=ts<=float(g5["end_ts"])+GRACE for (ts,sr,d,w) in NT)
if d5: TP+=1
else: FN+=1
FPc=sum(1 for (ts,sr,d,w) in NT if d not in ATTACK and not any(g["src"]==sr and g["base_domain"]==d and float(g["start_ts"])<=ts<=float(g["end_ts"])+GRACE for g in gt))
P=TP/(TP+FPc) if TP+FPc else 1.0; R=TP/(TP+FN) if TP+FN else 1.0; F=2*P*R/(P+R) if P+R else 0
print("\n=== FINAL (DT05 = positive; missed = FN) ===")
print("TP=%d FN=%d FP=%d  Precision=%.3f Recall=%.3f F1=%.3f"%(TP,FN,FPc,P,R,F))
