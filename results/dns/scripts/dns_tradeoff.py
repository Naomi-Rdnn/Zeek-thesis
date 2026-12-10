import sys
MULTI={"com.mn","gov.mn","edu.mn","org.mn","net.mn","co.uk","ac.uk","com.au","co.jp","com.cn"}
IGNORE={"10.0.151.20"}
def base(q):
    p=q.split(".")
    if len(p)<=2: return q
    l2=p[-2]+"."+p[-1]
    return p[-3]+"."+l2 if l2 in MULTI else l2
def sub(q,b): return q[:-(len(b)+1)] if len(q)>len(b) else ""
rows=[]
for l in open(sys.argv[1]):
    p=l.rstrip("\n").split("\t")
    if len(p)<3 or p[1] in IGNORE or p[2] in ("","-"): continue
    try: rows.append((float(p[0]),p[1],p[2].lower()))
    except: pass
rows.sort(); t0=rows[0][0]; W=1800
seen={}
for ts,host,q in rows:
    b=base(q); seen.setdefault((host,b,int((ts-t0)//W)),set()).add(sub(q,b))
bw=sorted((len(s) for s in seen.values()),reverse=True)
hours=(rows[-1][0]-t0)/3600
print("Benign %.2f h; top 30-min benign window unique counts: %s"%(hours,bw[:6]))
atk={"DT05_slow":45,"DT03_fast(30min)":120,"tunnel":2374}
print("\nthr |benign_FP_windows| "+" ".join(atk.keys()))
for T in [30,45,60,90,120,129,130,150,200]:
    fp=sum(1 for v in bw if v>=T)
    d=" ".join(("catch" if m>=T else "miss") for m in atk.values())
    print("%4d | %4d | %s"%(T,fp,d))
print("\nNote: benign CDN ceiling = %d (30-min). Slow attack DT05 max = 45."%bw[0])
