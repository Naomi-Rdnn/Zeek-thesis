import sys
MULTI={"com.mn","gov.mn","edu.mn","org.mn","net.mn","co.uk","ac.uk","com.au","co.jp","com.cn"}
IGNORE={"10.0.151.20"}
def base(q):
    p=q.split(".")
    if len(p)<=2: return q
    l2=p[-2]+"."+p[-1]
    return p[-3]+"."+l2 if l2 in MULTI else l2
rows=[]
for line in open(sys.argv[1]):
    line=line.rstrip("\n")
    if not line: continue
    parts=line.split("\t")
    if len(parts)<3: continue
    ts,host,q=parts[0],parts[1],parts[2]
    if host in IGNORE or q in ("","-"): continue
    try: rows.append((float(ts),host,q.lower()))
    except: pass
rows.sort()
t0=rows[0][0]+300; t1=rows[-1][0]; mid=(t0+t1)/2
def ceil(w,lo,hi):
    seen={}
    for ts,host,q in rows:
        if ts<lo or ts>=hi: continue
        b=base(q); sub=q[:-(len(b)+1)] if len(q)>len(b) else ""
        key=(host,b,int((ts-t0)//w)); seen.setdefault(key,set()).add(sub)
    best=0; who=None
    for key,s in seen.items():
        if len(s)>best: best=len(s); who=(key[0],key[1])
    return best,who
print("total_queries_excl_resolver",len(rows))
print("span_hours",round((t1-t0)/3600,2),"mid_ts",round(mid,1))
for name,lo,hi in (("calibration",t0,mid),("test",mid,t1+1)):
    print("---",name,"half---")
    for w in (60,300,1800):
        b,who=ceil(w,lo,hi); print("  window %ds  max_unique %d  at %s"%(w,b,who))
