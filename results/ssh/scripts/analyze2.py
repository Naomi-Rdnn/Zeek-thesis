from collections import defaultdict
rows=[]
with open('ssh.log') as f:
    for line in f:
        if line.startswith('#'): continue
        p=line.rstrip('\n').split('\t')
        if len(p)<9: continue
        rows.append((float(p[0]),p[2],p[7]=='T'))
t0=min(r[0] for r in rows); TRIM=300
rows=[r for r in rows if r[0]-t0>=TRIM]
tot=defaultdict(int); succ=defaultdict(int); fails=defaultdict(list)
for ts,src,ok in rows:
    tot[src]+=1
    if ok: succ[src]+=1
    else: fails[src].append(ts)
dur=(max(r[0] for r in rows)-min(r[0] for r in rows))/3600
print(f"analyzed: {dur:.2f} h (first {TRIM}s trimmed)")
print("source            conns  fails  success")
for src in sorted(tot):
    print(f"{src:16} {tot[src]:6} {tot[src]-succ[src]:6} {succ[src]:8}")
def maxwin(times,w):
    t=sorted(times); best=j=0
    for i in range(len(t)):
        while t[i]-t[j]>w: j+=1
        best=max(best,i-j+1)
    return best
print("\nmax failures in a sliding window, per source:")
print("source             60s   300s  1800s")
for src in sorted(fails):
    print(f"{src:16} {maxwin(fails[src],60):5} {maxwin(fails[src],300):6} {maxwin(fails[src],1800):6}")
