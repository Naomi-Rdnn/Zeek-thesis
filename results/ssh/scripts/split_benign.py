import sys
rows = [l.rstrip('\n').split('\t') for l in open(sys.argv[1]) if l.strip()]
ev, no_kex = [], 0
for ts, src, ok, att, cipher in rows:
    if cipher in ('-', ''):
        no_kex += 1; continue
    a = int(att) if att.isdigit() else 0
    f = max(a - 1, 0) if ok == 'T' else max(a, 1)
    if f: ev.append((float(ts), src, f))
ts_all = [float(r[0]) for r in rows]
t0, t1 = min(ts_all) + 300, max(ts_all) + 1
mid = (t0 + t1) / 2
def ceiling(lo, hi, w):
    e = [x for x in ev if lo <= x[0] < hi]
    return max([sum(f for u, s2, f in e if s2 == s and t <= u < t + w) for t, s, _ in e] or [0])
print("connections", len(rows), "no_kex_skipped", no_kex)
print("mid_ts", round(mid, 3))
for name, lo, hi in (("calibration_half", t0, mid), ("test_half", mid, t1)):
    fails = sum(f for t, s, f in ev if lo <= t < hi)
    print(name, "hours", round((hi - lo) / 3600, 2), "failed_attempts", fails,
          "max_1m/5m/30m", [ceiling(lo, hi, w) for w in (60, 300, 1800)])
