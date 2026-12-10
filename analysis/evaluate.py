#!/usr/bin/env python3
"""
evaluate.py - turn Zeek logs + ground truth into thesis numbers.

Three sub-commands:

  calibrate  Distribution of a metric in BENIGN-ONLY traffic -> justified thresholds.
             python3 evaluate.py calibrate --features benign/thesis_features.log \
                 --detector scan_port --metric unique_failed_ports

  sweep      Try many thresholds offline on recorded traffic (no need to re-attack).
             Precision / Recall / F1 / FPR per (window, threshold) + plots.
             python3 evaluate.py sweep --gt gt.csv --features test/thesis_features.log \
                 --detector scan_port --metric unique_failed_ports --hours 6

  alerts     Evaluate the notices that Zeek actually raised (final, fixed thresholds),
             per detector, per scenario/variant, with detection latency.
             python3 evaluate.py alerts --gt gt.csv --notices test/notice.log --hours 6

Definitions used (write them in the thesis):
  episode   one row of the ground truth = one attack run (scenario, start, end, src, dst)
  TP        episode with >= 1 matching alert          FN  episode with no matching alert
  FP        alert that matches no episode; FP alerts of the same detector and source
            closer than --cluster-gap seconds are counted as ONE false-positive incident
  matching  same attack family, same source (or same victim for distributed detectors),
            same victim if both sides know it, alert time in [start - pre, end + grace]
  Recall    = TP / (TP + FN)
  Precision = TP / (TP + FP incidents)    (FD rate of Alsaleh 2011 = 1 - Precision)
  N         = notice "n" at the first detection: number of first-contact outcomes
              (TRW) or network events (UPSD) needed, as in Jung et al. 2004
  F1        = 2PR / (P + R)
  FP/hour   = FP incidents / hours of monitored traffic (independent of attack count)
  instance level (sweep only): every feature row (src, key, window) is one instance;
            positive if its time span overlaps an episode of the same source.
            Gives TN as well -> FPR = FP / (FP + TN).
"""
import argparse
import bisect
import csv
import gzip
import ipaddress
import json
import math
import os
import re
import statistics
import sys
from collections import defaultdict

# ---------------------------------------------------------------- mappings
NOTE_FAMILY = {
    "Thesis::Port_Scan": "portscan", "Thesis::Address_Scan": "portscan",
    "Thesis::TRW_Scanner": "portscan", "Thesis::UPSD_Scanner": "portscan",
    "Scan::Port_Scan": "portscan", "Scan::Address_Scan": "portscan", "Scan::Scan": "portscan",
    "Thesis::SSH_Bruteforce": "ssh_bruteforce", "Thesis::SSH_Bruteforce_Success": "ssh_bruteforce",
    "Thesis::SSH_Distributed_Bruteforce": "ssh_bruteforce",
    "SSH::Password_Guessing": "ssh_bruteforce", "SSH::Login_By_Password_Guesser": "ssh_bruteforce",
    "Thesis::DNS_Tunnel": "dns_tunnel", "Thesis::DNS_Long_Label": "dns_tunnel",
    "Thesis::Exfil_Large_Upload": "exfil", "Thesis::Exfil_Volume": "exfil",
}
DETECTOR_FAMILY = {
    "scan_port": "portscan", "scan_addr": "portscan", "trw": "portscan",
    "trw_port": "portscan", "strw": "portscan", "upsd": "portscan",
    "ssh_fail": "ssh_bruteforce", "ssh_fail_dst": "ssh_bruteforce",
    "dns_tunnel": "dns_tunnel", "exfil": "exfil", "exfil_src": "exfil",
}
# features whose "src" field is actually the VICTIM
DETECTOR_SRC_IS_VICTIM = {"ssh_fail_dst"}
# features whose "key" field is the victim address (used for the dst check)
DETECTOR_KEY_IS_DST = {"scan_port", "ssh_fail", "exfil"}


# ---------------------------------------------------------------- readers
def open_any(path):
    return gzip.open(path, "rt") if path.endswith(".gz") else open(path)


def read_zeek_log(paths):
    """Read Zeek logs in JSON or TSV format (several files allowed)."""
    rows = []
    for path in paths:
        with open_any(path) as f:
            lines = f.readlines()
        if not lines:
            continue
        if lines[0].lstrip().startswith("{"):
            for line in lines:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
        else:
                fields, sep = None, "\t"
                for line in lines:
                    line = line.rstrip("\n")
                    if line.startswith("#separator"):
                        sep = bytes(line.split(" ", 1)[1], "utf-8").decode("unicode_escape")
                    elif line.startswith("#fields"):
                        fields = line.split(sep)[1:]
                    elif line.startswith("#") or not line:
                        continue
                    elif fields:
                        vals = [None if v in ("-", "(empty)") else v for v in line.split(sep)]
                        rows.append(dict(zip(fields, vals)))
    return rows


def parse_interval(v):
    """Zeek interval as JSON number (seconds) or TSV text '60.0' / '1.0 min'."""
    if v is None:
        return 0.0
    if isinstance(v, (int, float)):
        return float(v)
    m = re.match(r"([\d.]+)\s*(\w*)", str(v))
    num, unit = float(m.group(1)), m.group(2)
    mult = {"": 1, "sec": 1, "secs": 1, "min": 60, "mins": 60, "hr": 3600, "hrs": 3600,
            "day": 86400, "days": 86400}.get(unit, 1)
    return num * mult


def read_gt(paths):
    eps = []
    for path in paths:
        with open(path, newline="") as f:
            for r in csv.DictReader(f):
                r["start_ts"] = float(r["start_ts"])
                r["end_ts"] = float(r["end_ts"])
                r["srcs"] = {s.strip() for s in r["src_ip"].split(";") if s.strip() and s != "-"}
                d = r.get("dst_ip", "-").strip()
                r["dst_net"] = ipaddress.ip_network(d, strict=False) if d not in ("", "-") else None
                eps.append(r)
    eps.sort(key=lambda e: e["start_ts"])
    return eps


# ---------------------------------------------------------------- helpers
def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / (tp + fn) if tp + fn else float("nan")
    f = 2 * p * r / (p + r) if p == p and r == r and p + r else float("nan")
    return p, r, f


def dst_ok(ep, dst):
    if ep["dst_net"] is None or not dst:
        return True
    try:
        return ipaddress.ip_address(dst) in ep["dst_net"]
    except ValueError:
        return True


def match_episode(eps, family, src, dst, t0, t1, pre, grace, src_is_victim=False):
    """Return list of episodes matching an alert/instance spanning [t0, t1]."""
    out = []
    for ep in eps:
        if ep["attack_type"] != family:
            continue
        if ep["start_ts"] - pre > t1 or ep["end_ts"] + grace < t0:
            continue
        if src_is_victim:
            if not dst_ok(ep, src):
                continue
        else:
            if src and src not in ep["srcs"]:
                # alert without src (e.g. distributed) -> victim decides
                continue
            if not src and not dst_ok(ep, dst):
                continue
            if src and not dst_ok(ep, dst):
                continue
        out.append(ep)
    return out


def cluster_count(times, gap):
    times = sorted(times)
    n, last = 0, None
    for t in times:
        if last is None or t - last > gap:
            n += 1
        last = t
    return n


def fmt(x, nd=3):
    return "  -  " if x != x else f"{x:.{nd}f}"


def write_csv(path, header, rows):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"  -> {path}")


def try_plt():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        return plt
    except ImportError:
        print("  (matplotlib not installed - no plots: pip install matplotlib)")
        return None


def observed_hours(args, *ts_lists):
    if args.hours:
        return args.hours
    ts = [t for l in ts_lists for t in l]
    return (max(ts) - min(ts)) / 3600 if ts else float("nan")


# ---------------------------------------------------------------- features
FEATURE_SPAN = [float("nan"), float("nan")]


def load_features(paths, detector, metric):
    rows = read_zeek_log(paths)
    ts_all = [float(r["ts"]) for r in rows if r.get("ts") is not None]
    if ts_all:
        FEATURE_SPAN[:] = [min(ts_all), max(ts_all)]
    groups = defaultdict(dict)   # (window, ts, src, key) -> {metric: value}
    for r in rows:
        if r.get("detector") != detector:
            continue
        k = (parse_interval(r.get("window")), float(r["ts"]), r.get("src"), r.get("key") or "")
        groups[k][r["metric"]] = float(r["value"])
    inst = []
    for (w, ts, src, key), m in groups.items():
        inst.append({"window": w, "ts": ts, "src": src, "key": key,
                     "value": m.get(metric, 0.0), "metrics": m})
    return inst


def parse_require(reqs):
    out = []
    for r in reqs or []:
        m = re.match(r"(\w+)\s*(>=|<=|>|<)\s*([-\d.eE]+)", r)
        if not m:
            sys.exit(f"bad --require '{r}', use e.g. pcr_plus2>=2.5")
        out.append((m.group(1), m.group(2), float(m.group(3))))
    return out


def passes(inst, reqs):
    for name, op, v in reqs:
        x = inst["metrics"].get(name, 0.0)
        if not {">=": x >= v, "<=": x <= v, ">": x > v, "<": x < v}[op]:
            return False
    return True


# ---------------------------------------------------------------- calibrate
def cmd_calibrate(args):
    inst = load_features(args.features, args.detector, args.metric)
    if args.gt:   # drop rows that overlap any attack -> clean benign distribution
        eps = read_gt(args.gt)
        fam = DETECTOR_FAMILY[args.detector]
        inst = [i for i in inst if not match_episode(
            eps, fam, i["src"], i["key"] if args.detector in DETECTOR_KEY_IS_DST else None,
            i["ts"] - i["window"], i["ts"], 0, 0, args.detector in DETECTOR_SRC_IS_VICTIM)]
    if not inst:
        sys.exit("no feature rows for this detector/metric")
    print(f"\nBENIGN distribution of {args.detector}.{args.metric}")
    print(f"{'window':>8} {'rows':>7} {'mean':>8} {'p50':>7} {'p95':>7} {'p99':>7} "
          f"{'p99.9':>7} {'max':>8}  suggested threshold")
    out = []
    by_w = defaultdict(list)
    for i in inst:
        by_w[i["window"]].append(i["value"])
    for w in sorted(by_w):
        v = sorted(by_w[w])
        q = lambda p: v[min(len(v) - 1, int(math.ceil(p * len(v))) - 1)]
        mx = v[-1]
        sug = math.floor(mx * args.margin) + 1
        print(f"{w:8.0f} {len(v):7d} {statistics.mean(v):8.2f} {q(.5):7.1f} {q(.95):7.1f} "
              f"{q(.99):7.1f} {q(.999):7.1f} {mx:8.1f}  {sug}  (= floor(max x {args.margin}) + 1)")
        out.append([w, len(v), statistics.mean(v), q(.5), q(.95), q(.99), q(.999), mx, sug])
    print("\nRows only exist where the source had >= 1 event in the window "
          "(feature_min_value). Rows absent = value 0.")
    write_csv(os.path.join(args.outdir, f"calibrate_{args.detector}_{args.metric}.csv"),
              ["window_s", "rows", "mean", "p50", "p95", "p99", "p99_9", "max", "suggested"], out)
    plt = try_plt()
    if plt:
        fig, ax = plt.subplots(figsize=(7, 4))
        for w in sorted(by_w):
            v = sorted(by_w[w])
            ax.step(v, [(k + 1) / len(v) for k in range(len(v))], where="post",
                    label=f"window {w:.0f}s")
        ax.set_xlabel(args.metric)
        ax.set_ylabel("CDF (benign)")
        ax.set_title(f"Benign distribution: {args.detector}")
        ax.legend()
        ax.grid(alpha=.3)
        p = os.path.join(args.outdir, f"calibrate_{args.detector}_{args.metric}.png")
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        print(f"  -> {p}")


# ---------------------------------------------------------------- sweep
def cmd_sweep(args):
    eps_all = read_gt(args.gt)
    fam = DETECTOR_FAMILY[args.detector]
    eps = [e for e in eps_all if e["attack_type"] == fam]
    inst = load_features(args.features, args.detector, args.metric)
    reqs = parse_require(args.require)
    if not inst:
        sys.exit("no feature rows for this detector/metric")
    hours = observed_hours(args, FEATURE_SPAN)
    victim = args.detector in DETECTOR_SRC_IS_VICTIM
    key_dst = args.detector in DETECTOR_KEY_IS_DST

    # label every instance once
    for i in inst:
        i["eps"] = match_episode(eps, fam, i["src"], i["key"] if key_dst else None,
                                 i["ts"] - i["window"], i["ts"], 0, args.grace, victim)
        i["pos"] = bool(i["eps"])

    windows = sorted({i["window"] for i in inst})
    values = sorted({i["value"] for i in inst})
    if args.thresholds:
        thr_grid = sorted(set(args.thresholds))
    elif all(float(v).is_integer() for v in values) and values[-1] <= 2000:
        thr_grid = list(range(1, int(values[-1]) + 2))          # every integer
    else:                                                       # bytes etc.: log grid
        lo, hi = max(min(values), 1.0), values[-1] * 1.01
        thr_grid = sorted({lo * (hi / lo) ** (k / 199) for k in range(200)} | set(values))

    rows, best = [], {}
    for w in windows:
        iw = [i for i in inst if i["window"] == w]
        for thr in thr_grid:
            alert = [i for i in iw if i["value"] >= thr and passes(i, reqs)]
            det_eps = {id(e) for i in alert for e in i["eps"]}
            tp = len(det_eps)
            fn = len(eps) - tp
            fp_times = defaultdict(list)
            for i in alert:
                if not i["pos"]:
                    fp_times[(i["src"], i["key"])].append(i["ts"])
            fp_inc = sum(cluster_count(t, args.cluster_gap) for t in fp_times.values())
            p, r, f = prf(tp, fp_inc, fn)
            # instance level
            itp = sum(1 for i in alert if i["pos"])
            ifp = len(alert) - itp
            ineg = sum(1 for i in iw if not i["pos"])
            ipos = len(iw) - ineg
            tpr = itp / ipos if ipos else float("nan")
            fpr = ifp / ineg if ineg else float("nan")
            rows.append([w, thr, tp, fn, fp_inc, p, r, f, fp_inc / hours if hours else float("nan"),
                         itp, ifp, ipos - itp, ineg - ifp, tpr, fpr])

    # best = middle of the plateau of thresholds that reach the maximum F1
    plateau = {}
    for w in windows:
        rw = [r for r in rows if r[0] == w and r[7] == r[7]]
        if not rw:
            continue
        fmax = max(r[7] for r in rw)
        top = [r for r in rw if r[7] == fmax]
        best[w] = top[len(top) // 2]
        plateau[w] = (top[0][1], top[-1][1])

    print(f"\nSWEEP {args.detector}.{args.metric}  episodes={len(eps)}  hours={hours:.2f}"
          + (f"  require={args.require}" if reqs else ""))
    print(f"{'window':>7} {'best thr':>9} {'TP':>4} {'FN':>4} {'FP':>4} {'Prec':>6} "
          f"{'Recall':>6} {'F1':>6} {'FP/h':>6}  thresholds with the same F1")
    for w in windows:
        if w in best:
            b = best[w]
            print(f"{w:7.0f} {b[1]:9.1f} {b[2]:4d} {b[3]:4d} {b[4]:4d} {fmt(b[5]):>6} "
                  f"{fmt(b[6]):>6} {fmt(b[7]):>6} {fmt(b[8], 2):>6}  "
                  f"[{plateau[w][0]:g} .. {plateau[w][1]:g}]")
    print("A wide range of equally good thresholds = a robust detector; a narrow one = fragile.")
    print("NOTE: choose the final threshold on a VALIDATION capture, then report "
          "the 'alerts' result on a separate TEST capture (no tuning on test data).")
    base = os.path.join(args.outdir, f"sweep_{args.detector}_{args.metric}")
    write_csv(base + ".csv", ["window_s", "threshold", "TP", "FN", "FP_incidents", "precision",
                              "recall", "F1", "FP_per_hour", "inst_TP", "inst_FP", "inst_FN",
                              "inst_TN", "inst_TPR", "inst_FPR"], rows)

    # per-variant recall at the best threshold of every window
    vrows = []
    for w in windows:
        if w not in best:
            continue
        thr = best[w][1]
        alert = [i for i in inst if i["window"] == w and i["value"] >= thr and passes(i, reqs)]
        det = {id(e) for i in alert for e in i["eps"]}
        byv = defaultdict(lambda: [0, 0])
        for e in eps:
            k = (e["scenario"], e["variant"])
            byv[k][1] += 1
            byv[k][0] += id(e) in det
        for (s, v), (k, n) in sorted(byv.items()):
            lo, hi = wilson(k, n)
            vrows.append([w, thr, s, v, k, n, k / n, lo, hi])
    write_csv(base + "_by_variant.csv", ["window_s", "threshold", "scenario", "variant",
                                         "detected", "runs", "recall", "ci95_low", "ci95_high"], vrows)

    plt = try_plt()
    if plt:
        fig, axes = plt.subplots(1, 2, figsize=(12, 4.5))
        for w in windows:
            rw = [r for r in rows if r[0] == w]
            axes[0].plot([r[1] for r in rw], [r[7] for r in rw], label=f"F1, window {w:.0f}s")
            axes[1].plot([r[6] for r in rw], [r[5] for r in rw], marker=".", label=f"window {w:.0f}s")
        axes[0].set_xlabel(f"threshold on {args.metric}")
        axes[0].set_ylabel("F1 (episode level)")
        axes[0].set_xscale("symlog")
        axes[1].set_xlabel("Recall")
        axes[1].set_ylabel("Precision")
        axes[1].set_title("Precision-Recall")
        for a in axes:
            a.grid(alpha=.3)
            a.legend(fontsize=8)
        fig.suptitle(f"{args.detector}: threshold sweep")
        fig.tight_layout()
        fig.savefig(base + ".png", dpi=150)
        print(f"  -> {base}.png")


# ---------------------------------------------------------------- alerts
def detector_name(n):
    note = n.get("note", "")
    sub = n.get("sub") or ""
    if not note.startswith("Thesis::"):
        return note
    m = re.search(r"window=([\d.]+)\s*([a-z]+)", sub)
    if m:
        return f"{note}@{m.group(1)}{m.group(2)}"
    m = re.search(r"variant=(\w+)", sub)
    return f"{note}@{m.group(1)}" if m else note


def cmd_alerts(args):
    eps_all = read_gt(args.gt)
    notices = [n for n in read_zeek_log(args.notices) if n.get("note") in NOTE_FAMILY]
    for n in notices:
        n["ts"] = float(n["ts"])
        n["src"] = n.get("src") or (n.get("id.orig_h") if n.get("note") not in
                                    ("Thesis::SSH_Distributed_Bruteforce",) else None)
        n["dst"] = n.get("dst") or n.get("id.resp_h")
        n["det"] = detector_name(n)
    hours = observed_hours(args, [n["ts"] for n in notices], [e["start_ts"] for e in eps_all])

    # evaluate every detector alone, and the union of all Thesis detectors of a family
    dets = defaultdict(list)
    for n in notices:
        dets[n["det"]].append(n)
        if n["note"].startswith("Thesis::"):
            dets["ANY Thesis " + NOTE_FAMILY[n["note"]]].append(n)

    summary, variant_rows = [], []
    print(f"\nALERT EVALUATION  hours={hours:.2f}  grace={args.grace}s  cluster_gap={args.cluster_gap}s")
    print(f"{'detector':<46} {'runs':>4} {'TP':>4} {'FN':>4} {'FP':>4} {'Prec':>6} {'Rec':>6} "
          f"{'F1':>6} {'FP/h':>6} {'lat_med':>8} {'N_med':>6}")
    for det in sorted(dets):
        al = dets[det]
        fam = NOTE_FAMILY.get(al[0]["note"])
        eps = [e for e in eps_all if e["attack_type"] == fam]
        first, first_n = {}, {}
        fp_times = defaultdict(list)
        for n in sorted(al, key=lambda x: x["ts"]):
            m = match_episode(eps, fam, n["src"], n["dst"], n["ts"], n["ts"], args.pre, args.grace)
            if m:
                for e in m:
                    if id(e) not in first:
                        first[id(e)] = n["ts"]
                        first_n[id(e)] = float(n["n"]) if n.get("n") not in (None, "") else float("nan")
            else:
                fp_times[(n["src"], n["dst"])].append(n["ts"])
        tp, fn = len(first), len(eps) - len(first)
        fp_inc = sum(cluster_count(t, args.cluster_gap) for t in fp_times.values())
        p, r, f = prf(tp, fp_inc, fn)
        lat = [first[id(e)] - e["start_ts"] for e in eps if id(e) in first]
        lat_med = statistics.median(lat) if lat else float("nan")
        nvals = [v for v in first_n.values() if v == v]
        n_med = statistics.median(nvals) if nvals else float("nan")
        print(f"{det:<46} {len(eps):4d} {tp:4d} {fn:4d} {fp_inc:4d} {fmt(p):>6} {fmt(r):>6} "
              f"{fmt(f):>6} {fmt(fp_inc / hours, 2):>6} {fmt(lat_med, 1):>8} {fmt(n_med, 1):>6}")
        summary.append([det, fam, len(eps), tp, fn, fp_inc, sum(len(v) for v in fp_times.values()),
                        p, r, f, fp_inc / hours, lat_med,
                        statistics.mean(lat) if lat else float("nan"), max(lat) if lat else float("nan"),
                        n_med, max(nvals) if nvals else float("nan")])
        byv = defaultdict(list)
        for e in eps:
            byv[(e["scenario"], e["variant"])].append(e)
        for (s, v), le in sorted(byv.items()):
            k = sum(1 for e in le if id(e) in first)
            lo, hi = wilson(k, len(le))
            l2 = [first[id(e)] - e["start_ts"] for e in le if id(e) in first]
            dur = statistics.median([e["end_ts"] - e["start_ts"] for e in le])
            variant_rows.append([det, s, v, len(le), k, k / len(le), lo, hi, dur,
                                 statistics.median(l2) if l2 else float("nan")])

    write_csv(os.path.join(args.outdir, "alerts_summary.csv"),
              ["detector", "family", "runs", "TP", "FN", "FP_incidents", "FP_alerts", "precision",
               "recall", "F1", "FP_per_hour", "latency_median_s", "latency_mean_s", "latency_max_s",
               "N_at_detection_median", "N_at_detection_max"],
              summary)
    write_csv(os.path.join(args.outdir, "alerts_by_variant.csv"),
              ["detector", "scenario", "variant", "runs", "detected", "recall", "ci95_low",
               "ci95_high", "attack_duration_median_s", "latency_median_s"], variant_rows)

    # missed episodes -> explain each FN in the thesis
    missed = []
    for e in eps_all:
        fam_dets = [d for d in dets if d.startswith("ANY Thesis ") and d.endswith(e["attack_type"])]
        hit = False
        for d in fam_dets:
            for n in dets[d]:
                if match_episode([e], e["attack_type"], n["src"], n["dst"], n["ts"], n["ts"],
                                 args.pre, args.grace):
                    hit = True
                    break
        if not hit:
            missed.append([e["run_id"], e["scenario"], e["variant"], e["start_ts"], e["end_ts"]])
    write_csv(os.path.join(args.outdir, "missed_episodes.csv"),
              ["run_id", "scenario", "variant", "start_ts", "end_ts"], missed)

    plt = try_plt()
    if plt and variant_rows:
        anys = [r for r in variant_rows if r[0].startswith("ANY Thesis")]
        if anys:
            fig, ax = plt.subplots(figsize=(max(6, len(anys) * 0.6), 4.5))
            x = range(len(anys))
            ax.bar(x, [r[5] for r in anys], yerr=[[r[5] - r[6] for r in anys],
                                                   [r[7] - r[5] for r in anys]], capsize=3)
            ax.set_xticks(list(x))
            ax.set_xticklabels([f"{r[1]}\n{r[2]}" for r in anys], rotation=70, fontsize=7)
            ax.set_ylabel("Recall (95% Wilson CI)")
            ax.set_ylim(0, 1.05)
            ax.set_title("Detection rate per scenario (all thesis detectors of the family)")
            ax.grid(axis="y", alpha=.3)
            fig.tight_layout()
            p = os.path.join(args.outdir, "alerts_recall_by_variant.png")
            fig.savefig(p, dpi=150)
            print(f"  -> {p}")


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("calibrate")
    c.add_argument("--features", nargs="+", required=True)
    c.add_argument("--detector", required=True, choices=sorted(DETECTOR_FAMILY))
    c.add_argument("--metric", required=True)
    c.add_argument("--gt", nargs="*", help="optional: drop rows overlapping these attacks")
    c.add_argument("--margin", type=float, default=1.0, help="threshold = floor(max*margin)+1")

    s = sub.add_parser("sweep")
    s.add_argument("--gt", nargs="+", required=True)
    s.add_argument("--features", nargs="+", required=True)
    s.add_argument("--detector", required=True, choices=sorted(DETECTOR_FAMILY))
    s.add_argument("--metric", required=True)
    s.add_argument("--require", nargs="*", help="extra condition(s), e.g. pcr_plus2>=2.5")
    s.add_argument("--thresholds", nargs="*", type=float)
    s.add_argument("--grace", type=float, default=60.0)

    a = sub.add_parser("alerts")
    a.add_argument("--gt", nargs="+", required=True)
    a.add_argument("--notices", nargs="+", required=True)
    a.add_argument("--grace", type=float, default=120.0, help="seconds after attack end")
    a.add_argument("--pre", type=float, default=5.0, help="seconds before attack start")

    for p in (c, s, a):
        p.add_argument("--outdir", default="results")
        p.add_argument("--hours", type=float, help="monitored hours (default: from timestamps)")
        p.add_argument("--cluster-gap", type=float, default=600.0)

    args = ap.parse_args()
    {"calibrate": cmd_calibrate, "sweep": cmd_sweep, "alerts": cmd_alerts}[args.cmd](args)


if __name__ == "__main__":
    main()
