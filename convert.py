import sys, os, json, glob

def conv1(v, t):
    if v == '(empty)':
        return ''
    if t in ('time', 'interval', 'double'):
        return float(v)
    if t in ('count', 'int', 'port'):
        return int(v)
    if t == 'bool':
        return v == 'T'
    return v

def conv(v, t, unset, empty, setsep):
    if v == unset:
        return None
    if t.startswith(('set[', 'vector[')):
        if v == empty:
            return []
        inner = t[t.index('[') + 1:-1]
        return [conv1(i, inner) for i in v.split(setsep)]
    return conv1(v, t)

def convert(src, dst):
    fields = types = None
    unset, empty, setsep = '-', '(empty)', ','
    n = 0
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    with open(src, errors='replace') as f, open(dst, 'w') as o:
        for line in f:
            line = line.rstrip('\n')
            if not line:
                continue
            if line.startswith('#'):
                p = line.split('\t')
                if p[0] == '#fields':
                    fields = p[1:]
                elif p[0] == '#types':
                    types = p[1:]
                elif p[0] == '#unset_field':
                    unset = p[1]
                elif p[0] == '#empty_field':
                    empty = p[1]
                elif p[0] == '#set_separator':
                    setsep = p[1]
                continue
            if fields is None or types is None:
                continue
            vals = line.split('\t')
            rec = {}
            for k, t, v in zip(fields, types, vals):
                try:
                    x = conv(v, t, unset, empty, setsep)
                except ValueError:
                    x = v
                if x is not None:
                    rec[k] = x
            o.write(json.dumps(rec) + '\n')
            n += 1
    return n

jobs = []
for a, base, names in [
    ('dns', '/home/naomi/thesis-lab/results/dns/logs', ['notice', 'dns', 'thesis_features']),
    ('ssh', '/home/naomi/thesis-lab/results/ssh/logs', ['notice', 'ssh']),
]:
    for nm in names:
        for src in sorted(glob.glob(f'{base}/*/{nm}.log')):
            ds = src.split('/')[-2]
            jobs.append((src, f'/home/naomi/elk_json/{a}/{ds}/{nm}.log'))
for nm in ['notice', 'thesis_features']:
    src = f'/data/exfil_exp/{nm}.log'
    if os.path.exists(src):
        jobs.append((src, f'/home/naomi/elk_json/exfil/exfil_exp/{nm}.log'))

for src, dst in jobs:
    print(convert(src, dst), 'lines <-', src)
