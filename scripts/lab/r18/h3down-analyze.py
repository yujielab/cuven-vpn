#!/usr/bin/env python3
"""Merge the passes of the full h3-down run and report per path and row: n, mean, median, IQR, collapse rate
(Wilson 95 %), and paired absolute differences against each Hysteria 2 row with a bootstrap 95 % interval.
usage: analyze.py <dir with <arm>-p<k>/udp-cubic.json> <arm> [--md]"""
import json, sys, glob, os, random, statistics, math
random.seed(18)
root, arm = sys.argv[1], sys.argv[2]
cells = {}  # path -> row -> {(pass, index): run}
for f in sorted(glob.glob(os.path.join(root, arm + '-p*', 'udp-cubic.json'))):
    k = os.path.basename(os.path.dirname(f))
    for c in json.load(open(f))['cells']:
        path = c['path']
        for r in c['rows']:
            for x in r['runs']:
                if x.get('harness') or x.get('void'):
                    continue
                cells.setdefault(path, {}).setdefault(r['key'], {})[(k, x.get('seed', x.get('index')))] = x
def q(v, p):
    v = sorted(v); i = p * (len(v) - 1); lo = int(math.floor(i)); hi = min(lo + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (i - lo)
def boot(d, n=10000):
    if len(d) < 2: return (float('nan'),) * 2
    m = sorted(statistics.fmean(random.choices(d, k=len(d))) for _ in range(n))
    return m[int(0.025 * n)], m[int(0.975 * n)]
def wilson(k, n, z=1.96):
    if n == 0: return (0, 0)
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return max(0, (c - h) / d), min(1, (c + h) / d)
out = []
for path in cells:
    rows = cells[path]
    out.append(f'\n### {path} [{arm}]\n')
    out.append('| Row | n | failed | mean | median (IQR) | min–max | collapsed (<30 % of median), 95 % | CPU-s/GB client / relay |')
    out.append('|---|---|---|---|---|---|---|---|')
    med = {}
    for name, runs in rows.items():
        v = [x['value'] for x in runs.values() if not x.get('flag')]
        failed = sum(1 for x in runs.values() if x.get('flag'))
        if not v: out.append(f'| {name} | 0 | {failed} | | | | | |'); continue
        med[name] = statistics.median(v)
        col = sum(1 for a in v if a < 0.3 * med[name]); lo, hi = wilson(col, len(v))
        cpu = []
        for side in ('clientCPUNs', 'serverCPUNs'):
            per = [ (x['stats'][side] / 1e9) / (x['value'] * 30 / 8 / 1000) for x in runs.values() if not x.get('flag') and x.get('stats') and x['value'] > 0.05 * med[name] and x['stats'].get(side)]
            cpu.append(f'{statistics.median(per):.0f}' if per else '–')
        out.append(f'| {name} | {len(v)} | {failed} | {statistics.fmean(v):.2f} | {med[name]:.2f} ({q(v,.25):.2f}–{q(v,.75):.2f}) | {min(v):.2f}–{max(v):.2f} | {col}/{len(v)} ({100*lo:.0f}–{100*hi:.0f} %) | {" / ".join(cpu)} |')
    out.append('')
    out.append('| Solomon row − rival, paired by pass and seed | pairs | mean difference, Mbit/s (bootstrap 95 %) | median difference | ratio of means |')
    out.append('|---|---|---|---|---|')
    for sol in [r for r in rows if r.startswith('Solomon')]:
        for riv in [r for r in rows if not r.startswith('Solomon')]:
            keys = [k for k in rows[sol] if k in rows[riv] and not rows[sol][k].get('flag') and not rows[riv][k].get('flag')]
            d = [rows[sol][k]['value'] - rows[riv][k]['value'] for k in keys]
            if not d: continue
            lo, hi = boot(d)
            a = statistics.fmean(rows[sol][k]['value'] for k in keys); b = statistics.fmean(rows[riv][k]['value'] for k in keys)
            out.append(f'| {sol} − {riv} | {len(d)} | {statistics.fmean(d):+.2f} ({lo:+.2f} to {hi:+.2f}) | {statistics.median(d):+.2f} | {a/b:.2f}× |' if b > 0 else f'| {sol} − {riv} | {len(d)} | {statistics.fmean(d):+.2f} | | |')
print('\n'.join(out))
