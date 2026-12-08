#!/usr/bin/env python3
"""Tables for the IP-block cells from the runs-*.jsonl files beside this script (R18 robustness, sub-track ipblock).

    python3 summarize.py            # every cell: mean ± 95 % Student-t half-interval, then the pairwise comparisons
    python3 summarize.py --json     # the same figures as JSON

A run in which a row never came back counts at the window (60 000 ms). Void runs are left out. The comparison of two
rows is Welch's interval for the difference of their means (unequal variances), with the ratio of the means.
"""
import glob, json, math, os, sys
from collections import OrderedDict, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))

# Two-sided 95 % Student-t quantiles by degrees of freedom.
T95 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
       11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
       25: 2.060, 30: 2.042}


def t95(df):
    df = max(1, int(df))
    if df in T95:
        return T95[df]
    keys = sorted(T95)
    for k in reversed(keys):
        if k <= df:
            return T95[k]
    return 1.96


def stats(v):
    n = len(v)
    mean = sum(v) / n
    var = sum((x - mean) ** 2 for x in v) / (n - 1) if n > 1 else 0.0
    half = t95(n - 1) * math.sqrt(var / n) if n > 1 else float('nan')
    return n, mean, var, half


def welch(a, b):
    """Difference of means a - b with its 95 % interval, and the ratio a / b."""
    na, ma, va, _ = stats(a)
    nb, mb, vb, _ = stats(b)
    se2 = va / na + vb / nb
    if se2 == 0:
        return ma - mb, 0.0, (ma / mb if mb else float('inf'))
    df = se2 ** 2 / ((va / na) ** 2 / (na - 1) + (vb / nb) ** 2 / (nb - 1)) if na > 1 and nb > 1 else 1
    return ma - mb, t95(df) * math.sqrt(se2), (ma / mb if mb else float('inf'))


def load():
    cells = OrderedDict()
    for path in sorted(glob.glob(os.path.join(HERE, 'runs-*.jsonl'))):
        cell = os.path.basename(path)[len('runs-'):-len('.jsonl')]
        for line in open(path, encoding='utf-8'):
            r = json.loads(line)
            if r.get('Void'):
                continue
            key = (cell, r['Kind'], r.get('Path') or 'clean')
            cells.setdefault(key, OrderedDict()).setdefault(r['Row'], []).append(r)
    return cells


def fmt(v, digits=0):
    n, mean, _, half = stats(v)
    if n == 1:
        return f'{mean:.{digits}f}'
    return f'{mean:.{digits}f} ± {half:.{digits}f}'


def main():
    cells = load()
    out = {}
    for (cell, kind, path), rows in cells.items():
        print(f'\n## {cell}: block "{kind}", path {path}\n')
        if kind == 'cold':
            print('| Row | n | came back | launch to first inner byte, ms |\n|---|---|---|---|')
        elif kind == 'pages':
            print('| Row | n | pages in 60 s | mean page load, s | client CPU, s | client peak RSS, MB | races | early races (moved / old path alive) | silence probes |\n|---|---|---|---|---|---|---|---|---|')
        elif kind == 'none':
            print('| Row | n | MB in 60 s | longest stall, ms | client CPU, s | client peak RSS, MB | races | early races (moved / old path alive) | silence probes |\n|---|---|---|---|---|---|---|---|---|')
        else:
            print('| Row | n | came back | recovery, ms | longest download stall, ms | MB in 60 s | running download survived | new connections answered |\n|---|---|---|---|---|---|---|---|')
        for name, rs in rows.items():
            n = len(rs)
            back = sum(1 for r in rs if r.get('Recovered'))
            hop = [json.loads(json.dumps(r.get('Hop') or {})) for r in rs]
            tot = lambda k: sum(h.get(k, 0) for h in hop)
            if kind == 'cold':
                print(f"| {name} | {n} | {back}/{n} | {fmt([r['RecoverMs'] for r in rs])} |")
            elif kind in ('pages', 'none'):
                first = fmt([r.get('Pages', 0) for r in rs], 1) + ' | ' + fmt([r.get('PageSeconds', 0) for r in rs], 3) if kind == 'pages' \
                    else fmt([r['MB'] for r in rs], 1) + ' | ' + fmt([r['StallMs'] for r in rs])
                print(f"| {name} | {n} | {first} | {fmt([r.get('ClientCPU', 0) for r in rs], 2)} | "
                      f"{fmt([r.get('ClientPeakRSS', 0) / 1024 for r in rs], 1)} | {tot('Races')} | "
                      f"{tot('EarlyRaces')} ({tot('EarlyMoved')} / {tot('EarlyAlive')}) | {tot('SilenceProbes')} |")
            else:
                surv = sum(1 for r in rs if r.get('Survived'))
                print(f"| {name} | {n} | {back}/{n} | {fmt([r['RecoverMs'] for r in rs])} | {fmt([r['StallMs'] for r in rs])} | "
                      f"{fmt([r['MB'] for r in rs], 1)} | {surv}/{n} | {fmt([r['Availability'] for r in rs], 2)} |")
            out[f'{cell}/{kind}/{path}/{name}'] = {
                'n': n, 'back': back,
                'recover_ms': stats([r['RecoverMs'] for r in rs])[1], 'recover_half': stats([r['RecoverMs'] for r in rs])[3],
                'mb': stats([r['MB'] for r in rs])[1]}
    # Pairwise: every Solomon row against every rival row of its cell with n >= 10 on both sides (a lead needs that).
    print('\n## Comparisons (Welch, 95 %): Solomon row − rival row, both n ≥ 10\n')
    print('| Cell | Solomon row | Rival row | recovery difference, ms | rival ÷ Solomon | MB difference |\n|---|---|---|---|---|---|')
    for (cell, kind, path), rows in cells.items():
        if kind in ('none', 'pages'):
            continue
        for a, ra in rows.items():
            if not a.startswith('Solomon') or len(ra) < 10:
                continue
            for b, rb in rows.items():
                if b.startswith('Solomon') or len(rb) < 10:
                    continue
                d, h, ratio = welch([r['RecoverMs'] for r in ra], [r['RecoverMs'] for r in rb])
                if kind == 'cold':
                    mb = '–'
                else:
                    dm, hm, _ = welch([r['MB'] for r in ra], [r['MB'] for r in rb])
                    mb = f'{dm:+.1f} ± {hm:.1f}'
                inv = 1 / ratio if ratio else float('inf')
                print(f'| {cell} | {a} | {b} | {d:+.0f} ± {h:.0f} | {inv:.2f}× | {mb} |')
    if '--json' in sys.argv:
        print(json.dumps(out, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
