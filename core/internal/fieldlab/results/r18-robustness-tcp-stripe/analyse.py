#!/usr/bin/env python3
"""Summarise cuven-matrix scorecards for the tcp-stripe write-up.

usage: analyse.py DIR [DIR...]            every cell of matrix-<path>.json in the directories: per row the kept
                                          runs, mean and 95 % Student-t interval, and how many runs were void
       analyse.py --lead A B DIR [DIR..]  for each cell that has both rows (matched by substring; the rows may come
                                          from different directories, e.g. a rival run separately): the ratio of
                                          means, Welch's 95 % interval of the difference, and, when the two rows ran
                                          in one invocation with as many kept runs, the paired interval by run order

No lab and no root: it only reads the JSON the harness wrote.
"""
import glob, json, math, os, sys

T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
        11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093,
        20: 2.086, 25: 2.060, 30: 2.042}


def t975(df):
    df = max(1, int(df))
    if df in T975:
        return T975[df]
    for k in sorted(T975):
        if k >= df:
            return T975[k]
    return 1.96


def stats(v):
    n = len(v)
    m = sum(v) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in v) / (n - 1)) if n > 1 else float("nan")
    half = t975(n - 1) * sd / math.sqrt(n) if n > 1 else float("nan")
    return n, m, sd, half


def load(dirs):
    cells = {}  # cell name -> row key -> (kept values, void count, directory, sessions)
    for d in dirs:
        for f in sorted(glob.glob(os.path.join(d, "matrix-*.json"))):
            if f.endswith(".partial.json"):
                continue
            for c in json.load(open(f))["cells"]:
                for r in c["rows"]:
                    runs = r.get("runs") or []
                    kept = [x["value"] for x in runs if not x.get("harness") and not x.get("local")]
                    void = sum(1 for x in runs if x.get("harness"))
                    failed = sum(1 for x in runs if x.get("local"))
                    sessions = sorted({(x.get("session") or "").split("|")[0].strip() for x in runs if x.get("session")})
                    cells.setdefault(c["name"], {})[r["key"] + ("" if len(dirs) == 1 else " @" + os.path.basename(d.rstrip("/")))] = (
                        kept, void, failed, d, sessions, c.get("unit", ""))
    return cells


def main():
    args = sys.argv[1:]
    if args and args[0] == "--lead":
        a, b, dirs = args[1], args[2], args[3:]
        for name, rows in load(dirs).items():
            ka = [k for k in rows if a in k]
            kb = [k for k in rows if b in k]
            if len(ka) != 1 or len(kb) != 1:
                continue
            va, vb = rows[ka[0]][0], rows[kb[0]][0]
            if len(va) < 2 or len(vb) < 2:
                continue
            na, ma, sa, _ = stats(va)
            nb, mb, sb, _ = stats(vb)
            se = math.sqrt(sa * sa / na + sb * sb / nb)
            df = se ** 4 / ((sa * sa / na) ** 2 / (na - 1) + (sb * sb / nb) ** 2 / (nb - 1)) if se > 0 else 1
            half = t975(df) * se
            line = f"{name}\n  {ka[0]}: {ma:.3f} (n={na})  vs  {kb[0]}: {mb:.3f} (n={nb})  ratio {ma / mb if mb else float('inf'):.2f}x  " \
                   f"difference {ma - mb:+.3f} [{ma - mb - half:+.3f}, {ma - mb + half:+.3f}] (Welch, 95 %)"
            if rows[ka[0]][3] == rows[kb[0]][3] and na == nb:
                _, md, _, hd = stats([x - y for x, y in zip(va, vb)])
                line += f"; paired by run order {md:+.3f} [{md - hd:+.3f}, {md + hd:+.3f}]"
            print(line)
        return
    for name, rows in load(args).items():
        print(name)
        for key, (kept, void, failed, _, sessions, unit) in rows.items():
            if len(kept) >= 2:
                n, m, sd, half = stats(kept)
                print(f"  {key:44s} mean {m:8.3f} [{m - half:7.3f}, {m + half:7.3f}] {unit} n={n} sd {sd:.3f}  void {void} failed {failed}")
            else:
                print(f"  {key:44s} kept {kept}  void {void} failed {failed}")
            if any("stp" in s for s in sessions) or "条带" in key:
                print(f"  {'':44s} sessions: {'; '.join(sessions)[:160]}")


if __name__ == "__main__":
    main()
