# Final run runbook: one run, N cloud sessions, one host each

The owner allows a single final lab run, and it covers both protocols. It runs as N fresh cloud sessions. Each session
is one host and runs its share of `scripts/lab/final.sh plan N`. A last session merges everything. Times are SGT.

**Two parts (12/9).** The rivals ran first, on 9 hosts at db18835f (`FINAL_ROWS=" "`, one path per host; saved in
`core/internal/fieldlab/results/final-run/rivals/`). The own rows run second with `RIVALS=" "`, split finer: `plan N`
makes one job per (path, row), so 20–45 hosts finish in about 1–2 h instead of 6–7 h. The two parts merge because a
row's runs pair with every other row's by seed (run i has seed `0x5eed0000+i` on every host: `speed.RunSeed`), and
every per-run setting is the rivals' (`TestPerRunSettingsUnchanged` holds them byte for byte to db18835f's).

## 0. Pre-flight on one lab host (before the run)

Run these on one lab host at `<SHA>`, as root, before any host starts:

1. **Reality tell check:** `sudo TELL_N=5 scripts/lab/final-tell-reality.sh /tmp/r`. It comes from connect's d91572e3.
   It needs a lab host: tcpdump was unreliable in the dev container.
2. **One-run smoke of "Solomon all":**

   ```sh
   cd core && go build -tags 'fieldlab advlab' -o /tmp/cm ./internal/fieldlab/cmd/cuven-matrix
   sudo /tmp/cm -smoke -out /tmp/smoke -solomon "all=obf:1,transport:0,cc:0,<SOLOMON_ALL_SWITCHES, comma-joined>" \
     -rivals "" -paths clean -measures connect
   ```

   In `/tmp/smoke/matrix-clean.json`, each run's `session` starts with `switches: experiments [...] env [...]
   effective [...]`. Every key in the list must show as effective:
   - each `env:` key under `env`, with its switch's getter on under `effective` (for example
     `wg.quic-probe-ceiling=200ms`, `wg.term-watch=true`, and `solcc={...}` holding every token you set);
   - each `exp:` id under `experiments`;
   - the relay's grants on the `carrier=` line (`granted=…+spc` when `-tcp-termination-speculative` is on).

   A key that is missing or off means the run would measure without it: fix it before the run.

## 1. Before you start (lead)

1. **Fix the commit.** Choose the final commit on `solomon`; call it `<SHA>`. The switch lists must be final in it:
   `ROME_ALL_SWITCHES`, `SOLOMON_ALL_SWITCHES`, `EXTRA_ROWS` and `STANDALONE`. On that commit, `scripts/lab/final.sh
   check` must exit 0, and every standalone script must show as present.
2. **Choose N and print the plan.** Run `RIVALS=" " scripts/lab/final.sh plan N` on `<SHA>`, with the same
   `FINAL_ROWS`, `EXTRA_ROWS` and `STANDALONE` the hosts will use. Each `host K` line is that host's command line.
   Each job is one row (an own row, Rome's socks cost row or a restricted row) on one or more paths, or one
   standalone script; a host's jobs of one row share one OUT directory, `OUT-hK-<row>`.
   - Own-row run, defaults (5 own rows, socks, 3 restricted rows, 4 standalone scripts, the paced cost cell): ≈ 38.5
     host-hours of measuring in 67 jobs; the longest job is one own row on loss10, ≈ 1.2 h.

     | Hosts | Longest host (plan) | Wall time | Host-hours |
     |---|---|---|---|
     | 20 | 2.0 h | ≈ 2.3 h | ≈ 43 |
     | 45 | 1.2 h (one loss10 row) | ≈ 1.5 h | ≈ 50 |

     With adaptive n (§5, `ADAPTIVE_PAIR` set): plan ≈ 41.9 host-hours at the extended cells' worst case, longest
     job ≈ 1.8 h (reconnect on loss10, extended), so ≈ 2.5 h wall at 20 hosts and ≈ 2 h at 45. `<SHA>` must hold the
     rivals' results (`core/internal/fieldlab/results/final-run/rivals/`), and `ADAPTIVE_PAIR` names their OUT
     directories by repository-relative paths, since every host runs from the repository root.

     Wall time and host-hours add about 15 min of set-up per host (Go toolchain and builds; assumed, not measured).
     A job with no rival row does not build the rivals (`MATRIX_RIVALS=0`), but `final-idle.sh` and `final-tell.sh`
     build Hysteria 2 and Xray themselves. Beyond about 40 hosts the wall time stays at the longest job: more hosts
     only add set-up.
3. **Start N fresh sessions.** Use the same environment and machine type for each, one per host, with the push
   branch `final-run/h<K>`.

What one host needs:

| Need | Value |
|---|---|
| Code | The clone at `<SHA>`, checked out detached (`git checkout <SHA>`) |
| Privileges | Root in the session container: network namespaces, TUN devices and the userspace netem bridge. Nothing else may use the lab; two labs on one host collide. |
| CPU | 4 CPUs, as the estimates assume. The bridge takes half of them; the rows and the fair cost cell's 2 client CPUs take the rest. |
| Disk | At least 10 GB free: Go build cache about 3 GB, rival builds and toolchains a few GB, results under 10 MB |
| Network | The Go module proxy and GitHub releases, for `build-rivals.sh` (`matrix.sh` runs it). NaiveProxy also needs `NAIVE_URL` and `NAIVE_SHA256`; without them its row reports "not built". |
| Command | Its `host K` line from `plan N` |

## 2. Prompt for host K (copy, fill in the four placeholders)

```text
You are host K of the single final Cuven lab run (docs/research/final-run-runbook.md). Do only this; do not change code.
1. git fetch origin <SHA> && git checkout <SHA>. Run `scripts/lab/final.sh check` with the variables below; it must exit 0.
2. Variables for every command: FINAL_MATRIX_ARGS="-stop-after 75m" (and NAIVE_URL/NAIVE_SHA256 if given), written
   right after `sudo`, before the command's own FINAL_ROWS=/RIVALS= (sudo passes only what is on its line).
   Background jobs are capped at 2 h, so run each command as its own job; a matrix command stops cleanly after
   about 75 min with exit 3. Rerun the same command until it exits 0; it resumes where it stopped.
3. Run these commands in order, each as root, each until it exits 0:
   <the `host K` line from plan N, split at each "&&">
4. Every 2–3 h, and when you are done, save progress. Copy each OUT directory (settings.json, matrix-*.json including
   *.partial.json, MATRIX.md, cost-cell.json, and any standalone summaries *.json/*.md) into
   core/internal/fieldlab/results/final-run/hK/<OUT name>/. Commit, and push to branch final-run/hK.
5. When every command has exited 0, push once more and report to the lead (session_01KMDJH6q8EKEPDsi4LnRzFA): the branch, its
   sha, each OUT directory, its void or rerun counts from MATRIX.md, and anything that failed.
Do not run any other lab command on this host while the run is going.
```

## 3. Merge (one session, no root, after all hosts finish)

1. Fetch every host branch: `git fetch origin 'refs/heads/final-run/*:refs/remotes/origin/final-run/*'`.
2. Copy each host's `core/internal/fieldlab/results/final-run/hK/*` into one place.
3. Merge:

   ```sh
   scripts/lab/final.sh merge /tmp/final <the rivals' saved OUT dirs> <every OUT dir, matrix and standalone alike>
   ```

   `merge` refuses directories that ran with other measurement settings, and a row seen twice on one path. It marks
   the table when the hosts measured different commits (expected: the rivals measured db18835f). On a path joined
   from several directories it re-applies the cell checks a single run applies (void rates against the reference
   row), and it orders the rows Rome, Solomon, rivals whatever order the directories come in.
4. Commit `/tmp/final` to `core/internal/fieldlab/results/final-run/merged/` on branch `final-run/results`, and push.

What comes out:

| File | What it says |
|---|---|
| `MATRIX.md` | Every cell, every row, every path, and the paced cost cell |
| `COPYBAR.md` | Rome's bar: Rome-all against the better HY2 row; speed and resource sections |
| `COPYBAR-solomon.md` | Solomon's bar: "Solomon all" against the best of its six rivals. Lead ≥ 5 %, wide lead ≥ 10 %. The "Capped cells" table lists the five named caps and every computed at-limit cell. "MET, pending a person's confirmation of N capped cells" means a person must confirm each one and name its secondary metric. |
| `COPYBAR-today.md`, `COPYBAR-solomon-today.md` | Today's default rows, judged by the same bars (only when `FINAL_ROWS` kept them) |
| `COPYBAR-socks.md` | Rome's SOCKS lab client against the rivals in the cost cells |
| `standalone/<OUT>/` | The idle, block and tell scripts' summaries |

## 4. When a host dies mid-run

- **Same container still alive:** rerun the same command into the same OUT. It resumes from the finished paths and
  `matrix-<path>.partial.json`, and loses at most the measure in progress.
- **Container gone:** start a new session at `<SHA>` and fetch `final-run/hK`. Copy its saved OUT directories back
  to the same paths (e.g. `/tmp/OUT-hK`), then rerun the same commands. Finished paths are kept and unfinished ones
  resume.
- **Nothing was pushed:** rerun only that host's paths and jobs from its `host K` line, on any fresh host.
- **Never rerun a (path, row) that another host finished.** `merge` refuses a row that ran in two directories. Rows
  that ran in a single directory pair by seed with the other hosts' rows, so splitting stays valid.
- **A host died with a job half done:** rerun that job's command (same OUT name) on any fresh host. A row is whole
  only within one OUT directory: never run the rest of a row's path into another OUT.

## 5. Adaptive n (owner, 12/9)

Set `ADAPTIVE_PAIR` to the rivals' saved OUT directories (comma-separated) for the own-row run, before `plan`, and
every host's command line carries it. The own rows a copy bar judges (Rome-all, Rome against the better Hysteria 2
row; Solomon all, Solomon 标准, Solomon 智能 all against every rival) then stop each cell once the bar's question is
decided. Code: `core/internal/fieldlab/seq` (the design), `matrix/adaptive.go` (the harness), `speed.AtIndex`.

**What does not change.** A run is measured exactly as before: the harness runs one index at a time
(`speed.AtIndex`), with the same seed `RunSeed(i)`, the same in-place retries and the void runs moving on to the next
index, which `TestAtIndexSameRuns` checks against a whole cell. settings.json gains an `Adaptive` field; merge
ignores it when it compares directories, says so above the table, and adds a "Sequential decisions" table.

**The design.**

| Cells | Looks (kept own runs) | Rivals' runs |
|---|---|---|
| Smooth measures: down, up, cost, rpm, rpm-up, h3 | 4, 6, 8, 10 | the saved n=10, paired by seed |
| `ADAPTIVE_EXTEND` (default connect and reconnect on loss3 and loss10), for `ADAPTIVE_EXTEND_ROWS` (default solomon-all) | 10, 30, 45, 60 | saved to 10; past that the open rivals (at most `ADAPTIVE_TOPUP`=2, the closest) are measured in the same job at the own row's indices, on the same seeds |
| connect, reconnect, page, realtime elsewhere | n = 10, as before | saved |

- **Levels (Haybittle–Peto, Bonferroni over looks):** each look before the last tests at one-sided 0.001; the last
  at 0.025 − 0.001 × (looks − 1) (0.022 for 4 looks). By the union bound, each kind of wrong decision (false lead,
  false behind, false "not a lead", false "not behind") has at most 2.5 % one-sided chance over all looks, the error
  of the fixed design's two-sided 95 % interval.
- **Test at a look:** the copy bar's: paired mean difference over the rival's mean, Student-t interval at the look's
  level. Lead: the interval excludes 0 and the estimate is ≥ 5 %. Behind: the mirror. Solomon's futility: the upper
  end is below +5 % ("not a lead", against any one rival: the bar fails). Rome's: the lower end is above −5 % ("not
  behind").
- **Stopping:** Solomon stops at "lead" against every rival, or at behind / not a lead against any; Rome at behind
  against either Hysteria 2 row, or at lead / not behind against both. At the cap an open cell is "undecided at
  cap" (the copy bar lists it as n/a for review); it is not called a tie.
- **Pairing past 10:** a top-up rival run has the own run's index and seed, so it pairs as the saved runs do. Its
  runs stay in the own row's record (`Sequential.TopUps`), so the saved rival rows are untouched and merge needs no
  row joins. They run on the own-row host, a different machine of the same type from the rival's first 10 runs.
- **Copy bar:** for a row with a record, the verdict against a rival is the record's (`(sequential: … at n=…,
  one-sided α …)`), so an unadjusted 95 % interval at n=10 never overrides the design. Comparisons with no record
  (Rome-all against today's Rome) stay fixed-n, and are n/a when a cell stopped below 10.

**Simulation** (`SEQ_REPORT=1 go test -run TestReport -v ./internal/fieldlab/seq`, 20 000 trials each; the
assertions in `TestFalseDecisionsAtMostNominal` hold every false-decision rate at ≤ 2.5 % for normal per-run values at
CV 2–20 %, with both designs):

| Model | Bar | Looks | Decisions | Mean n |
|---|---|---|---|---|
| normal, CV 5 %, no difference | solomon | [4 6 8 10] | lead 1.2 % (fixed n=10: 1.1 %); not a lead 48.6 % (fixed n=10: 50.2 %); undecided at cap 49.9 % (fixed n=10: 47.8 %) | 9.8 |
| normal, CV 5 %, no difference | rome | [4 6 8 10] | behind 1.0 % (fixed n=10: 0.8 %); not behind 48.7 % (fixed n=10: 50.6 %); undecided at cap 49.9 % (fixed n=10: 47.4 %) | 9.8 |
| normal, CV 5 %, +3 % | solomon | [4 6 8 10] | lead 15.1 % (fixed n=10: 15.5 %); not a lead 12.0 % (fixed n=10: 13.0 %); undecided at cap 72.8 % (fixed n=10: 71.5 %) | 9.9 |
| normal, CV 5 %, +3 % | solomon | [4 6 8 10 20] | lead 12.5 % (fixed n=10: 15.1 %); not a lead 21.3 % (fixed n=10: 12.9 %); undecided at cap 66.2 % (fixed n=10: 72.0 %) | 19.4 |
| normal, CV 5 %, +5 % | solomon | [4 6 8 10] | lead 42.5 % (fixed n=10: 43.6 %); not a lead 2.7 % (fixed n=10: 2.9 %); undecided at cap 54.7 % (fixed n=10: 53.5 %) | 9.8 |
| normal, CV 5 %, +5 % | solomon | [4 6 8 10 20] | lead 51.8 % (fixed n=10: 43.4 %); not a lead 2.7 % (fixed n=10: 2.9 %); undecided at cap 45.6 % (fixed n=10: 53.7 %) | 18.7 |
| normal, CV 5 %, +10 % | solomon | [4 6 8 10] | lead 96.8 % (fixed n=10: 97.2 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 3.2 % (fixed n=10: 2.8 %) | 8.9 |
| normal, CV 5 %, +10 % | solomon | [4 6 8 10 20] | lead 100.0 % (fixed n=10: 97.1 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.1 % (fixed n=10: 2.9 %) | 12.6 |
| normal, CV 5 %, +20 % | solomon | [4 6 8 10] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 6.2 |
| normal, CV 5 %, +20 % | solomon | [4 6 8 10 20] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 6.2 |
| normal, CV 5 %, +30 % | solomon | [4 6 8 10] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 5.2 |
| normal, CV 5 %, +30 % | solomon | [4 6 8 10 20] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 5.2 |
| normal, CV 10 %, no difference | solomon | [4 6 8 10] | lead 2.4 % (fixed n=10: 2.5 %); not a lead 14.5 % (fixed n=10: 14.8 %); undecided at cap 81.2 % (fixed n=10: 80.1 %) | 9.9 |
| normal, CV 10 %, no difference | rome | [4 6 8 10] | behind 2.5 % (fixed n=10: 2.6 %); not behind 13.4 % (fixed n=10: 14.0 %); undecided at cap 82.2 % (fixed n=10: 80.9 %) | 9.9 |
| normal, CV 10 %, +3 % | solomon | [4 6 8 10] | lead 8.1 % (fixed n=10: 8.6 %); not a lead 5.7 % (fixed n=10: 6.0 %); undecided at cap 85.9 % (fixed n=10: 85.0 %) | 9.9 |
| normal, CV 10 %, +3 % | solomon | [4 6 8 10 20] | lead 13.2 % (fixed n=10: 8.4 %); not a lead 8.3 % (fixed n=10: 6.0 %); undecided at cap 78.3 % (fixed n=10: 85.0 %) | 19.8 |
| normal, CV 10 %, +5 % | solomon | [4 6 8 10] | lead 15.8 % (fixed n=10: 17.0 %); not a lead 2.6 % (fixed n=10: 2.7 %); undecided at cap 81.4 % (fixed n=10: 80.1 %) | 9.9 |
| normal, CV 10 %, +5 % | solomon | [4 6 8 10 20] | lead 29.9 % (fixed n=10: 16.8 %); not a lead 2.4 % (fixed n=10: 2.7 %); undecided at cap 67.6 % (fixed n=10: 80.3 %) | 19.7 |
| normal, CV 10 %, +10 % | solomon | [4 6 8 10] | lead 49.2 % (fixed n=10: 51.6 %); not a lead 0.2 % (fixed n=10: 0.2 %); undecided at cap 50.6 % (fixed n=10: 48.2 %) | 9.8 |
| normal, CV 10 %, +10 % | solomon | [4 6 8 10 20] | lead 83.1 % (fixed n=10: 51.6 %); not a lead 0.1 % (fixed n=10: 0.2 %); undecided at cap 16.8 % (fixed n=10: 48.2 %) | 18.7 |
| normal, CV 10 %, +20 % | solomon | [4 6 8 10] | lead 97.2 % (fixed n=10: 97.7 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 2.8 % (fixed n=10: 2.3 %) | 8.9 |
| normal, CV 10 %, +20 % | solomon | [4 6 8 10 20] | lead 100.0 % (fixed n=10: 97.7 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 2.3 %) | 12.6 |
| normal, CV 10 %, +30 % | solomon | [4 6 8 10] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 7.3 |
| normal, CV 10 %, +30 % | solomon | [4 6 8 10 20] | lead 100.0 % (fixed n=10: 100.0 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 0.0 %) | 7.7 |
| connect loss10 model: Solomon 87 vs TUIC (19 % tails) | solomon | [10 30 45 60] | lead 100.0 % (fixed n=10: 27.8 %); not a lead 0.0 % (fixed n=10: 0.0 %); undecided at cap 0.0 % (fixed n=10: 72.2 %) | 37.0 |
| connect loss10 model, equal means | solomon | [10 30 45 60] | lead 1.0 % (fixed n=10: 0.3 %); behind 15.7 % (fixed n=10: 15.2 %); not a lead 6.2 % (fixed n=10: 2.0 %) | 53.2 |
| connect loss10 model, equal means | rome | [10 30 45 60] | behind 16.0 % (fixed n=10: 15.0 %); not behind 4.2 % (fixed n=10: 0.3 %) | 53.7 |
| connect loss3 model: Solomon 83.5 vs TUIC (5 % tails of +330) | solomon | [10 30 45 60] | lead 23.3 % (fixed n=10: 0.1 %); not a lead 29.3 % (fixed n=10: 47.2 %); undecided at cap 47.4 % (fixed n=10: 52.6 %) | 48.6 |
| connect loss3 model, equal means | rome | [10 30 45 60] | behind 60.2 % (fixed n=10: 59.3 %); not behind 1.0 % (fixed n=10: 0.1 %) | 30.3 |
| connect loss3 model, equal means | rome | [4 6 8 10] | behind 76.3 % (fixed n=10: 59.8 %); not behind 0.0 % (fixed n=10: 0.1 %) | 6.4 |

Reading it:

- With smooth values the false-decision rates are at or below nominal and match the fixed n=10 design. Large leads
  stop early: +20 % at CV 5 % stops at a mean of 6.2 runs, +30 % at 5.2. Close cells run to 10 as before.
- **Heavy-tailed cells are a limit of the data, not of the design.** When one row's mean is carried by rare large
  tails (a PTO after a lost handshake packet), a t interval over a few runs does not see the tails. With equal means
  the "behind" call is wrong 15 % of the time at loss10 and 60 % at loss3, for the fixed n=10 copy bar as much as for
  the sequential one. That is why connect, reconnect, page and realtime keep n=10 (no early looks), and why the
  extended cells start looking at 10 and go to 60 (Solomon connect2 §6): at the loss10 model the lead is found in
  100 % of trials at a mean of 37 runs (fixed n=10: 28 %). Looks at 4–8 on such a cell would raise the wrong "behind"
  rate (76 % against 60 % in the loss3 model), so they are not used there.

**Host-hours and wall time** (own-row run, defaults):

- `plan` schedules smooth cells at n=10 and extended jobs at their worst case (60 own runs, 2 × 50 top-ups): ≈ 41.9
  host-hours in 71 jobs. At 45 hosts, the longest job (reconnect on loss10, extended) is ≈ 1.8 h, so the wall time is
  ≈ 2 h with set-up; at 20 hosts ≈ 2.2 h, so ≈ 2.5 h.
- Expected: the five bar rows spend ≈ 34 host-hours, two thirds of it in smooth measures. If 40–60 % of smooth
  measure-cells are clear (a lead or a loss of ≥ 20 % on every rival, the bar's question in all of a measure's cells),
  they stop at 5–7 runs: ≈ 2–5 host-hours saved. A measure with several cells against six rivals (cost: five cells)
  stops only when all are decided, so the saving is likely nearer the low end. The extended cells cost ≈ 1.5–3
  host-hours more than n=10 (the loss10 model's mean of 37 runs; connect2 estimated 2.2 h for a fixed 60). Net:
  roughly −4 to +1 host-hours. Adaptive n buys decisions on close cells (power), not much time; the time comes from
  the (path, row) split.

