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

## 5. Adaptive n: considered, not used (12/9)

Stopping an own-row cell early once its paired comparison against the saved rival rows is decided would save
host-hours, not wall time (the longest job sets that), and it is not sound here:

- **The bars require 10 pairs.** `fieldlab.MinRuns` and the copy bars' `MinPairs` are 10; a cell stopped at n=4–9
  would read "n/a". Lowering them changes the owner's bar, not the harness.
- **Close cells cannot go past 10.** The rivals kept 10 runs (indices 0 to about 12 with voids). An own run at a later
  index has no rival run with its seed to pair with; pairing it with another index breaks common random numbers.
  Going to 20 needs rival top-up runs at seeds 10–19, which the saved data lacks.
- **Repeated looks need a correction.** Checking a 95 % interval at every n from 4 to 10 inflates the false-lead rate
  well past 5 %; a valid version (Bonferroni over 7 looks: 99.3 % intervals, t ≈ 6.6 at n=4 against 2.26 at n=10) stops early only on
  very large leads, and must hold against all six rivals in both the clean-only and all-runs analyses, for every
  cell a measure writes (cost writes five). Rows compared with each other (Rome against Rome-all) have no saved
  partner at all.

The safe saving is the finer split above; it changes nothing measured.
