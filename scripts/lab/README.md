# Competitive matrix: the final run

`matrix.sh` runs the final competitive matrix in one command: Solomon in each app mode against Hysteria 2, TUIC v5,
WireGuard, NaiveProxy and VLESS+REALITY. The code is in `core/internal/fieldlab/matrix` (runner),
`core/internal/fieldlab/speed/matrix.go` (paths and cells) and `core/internal/fieldlab/cmd/cuven-matrix`.

## The final run

Run it as root in a session container with nothing else using the lab. Two lab processes on one host collide on the
bridge's namespace names, and other load voids bulk runs.

```sh
git fetch origin <final-sha> && git checkout <final-sha>   # the final Solomon build (the lead names the sha)
sudo scripts/lab/matrix.sh /tmp/matrix-final 2>&1 | tee /tmp/matrix-final.log
# matrix.sh first runs core/wg's paced per-role cost cell (TestPerfCostCell, ~12 min) when the checkout has it, and
# merges it as OUT/cost-cell.json with -extra; MATRIX_COST=0 skips it. Another harness's scorecard: -extra FILE.json
```

The defaults are the final configuration:

- n = 10 kept runs per cell, run cap 30
- inner TCP cubic
- 20 s bulk window after a warm-up of max(5 s, 20 RTT)
- 10 s reconnect outage
- 10 pages per page run
- every path class, every measure, the default rows below

The output goes to `/tmp/matrix-final/`:

- `MATRIX.md` is the table. It is rewritten after each path, so an interrupted run keeps what it measured.
- `matrix-<path>.md` and `matrix-<path>.json` are the full scorecards: every run, the machine, the binary hashes and
  the method.

### Duration

These figures are estimates from the smoke run on a 4-CPU container, scaled up.

| Unit | Time |
|---|---|
| One contender, one run, all measures, clean path | about 100 s (upload 28 s, download and cost 28 s, reconnect 18 s, page 20–25 s, connect 4 s) |
| One path class (11 rows × 10 runs) | about 3 h clean; 5–6 h at 10 % loss and 300 ms, where page loads are slower |
| Whole matrix (9 classes) | about 30–40 h on 4 CPUs, plus reruns of void runs |

### Three hosts (the planned final run)

Run one lab per container, all on the same final sha, with the same flags apart from `-paths`. The split balances
the estimated hours (loss10 ≈ 6 h, rtt300 ≈ 5 h, loss3 ≈ 4 h, loss1, rtt150, policed and bloated ≈ 3.5 h each,
clean and udpblock ≈ 3 h each):

```sh
# host A, ≈ 12.5 h
sudo MATRIX_COST=0 scripts/lab/matrix.sh /tmp/m-a -paths loss10,clean,loss1 \
  -add-solomon "标准-trmBBRv1=obf:1,transport:0,relay:-trm-cc=bbr1,losstol:0"
# host B, ≈ 12 h
sudo MATRIX_COST=0 scripts/lab/matrix.sh /tmp/m-b -paths rtt300,loss3,udpblock \
  -add-solomon "标准-trmBBRv1=obf:1,transport:0,relay:-trm-cc=bbr1,losstol:0"
# host C, ≈ 10.5 h, plus core/wg's paced cost cell (~12 min), which only this host runs
sudo scripts/lab/matrix.sh /tmp/m-c -paths rtt150,policed,bloated
```

**The guard row, 标准-trmBBRv1, runs on hosts A and B only**, which together cover loss1, loss3 and loss10. It is 标准
with the relay's TCP-TERM downlink on BBRv1 (`-trm-cc=bbr1`) and the client's `wg.LossTolerantCC` off. It validates
the loss-tolerant default at n=10 on the lossy paths. Hosts A and B run it on every path in their lists (clean on A; rtt300 and
udpblock on B), which adds about 1 h each: A ≈ 13.5 h, B ≈ 13 h.

Each host hands in its results through git, because the hosts are separate containers. Copy `settings.json`,
`matrix-*.json`, `MATRIX.md` and `cost-cell.json` (host C only) from its OUT directory into
`core/internal/fieldlab/results/matrix-final/<a|b|c>/`, commit them to the host's own branch and push. If a run
dies (a reclaimed container), rerun the same command into the same OUT directory: it resumes, keeping every finished
path and every finished measure of the path it was on (`matrix-<path>.partial.json`), and loses at most the measure
in progress. OUT survives only as long as the container does. If the container itself is gone, hand in what was
committed and rerun the missing paths with `-paths`.

**Sessions whose background jobs are capped (2 h):** don't relaunch a job that was cut. Run the matrix as fresh
jobs that each end on their own: add `-stop-after 75m` to the same command. The run then stops cleanly at the first
row boundary after 75 min (exit 3, checkpointed), and the next job, the same command, continues. A row takes at most
about 30–40 min (page loads at 10 % loss), so 75 min keeps each job well under 2 h.

Then fetch the three result directories onto one machine. Each one holds `settings.json`, `matrix-<path>.json` and
`cost-cell.json` if present; the binaries are not needed. Merge them with no lab and no root:

```sh
cd core && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-matrix -merge /tmp/m-a,/tmp/m-b,/tmp/m-c -out /tmp/matrix-final
```

`-merge` refuses directories that ran with different measurement settings; rows may differ, as with the guard row. A
path class found in two directories is joined cell by cell. That covers a measure added later (shield's UDP cells), or
rival rows run on another host. Rows line up by name, a row that did not run on one side gives way to the side where
it ran, and a row that ran in both is refused.
It marks the table when the runs measured different commits, and lists any path class missing from all of them.
The merged `MATRIX.md` lists path classes in the usual order, followed by the cost cell.

### Rows

| Row | Source | Note |
|---|---|---|
| Solomon 标准 (reference) | this checkout: `mobile.Engine` against `cuven-wg-relay` | obf 1 (平衡), transport 0 (自动) |
| Solomon 高安全 | this checkout | highSecurity on |
| Solomon 强混淆 | this checkout | obf 2 |
| Solomon 优先TCP | this checkout | transport 1 |
| Solomon 自动CC | this checkout | tunnel CC 3 (自动) |
| Solomon 标准-trmBBRv1 (guard, hosts A and B) | this checkout | 标准 + relay `-trm-cc=bbr1` + client LossTolerantCC off |
| hysteria2-brutal, hysteria2-bbr | hysteria app/v2.14.0 (commit c2b181e0) | Brutal states the line rate |
| tuic-v5 | sing-box v1.14.7 | |
| wireguard | wireguard-go v0.0.0-20261024220952-b3bc704ef0ee, wg from apt | the rival binary with its Linux offloads |
| vless-reality-vision | xray-core v1.260327.0 | dest = the lab HTTPS site (`speed/site.go`) |
| naive | caddy v2.11.9 + forwardproxy (server); naive client: release asset | **not run** unless NAIVE_URL and NAIVE_SHA256 are set (see below) |

**NaiveProxy shows "not run" by default.** Its client is a Chromium build that exists only as a GitHub release
asset. GitHub release downloads return 403 in this environment, and `versions.txt` has no pin for it. To include it,
take the `naiveproxy-*-linux-x64.tar.xz` asset of one release from a machine that can download it, then run:

```sh
NAIVE_URL=<asset url> NAIVE_SHA256=<its sha256> scripts/lab/build-rivals.sh   # as root: sudo -E, or build into FIELDLAB_BIN
```

Add the pin to `versions.txt` too. Every other rival is built from its source pin by `build-rivals.sh`, which checks
each module's go.sum h1 hash, and the hysteria tag's commit, against `versions.txt` before building.

### Path classes

Every class is 20 Mbit/s each way at 80 ms RTT unless stated otherwise.

| Key | Path |
|---|---|
| `clean` | 20 Mbit/s, 80 ms |
| `loss1`, `loss3`, `loss10` | 1, 3 and 10 % random loss both ways |
| `rtt150`, `rtt300` | clean at 150 and 300 ms RTT |
| `policed` | a 10 Mbit/s token-bucket policer (30 KB burst) on a 50 Mbit/s line |
| `bloated` | a 1 s drop-tail FIFO |
| `udpblock` | every UDP packet dropped; TCP passes |

### Measures

| Measure | What it records |
|---|---|
| `down`, `up` | bulk goodput. `down` comes from the cost cell. |
| `connect` | cold (client launch to first inner byte, no session state), its wire and launch parts, and warm |
| `reconnect` | a running tunnel; every packet dropped for the outage; then the time from the path's return to the first response byte of a new inner connection (attempts every 100 ms) |
| `page` | the run's p50 and p95 over 10 different 50-host pages |
| `cost` | client and server CPU-s per GB of download goodput, and peak RSS (VmHWM), from the row's processes in each namespace. The harness's origin, driver and site, and the bridge, are excluded. |

## Reading the table

Each figure is the mean and its 95 % Student-t interval. Each contender's figure is followed by 标准's paired
verdict against that contender:

- ▲: 标准 leads
- ▼: 标准 loses
- =: tie
- ·: not decided

A lead needs at least 10 pairs, a paired interval that excludes zero and an effect of 5 % or more, in both the
clean-only and the all-runs analyses. A row that fails on a path is kept at the penalty value and flagged (⚑), not
dropped; on `udpblock` that applies to the UDP-only protocols.

A cell is marked "NOT COMPARABLE ON THIS HOST" when void rates differ between rows. That cell is not published.

**Smoke (`-smoke`, n=1) and quick (`-quick`, n=3) tables are wiring checks and A/B aids. Never publish them as
results.**

## Quick A/B (tracks choosing between two approaches)

This runs n=3 on one path and takes a few minutes. Each Solomon row is
`Label=obf:N,transport:N,cc:N,hs:0|1,fq:0|1,losstol:0|1,shaping:N,ref:0|1`. Add `relay:-flag=value` and `env:KEY=VALUE` as many
times as needed to pass a track's switch.

```sh
sudo scripts/lab/matrix.sh /tmp/ab -quick -paths loss3 -rivals "" \
  -solomon "A=obf:1,ref:1;B=obf:1,relay:-split-envelopes,env:CUVEN_X=1"
sudo scripts/lab/matrix.sh /tmp/ab -quick -paths loss3 -rivals hysteria2-bbr -solomon "标准=obf:1,ref:1"
```

## Cuven Rome rows (`-rome`): the product client against Hysteria 2

`-rome "Label=key:value,...;Label2=..."` adds Cuven Rome rows (they come first in the tables). A row starts the relay
(`cuven-rome-relay`: `cmd/cuven-wg-relay` built with `-tags fieldlab`, with `-rome-users`, `-rome-0rtt` and
`-rome-lab-allow-private`) and the **product client**: the app's `mobile.Engine` on a Rome session (`StartRome`), fed
from a kernel TUN device (`cuven-romecore-labclient`, `core/internal/fieldlab/romecore`). `matrix.sh` builds the three
Rome binaries into the bin directory (`MATRIX_ROME=0` skips that). Keys, all optional:

| Key | Meaning |
|---|---|
| `impl:product\|lab` | `product` (default); `lab` runs `cuven-rome-labclient` behind SOCKS5 instead (not the product) |
| `carrier:auto\|q\|t` | `auto` (default, 自动: carrier Q first, T the fallback), `q` (仅 HTTPS/3: Q only), `t` (优先 TCP: T first; the lab client: T only) |
| `cc:bbrq\|bbr1\|newreno` | the relay's `-rome-quic-cc`, the downlink sender (default `bbrq`) |
| `turbo:MBPS\|xK` | the relay offers turbo up to that rate (`xK`: K times the path's rate). Only the lab client asks for it; the product client sends no `ROME_CC`, so a product row stays in default mode |
| `relay:-flag=value` | one relay flag (repeatable) |
| `relayenv:KEY=VALUE` | one variable of the relay process (repeatable) |
| `env:KEY=VALUE` | one variable of the client process (repeatable); clients start with `QUIC_GO_DISABLE_GSO=true` |
| `client:ARG` | one client argument (repeatable). Product: `-exp=app` (the app's 实验性功能 call), `-exp=<ids>`, `-dial-first`, `-high-security`, `-block-lan`. Lab: its own flags (`-cc=newreno`, `-padding=1`, …) |
| `exp:NAME` / `exp:NAME=VALUE` | one Cuven Rome experiment switch (`core/rome/exp`, repeatable): the joined list goes to the relay's `-rome-exp` and to the client's `CUVEN_ROME_EXP` (`mobile.SetRomeExperiments`); `rexp:` relay only, `cexp:` client only |
| `0rtt:1` | a restarted client keeps its resumption state (the cold-connect cell then measures a 0-RTT login) |
| `ref:1` | the reference row of the paired verdicts (use `-solomon none`, or leave the Solomon rows without `ref`) |

A value cannot contain `,` or `;`. `MATRIX_KEEP=DIR` keeps every Rome run's relay and client logs.

Optional measures (not in the default list; name them in `-measures`): `rpm` and `rpm-up` (working latency under a
bulk download and under a bulk upload; `-paths clean,bloated` are `speed.RPMPaths`' two lines), `h3` (an inner HTTP/3
download through the row) and `realtime` (a 2 Mbit/s constant-rate UDP flow: loss and jitter). A tunnel row's UDP
goes through its TUN device, a proxy row's through SOCKS5 UDP ASSOCIATE.

```sh
M=down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime
# n=3 on one path, about 12 minutes for three rows:
sudo MATRIX_COST=0 scripts/lab/matrix.sh /tmp/rome-ab -quick -paths loss3 -solomon none \
  -rome "Rome=carrier:auto,ref:1;Rome-T=carrier:t" -rivals hysteria2-bbr,hysteria2-brutal -measures $M
# n=10 on several paths, as jobs that each end in time (exit 3: run the same command again):
sudo MATRIX_COST=0 scripts/lab/matrix.sh /tmp/rome-full -n 10 -paths clean,loss1,loss3,loss10,rtt300,bloated \
  -solomon none -rome "Rome=carrier:auto,ref:1" -rivals hysteria2-bbr,hysteria2-brutal -measures $M -stop-after 100m
```

## The final Cuven Rome run (`rome-final.sh`, now `final.sh`)

`rome-final.sh` now runs `final.sh`, which covers both protocols (next section). What follows still holds for the
Rome rows.

The owner allows one final Rome lab run. `scripts/lab/rome-final.sh` runs it: "Rome-all" (every final switch),
"Rome" (today's defaults), `hysteria2-bbr` and `hysteria2-brutal` on the 9 paths, n=10, every measure (`rpm`,
`rpm-up`, `h3` and `realtime` included). The switches are one variable, `ROME_ALL_SWITCHES`, at the top of the
script. `check` refuses a name this checkout lacks, because an unknown switch is ignored at run time; set
`ROME_FINAL_ALLOW_MISSING=1` to run without it.

```sh
scripts/lab/rome-final.sh check                  # switches and rows
sudo scripts/lab/rome-final.sh run OUT           # the matrix (optional PATHS: comma list)
sudo scripts/lab/rome-final.sh socks OUT-socks   # Rome's SOCKS lab client in the cost cells
scripts/lab/rome-final.sh merge FINAL OUT OUT-socks
scripts/lab/rome-final.sh plan 3                 # each host's PATHS for a run split across three hosts
```

- **Fair cost cell.** During the cost measure, every row's client processes run on `CLIENT_CPUS` CPUs (default 2:
  taskset, the last ones of the rows' CPUs) with `GOMAXPROCS` set to the same number (`cuven-matrix -client-cpus`).
  The harness's driver is not pinned to them. Runs with different budgets do not merge.
- **SOCKS against SOCKS.** The socks step adds "Rome-socks" (`cuven-rome-labclient`) to the cost cells only. It
  pairs by seed with the Hysteria 2 rows, whose client is a SOCKS proxy too. Rome's product row carries the TUN and
  netstack cost that Hysteria 2's SOCKS client does not.
- **Merge.** `cuven-matrix -merge` now also writes the merged `matrix-<path>.json` and `settings.json`, so a merged
  directory reads like one run's.
- **Copy bar.** `merge` runs `cuven-copybar` (core/internal/fieldlab/copybar) and writes three files:
  - `COPYBAR.md`: Rome-all against the better Hysteria 2 row in each cell, and against Rome.
  - `COPYBAR-today.md`: today's Rome against the same rows.
  - `COPYBAR-socks.md`: Rome-socks in the cost cells.

  Verdicts are paired by seed over the kept runs:
  - **lead:** ≥ 10 % better, with a 95 % interval that excludes 0.
  - **lead <10 %:** 5–10 % better, with the interval excluding 0.
  - **tie:** within 5 %, or the interval includes 0.
  - **behind:** ≥ 5 % worse, with the interval excluding 0.
  - **n/a:** fewer than 10 pairs.

  A row that fails on the path loses. The bar is met when no cell is behind and a clear lead holds in a majority
  of the cells both rows ran. Every comparable cell counts (the owner's rule): the resource cells (CPU and peak
  memory per side, launch to ready) are in the tally and are listed in a section of their own.

## The final run, both protocols (`final.sh`)

The owner allows one final run, and it covers both protocols. `scripts/lab/final.sh` takes the same commands as
`rome-final.sh` (`check`, `plan`, `run`, `socks`, `merge`) and adds the Solomon rows:

- **Rows.**
  - "Rome-all" and "Rome", as above.
  - "Solomon all": today's 标准 (`obf:1,transport:0,cc:0`) plus `SOLOMON_ALL_SWITCHES`, the second editable list. It
    takes `cuven-matrix -solomon` keys; `check` refuses an `exp:` id or a `relay:` flag that this checkout lacks.
  - "Solomon 标准": today's defaults.
- **Rivals.** Solomon's six: `hysteria2-bbr`, `hysteria2-brutal`, `tuic-v5`, `wireguard`, `vless-reality-vision` and
  `naive`. Naive shows as "not built" when `build-rivals.sh` has no binary for it. The matrix has no plain-HTTP/3
  rival row; HTTP/3 is the `h3` measure.
- **Scope.** All 9 paths, n=10, every measure.
- **Paced CPU cell.** `WG_COST=1` on one host also runs core/wg's paced CPU cost cell (Solomon's upload CPU against
  WireGuard, about 12 min). `merge` copies its `cost-cell.json` into FINAL.
- **Verdicts.** `merge` writes:
  - `COPYBAR.md` and `COPYBAR-today.md`: Rome's bar, as above.
  - `COPYBAR-solomon.md`: `cuven-copybar -bar solomon`, "Solomon all" against the best of the six rivals.
  - `COPYBAR-solomon-today.md`: the same for "Solomon 标准".
  - `COPYBAR-socks.md`: Rome-socks in the cost cells.
- **Solomon's bar** (docs/branches/SOLOMON.md, owner 12/9).
  - **Thresholds.** Every cell must lead. A lead is ≥ 5 % with a paired interval that excludes 0; from 10 % it is a
    "wide lead". Both meet the bar. A tie or a cell behind fails.
  - **Named capped cells.** Five cells are capped by name: warm connect, clean page load, clean bulk TCP, 3 % loss
    upload, and upload CPU against WireGuard. When one of them ties, it is marked "at limit + secondary metric".
  - **Computed capped cells.** Any other tied cell is capped too when its measure has a computable limit and both
    rows are within 2 % of it. The limits are bulk download and upload at the path's line rate (the emulator drops
    lossy packets before the bottleneck, so there is no (1−p)) and connect at one RTT. These are listed with
    "secondary metric: (to be named)".
  - **Confirmation.** No capped cell passes silently. The bar reads "MET, pending a person's confirmation of N
    capped cells".
- **Paced cost cell.** It takes Solomon all's `env:` keys (`MATRIX_COST_ENV`, for its go test only). `check` prints
  the keys it cannot apply (`exp:`, `relay:` and the mode keys).
- **No commas.** A switch cannot contain a comma, because the rows split on commas. Write a list inside a value
  with `+`.
- **`FINAL_ROWS`.** Default `"rome-all rome solomon-all solomon"`; `FINAL_ROWS="rome-all solomon-all"` leaves out
  the two default rows (8 rows instead of 10).

`plan N` gives each host's paths (longest first, to the least loaded host) and its estimated hours. The estimate is
10 rows × n=10 × about 190 s per run of every measure on the clean path, plus 10 % for void runs, scaled per path as
in the Duration section (loss10 2.0×, rtt300 1.67×, loss3 1.33×, the others 1.0–1.17×). It comes to about 68 h of
matrix in all with every row:

| Hosts | All 10 rows (≈ 68 h) | Without the default rows, 8 rows (≈ 54 h) |
|---|---|---|
| 3 | 24.2, 22.3, 21.3 | — |
| 4 | 17.4, 16.5, 14.5, 19.4 | 13.9, 13.2, 11.6, 15.4 |
| 6 | 11.6, 9.7, 7.7, 13.6, 12.6, 12.6 | 9.3, 7.8, 6.2, 10.8, 10.0, 10.0 |

Each host also runs its paths' socks cost rows (about 1 h in all), and host 1 runs the paced cost cell (about
12 min). The estimates are scaled from the 4-CPU smoke run, not measured for this row set.

### Restricted rows and standalone scripts (`final.sh`)

- **Restricted rows** (`EXTRA_ROWS`). An extra Solomon row that runs only some paths and measures, one entry per
  line: `LABEL|PATHS|MEASURES|KEYS`. An example is the 高安全/优先TCP-under-loss rows on loss1, loss3 and loss10 ×
  down and up.
  - `final.sh extra OUT LABEL` runs one entry as its own `cuven-matrix` invocation: that row only, no rivals.
  - `merge` joins it by row name, and its runs pair with the rivals' by seed, as the socks step does.
  - The existing rows are unchanged.
  - One such row on three loss paths × down and up is estimated at about 0.6 h.
- **Standalone scripts** (`STANDALONE`). Entries of `NAME:HOURS`; the defaults are `final-idle.sh`,
  `final-block.sh` and `final-tell.sh`, with placeholder hours.
  - Each script is called as `scripts/lab/NAME OUT` and writes its summary `.json` or `.md` under OUT.
  - `final.sh standalone OUT NAME` runs one; `check` says whether each script is in the checkout.
  - `merge` takes every OUT without a `settings.json` as a standalone output and copies its top-level `.json` and
    `.md` files into `FINAL/standalone/<OUT name>/`.
- **Plan.** `plan N` schedules all of it: each path, each restricted row and each standalone script is a job, and
  the longest job goes to the least loaded host first.

## The speculative first flight's tell check (`final-tell.sh`)

The speculative first flight stays off by default until this check decides it. `scripts/lab/final-tell.sh OUT` (as `final.sh standalone OUT final-tell.sh` calls it)
compares three openings against one in-process relay serving a generated decoy site: Solomon with the switch off,
Solomon with it on, and headless Chromium loading the site over HTTP/3. It runs at two windows (350 ms and 1 s) and
scores them with the advlab battery.

- **What it needs:** Go, Chromium (`CUVEN_CHROMIUM`; Playwright's build by default) and a non-loopback IPv4 address.
  No root (it also runs under `final.sh`'s sudo).
- **How long it takes:** about 6 minutes at the default `TELL_N=100` (TELL_N, TELL_WINDOWS and TELL_OBF, so final.sh's N never changes it) (0.1 h in `STANDALONE`). It writes `final-tell.md` and `final-tell.json` at the top of OUT.
- **What counts as a tell:** "spec vs browser" scoring above "off vs browser". If "off vs browser" is already at the
  ceiling, the result is undecided.
