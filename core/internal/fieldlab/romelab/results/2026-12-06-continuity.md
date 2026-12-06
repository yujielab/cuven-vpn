# Continuity: what survives a lost path or blocked UDP (package C) — INTERIM, 2026-12-06

Interim: cells 1, 2 and 3 partly; the rest is running. The final file replaces this one.

- Path lost mid-download (20 Mbit/s, 80 ms, 30 MiB, old flows dead from 8 s): Rome on carrier Q finished byte-exact
  10 of 10 with a 4.0 s stall (17.5 s in all). Hysteria 2 (BBR and Brutal) finished 0 of the valid runs so far: the
  download ends at about 59 % with the SOCKS connection closed 30 s after the cut. Rome without resumption: 0 of 10.
- Rome on carrier T finished 0 of 9 with the relay as checked out: the relay's session resume waited about 60 s behind a
  write to the dead TCP connection. Fixed in commit 4054712 (with a test); after it 10 of 10, 5.1 s stall.
- UDP blocked from the start: the lab client with `-carrier auto` crashed 10 of 10 (nil pointer when the losing Q dial
  fails). Fixed in commit 6c6f004 (with tests); after it 6 of 6 connect on carrier T in 1.37 s (launch to first
  response byte) and download at 18.8 Mbit/s. Rome on Q only and Hysteria 2 do not connect (0 of 10 each).
- UDP blocked mid-download: Rome with `-carrier auto` (fixed build) resumed on carrier T 10 of 10, 5.1 s stall.
- Still to come: Hysteria 2 reruns of void runs, undisturbed baselines, cell 3 controls, cell 4 (100 Mbit/s, slow
  reader; a smoke run of the slow reader failed with `410`, as the design predicts) and the remedy tried in d44d32d.

"As checked out" is the lead's commit 75fc329; "fixed" is the relay of 4054712 and the lab client of 6c6f004. The lab
client is a lab tool, not the product client.

### Cell 1. Path lost mid-download (20 Mbit/s, 80 ms; 30 MiB; old flows dropped from 8 s)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: bytes received of the whole, time to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **10 of 10** | 4.02 / 4.07 (4.03 [4.01, 4.05], n=10) | 17.52 / 17.56 (17.52 [17.50, 17.54], n=10) |  | 10× q→q | 2 |  |
| rome-bbr-noresume | **0 of 10** | — | — | 60 % at 11.9 s, 60 % at 11.8 s, 60 % at 11.9 s, 60 % at 11.9 s, 60 % at 11.9 s, 60 % at 11.9 s, 60 % at 11.9 s, 60 % at 11.8 s, 60 % at 11.9 s, 60 % at 11.9 s | 10× q | 3 | 10× ended early (client: failed: downlink: H3 error (0x0) (local)) |
| rome-bbr-t | **0 of 9** | — | — | 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.9 s, 59 % at 72.8 s, 59 % at 72.8 s | 9× t→t | 1 | 9× ended early (client: failed: session not resumed) |
| hysteria2-bbr | **0 of 5** | — | — | 59 % at 38.3 s, 59 % at 38.2 s, 59 % at 38.2 s, 59 % at 38.2 s, 59 % at 38.3 s | 5×  | 5 | 5× ended early |
| hysteria2-brutal | **0 of 7** | — | — | 60 % at 38.3 s, 60 % at 38.3 s, 60 % at 38.3 s, 60 % at 38.3 s, 60 % at 38.3 s, 60 % at 38.3 s, 60 % at 38.3 s | 7×  | 3 | 7× ended early |

### Cell 1. Path lost mid-download (20 Mbit/s, 80 ms; 30 MiB; old flows dropped from 8 s) — build: fixed

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: bytes received of the whole, time to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr-t | **10 of 10** | 5.11 / 5.12 (5.11 [5.10, 5.11], n=10) | 18.65 / 18.67 (18.65 [18.64, 18.66], n=10) |  | 10× t→t | 5 |  |

### Cell 2. UDP blocked from the start (20 Mbit/s, 80 ms)

| Row | connected | launch to ready, s | ready to first response byte, ms | launch to first response byte, s | 30 s goodput, Mbit/s | carrier | void | why not |
|---|---|---|---|---|---|---|---|---|
| rome-bbr-auto | 0 of 10 | — | — | — | — |  | 0 | 10× client not ready: panic: runtime error: invalid memory address or nil pointer dereference [signal SIGSEGV: seg… |
| rome-bbr | 0 of 10 | — | — | — | — |  | 0 | 10× client not ready: context canceled  {"err":"timeout: no recent network activity","event":"attach_failed","unix… |
| hysteria2-bbr | 0 of 10 | — | — | — | — |  | 0 | 1× client not ready (tcp:1080): 2026-12-06T09:02:21Z	[34mINFO[0m	client mode 2026-12-06T09:02:26Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:02:33Z	[34mINFO[0m	client mode 2026-12-06T09:02:38Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:02:44Z	[34mINFO[0m	client mode 2026-12-06T09:02:49Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:02:56Z	[34mINFO[0m	client mode 2026-12-06T09:03:01Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:03:08Z	[34mINFO[0m	client mode 2026-12-06T09:03:13Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:03:19Z	[34mINFO[0m	client mode 2026-12-06T09:03:24Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:03:31Z	[34mINFO[0m	client mode 2026-12-06T09:03:36Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:03:42Z	[34mINFO[0m	client mode 2026-12-06T09:03:47Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:03:54Z	[34mINFO[0m	client mode 2026-12-06T09:03:59Z	[31mFATAL[0…; 1× client not ready (tcp:1080): 2026-12-06T09:04:05Z	[34mINFO[0m	client mode 2026-12-06T09:04:10Z	[31mFATAL[0… |

### Cell 2. UDP blocked from the start (20 Mbit/s, 80 ms) — build: fixed

| Row | connected | launch to ready, s | ready to first response byte, ms | launch to first response byte, s | 30 s goodput, Mbit/s | carrier | void | why not |
|---|---|---|---|---|---|---|---|---|
| rome-bbr-auto | 6 of 6 | 1.29 / 1.30 (1.29 [1.28, 1.29], n=6) | 82 / 83 (82 [82, 83], n=6) | 1.37 / 1.38 (1.37 [1.37, 1.38], n=6) | 18.83 / 18.98 (18.83 [18.70, 18.96], n=6) | 6× t→t | 3 |  |

### Cell 3. UDP blocked mid-download (20 Mbit/s, 80 ms; 30 MiB; all UDP dropped from 8 s) — build: fixed

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: bytes received of the whole, time to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr-auto | **10 of 10** | 5.11 / 5.26 (5.14 [5.10, 5.19], n=10) | 18.63 / 18.78 (18.66 [18.61, 18.70], n=10) |  | 10× q→t | 2 |  |

Summaries are p50 / p95 (mean [95 % CI, Student's t], n) over the runs named in the column. A void run (the bridge itself lagged: p99 above 500 µs) is counted in its column, left out of every other, and was repeated with the same seed.

Executed binaries (SHA-256) per build:

- **as checked out** (commit 75fc329cf161f6f85f11d2fed17277c16df11090, d44d32d92d87466f7600b4712abff0795f09e865):
  - cuven-rome-labclient: `95a8893c9d4e085e833ab23b82eeb4048ba86aef26eeef9980a35a5e69f4f122`
  - cuven-rome-relay: `b0e70bea3cdd62c4f86487b30f6597ca6c9ff22e94739a4c5d246d3cea3efdf2`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `c0ea5550e614c7fe94b06140697eca76d0583224bdf88c562b32252a76d1abc9`
- **fixed** (commit 6c6f004a902a8dea0c1e1b6062cec339e09d5271, d44d32d92d87466f7600b4712abff0795f09e865):
  - cuven-rome-labclient: `38fb494c300120e6844ac4c474d9a7903b2e8900be6a264182815cc0611bf134`
  - cuven-rome-relay: `6a58ea2465a386bb1961290aa1f3b8de6df9efd978add31bb8d008275164e006`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`
