# Continuity: what survives a lost path or blocked UDP (package C, 2026-12-06)

- **Measured:** a hash-checked download whose path dies 8 s in, UDP blocked from the start, UDP blocked 8 s in, and
  where Rome's flow resumption stops (100 Mbit/s; a slow reader). Emulated 80 ms paths, n = 10 per row.
- **Path lost (20 Mbit/s):** Rome finished the download byte-exact 10 of 10 on carrier Q (longest stall 4.0 s, 17.5 s
  against 13.6 s undisturbed) and, after a relay fix, 10 of 10 on carrier T (5.1 s stall). Hysteria 2 finished 0 of 10
  with BBR and 0 of 10 with Brutal: the download ends 30 s after the cut at 59 to 60 %.
- **UDP blocked:** from the start, Rome with `-carrier auto` connects on carrier T 10 of 10 (1.37 s from launch to the
  first response byte, 18.8 Mbit/s); mid-download it resumes on carrier T 10 of 10 (5.1 s stall). Both only after a
  lab client fix. Rome on Q only and Hysteria 2 connect 0 of 10 and finish 0 of 10.
- **What Rome loses:** as checked out, three of these cells failed 10 of 10 because of defects (below: one in the
  relay, two in the lab client), now fixed with tests. With the 1 MiB resume buffer, resumption fails 10 of 10 at
  100 Mbit/s and 10 of 10 with a slow reader, as the design predicts; a 24 MiB buffer (new flag, default unchanged)
  makes both 10 of 10. In no cell did Hysteria 2 finish a download that Rome did not.
- **Not a product figure:** every client-side number is the lab client's (`-ping 1s -dead-after 3s -fallback-after 1s`).

## Findings

1. **Relay defect, fixed in 4054712 (test `TestRomeResumeDoesNotWaitForADeadConnection`).** `romeSession.resume` sent
   ROME_GOAWAY to the connection it was leaving and closed it before returning. When that connection is a TCP
   connection whose path died, the write blocks, and the session request on the new connection waited behind it: the
   lab client's reattach on carrier T took 61 s, the 30 s grace had passed, and the session was not resumed. Cell 1,
   `rome-bbr-t`: 0 of 10 before, 10 of 10 after.
2. **Lab client defect, fixed in 6c6f004 (tests `TestRaceDial*`).** With `-carrier auto` a failed dial's result was a
   nil pointer inside a non-nil interface, and the client closed it: SIGSEGV whenever carrier T won and carrier Q then
   failed, which is every time UDP is blocked. Cell 2, `rome-bbr-auto`: 0 of 10 connected before, 10 of 10 after;
   cell 3: 0 of 10 before, 10 of 10 after.
3. **Lab client defect, fixed in 52267c7 (test `TestResumeWithASlowReader`).** The client counted downlink bytes only
   after writing them to the local connection. A resume that began while that write was blocked by a slow reader
   named too low an offset, and the reader got those bytes twice. The 1 MiB buffer hid this (the resume was refused
   first); with the 24 MiB buffer 9 of 10 downloads had about 30 KB repeated at the resume point. Cell 4b,
   `rome-bbr`: 1 of 10 byte-exact before, 10 of 10 after. The commit message says "3 runs of 3", the count when it
   was written; the full cell is 9 of 10.
4. **Where resumption stops, as designed.** A flow with more than the resume buffer (1 MiB) unacknowledged stops being
   resumable for good; the resume then gets `410`. At 100 Mbit/s and 80 ms the data in flight alone is about that
   much: 0 of 10 on Q and 0 of 10 on T. With a reader slower than the path the unread bytes wait in the client's
   stream receive window (16 MiB at most in the lab client): 0 of 10 on Q and on T. At 20 Mbit/s with a fast reader
   it holds: 10 of 10.
5. **Remedy tried, d44d32d (tests `TestRomeResumeBufferOption`, `TestRomeResumeBufferFlag`).** A relay flag,
   `-rome-resume-buffer-kb` (64 to 65536, default 1024 as before). With 24576 (24 MiB, above the lab client's 16 MiB
   window): cell 4a 10 of 10 on Q and on T, cell 4b 10 of 10 on Q and on T. The buffer holds only unacknowledged
   bytes, so the cost is memory for flows that far ahead of their client: up to 24 MiB for each stalled flow, with no
   limit per session yet. Proposal for the owner, not done: keep the default, or raise it together with a per-session
   budget, and have the product client keep its stream receive window below the server's buffer (the server
   advertises it in its settings).
6. **One unexplained failure.** In the first batch one `rome-bbr` run of cell 1 (run 2) ended with `410` at 20 Mbit/s.
   That run was void (bridge lag p99 600 µs) and its repeat with the same seed finished, so it is not in the table;
   I did not find the cause. Ten valid runs of ten resumed.
7. **Stall.** Rome's stall is detection plus reattach: the lab client waits 3 s without a PONG (3 to 4 s with 1 s
   pings), then reattaches in 0.16 to 0.17 s on Q and 0.24 to 0.25 s on T; from Q to T (cell 3) 1.24 to 1.25 s,
   of which 1 s is `-fallback-after`. Hysteria 2's download in progress is not carried on; its client reports the end
   to the application 30 s after the cut.

## Tables

In the slow-reader cells (4b) the "longest stall" is what the reader saw; it reads from the local socket's backlog
while the tunnel is down, so it sees none. The binaries' list at the end calls each build's `continuity.test`
"romelab.test", the name `romelab.Hashes` gives the running test binary.

### Cell 1. Path lost mid-download (20 Mbit/s, 80 ms; 30 MiB; old flows dropped from 8 s) — build: as checked out (the lead's commit 75fc329)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **10 of 10** | 4.02 / 4.07 (4.03 [4.01, 4.05], n=10) | 17.52 / 17.56 (17.52 [17.50, 17.54], n=10) |  | 10× q→q | 2 |  |
| rome-bbr-noresume | **0 of 10** | — | — | 60 % received, error after 11.8 to 11.9 s (n=10) | 10× q | 3 | 10× ended early (client: failed: downlink: H3 error (0x0) (local)) |
| rome-bbr-t | **0 of 10** | — | — | 59 % received, error after 72.8 to 72.9 s (n=10) | 10× t→t | 1 | 10× ended early (client: failed: session not resumed) |
| hysteria2-bbr | **0 of 10** | — | — | 59 % received, error after 38.2 to 38.3 s (n=10) | 10×  | 5 | 10× ended early |
| hysteria2-brutal | **0 of 10** | — | — | 60 % received, error after 38.3 s (n=10) | 10×  | 3 | 10× ended early |

### Cell 1. Path lost mid-download (20 Mbit/s, 80 ms; 30 MiB; old flows dropped from 8 s) — build: relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr-t | **10 of 10** | 5.11 / 5.12 (5.11 [5.10, 5.11], n=10) | 18.65 / 18.67 (18.65 [18.64, 18.66], n=10) |  | 10× t→t | 5 |  |

### Cell 1base. The same download, undisturbed — build: as checked out (the lead's commit 75fc329)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **5 of 5** | 0.16 / 0.16 (0.16 [0.16, 0.16], n=5) | 13.64 / 13.65 (13.64 [13.62, 13.66], n=5) |  | 5× q | 0 |  |
| rome-bbr-noresume | **5 of 5** | 0.16 / 0.16 (0.16 [0.16, 0.16], n=5) | 13.62 / 13.64 (13.63 [13.61, 13.65], n=5) |  | 5× q | 7 |  |
| rome-bbr-t | **5 of 5** | 0.24 / 0.24 (0.21 [0.16, 0.27], n=5) | 13.69 / 13.69 (13.68 [13.66, 13.70], n=5) |  | 5× t | 0 |  |
| hysteria2-bbr | **5 of 5** | 0.16 / 0.16 (0.16 [0.16, 0.16], n=5) | 13.68 / 13.71 (13.69 [13.67, 13.71], n=5) |  | 5×  | 2 |  |
| hysteria2-brutal | **5 of 5** | 0.18 / 0.18 (0.18 [0.18, 0.19], n=5) | 13.30 / 13.30 (13.30 [13.30, 13.30], n=5) |  | 5×  | 1 |  |
| rome-bbr-auto | **5 of 5** | 0.16 / 0.19 (0.17 [0.15, 0.19], n=5) | 13.63 / 13.65 (13.63 [13.61, 13.66], n=5) |  | 5× q | 1 |  |

### Cell 2. UDP blocked from the start (20 Mbit/s, 80 ms) — build: as checked out (the lead's commit 75fc329)

| Row | connected | launch to ready, s | ready to first response byte, ms | launch to first response byte, s | 30 s goodput, Mbit/s | carrier | void | why not |
|---|---|---|---|---|---|---|---|---|
| rome-bbr-auto | 0 of 10 | — | — | — | — |  | 0 | 10× client not ready: panic: runtime error: invalid memory address or nil pointer dereference [signal SIGSEGV: seg… |
| rome-bbr | 0 of 10 | — | — | — | — |  | 0 | 10× client not ready: context canceled  {"err":"timeout: no recent network activity","event":"attach_failed",} {"e… |
| hysteria2-bbr | 0 of 10 | — | — | — | — |  | 0 | 10× client not ready (tcp:1080): INFO	client mode FATAL	failed to initialize client	{"error": "connect error: time… |

### Cell 2. UDP blocked from the start (20 Mbit/s, 80 ms) — build: relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)

| Row | connected | launch to ready, s | ready to first response byte, ms | launch to first response byte, s | 30 s goodput, Mbit/s | carrier | void | why not |
|---|---|---|---|---|---|---|---|---|
| rome-bbr-auto | 10 of 10 | 1.29 / 1.30 (1.29 [1.28, 1.30], n=10) | 82 / 83 (82 [82, 83], n=10) | 1.37 / 1.39 (1.37 [1.36, 1.38], n=10) | 18.81 / 18.94 (18.79 [18.70, 18.87], n=10) | 10× t→t | 3 |  |

### Cell 3. UDP blocked mid-download (20 Mbit/s, 80 ms; 30 MiB; all UDP dropped from 8 s) — build: as checked out (the lead's commit 75fc329)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr-auto | **0 of 10** | — | — | 59 to 60 % received, error after 13.0 s (n=10) | 10× q | 0 | 10× ended early |
| rome-bbr | **0 of 10** | — | — | 59 to 60 % received, error after 60.0 to 60.1 s (n=10) | 10× q | 12 | 10× read: i/o timeout |
| hysteria2-bbr | **0 of 10** | — | — | 59 % received, error after 38.1 to 38.3 s (n=10) | 10×  | 4 | 10× ended early |

### Cell 3. UDP blocked mid-download (20 Mbit/s, 80 ms; 30 MiB; all UDP dropped from 8 s) — build: relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr-auto | **10 of 10** | 5.11 / 5.26 (5.14 [5.10, 5.19], n=10) | 18.63 / 18.78 (18.66 [18.61, 18.70], n=10) |  | 10× q→t | 2 |  |

### Cell 4a. Path lost mid-download at 100 Mbit/s, 80 ms (200 MiB; old flows dropped from 8 s) — build: relay of d44d32d (default buffer, 1 MiB), lab client with the slow-reader fix as well (52267c7)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **0 of 10** | — | — | 43 to 44 % received, error after 12.1 s (n=10) | 10× q→q | 4 | 10× ended early (client: failed: resume: HTTP 410) |
| rome-bbr-t | **0 of 10** | — | — | 42 % received, error after 12.2 s (n=10) | 10× t→t | 1 | 10× ended early (client: failed: resume: HTTP 410) |

### Cell 4a. Path lost mid-download at 100 Mbit/s, 80 ms (200 MiB; old flows dropped from 8 s) — build: as final, relay with -rome-resume-buffer-kb 24576

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **10 of 10** | 4.04 / 4.13 (4.06 [4.02, 4.09], n=10) | 22.33 / 22.40 (22.33 [22.30, 22.37], n=10) |  | 10× q→q | 5 |  |
| rome-bbr-t | **10 of 10** | 5.07 / 5.09 (4.88 [4.59, 5.17], n=10) | 23.94 / 24.16 (23.83 [23.57, 24.10], n=10) |  | 10× t→t | 1 |  |

### Cell 4abase. The same download, undisturbed — build: relay of d44d32d (default buffer, 1 MiB), lab client with the slow-reader fix as well (52267c7)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **3 of 3** | 0.16 / 0.16 (0.16 [0.15, 0.17], n=3) | 18.22 / 18.23 (18.22 [18.22, 18.23], n=3) |  | 3× q | 0 |  |
| rome-bbr-t | **3 of 3** | 0.16 / 0.20 (0.17 [0.12, 0.23], n=3) | 18.96 / 18.97 (18.93 [18.74, 19.11], n=3) |  | 3× t | 0 |  |

### Cell 4b. Path lost mid-download with a slow reader (20 Mbit/s, 80 ms; 40 MiB; the driver reads at 2 Mbit/s for 20 s, then freely; old flows dropped from 8 s) — build: relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **0 of 10** | — | — | 14 % received, error after 20.1 s (n=10) | 10× q→q | 1 | 10× ended early (client: failed: resume: HTTP 410) |
| rome-bbr-t | **0 of 10** | — | — | 14 % received, error after 20.1 s (n=10) | 10× t→t | 1 | 10× ended early (client: failed: resume: HTTP 410) |

### Cell 4b. Path lost mid-download with a slow reader (20 Mbit/s, 80 ms; 40 MiB; the driver reads at 2 Mbit/s for 20 s, then freely; old flows dropped from 8 s) — build: as fixed, relay with -rome-resume-buffer-kb 24576 (d44d32d)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **1 of 10** | 0.19 / 0.19 (0.19 [—, —], n=1) | 33.67 / 33.67 (33.67 [—, —], n=1) | 100 % received, error after 33.7 to 34.2 s (n=9) | 10× q→q | 6 | 9× wrong bytes (repeated at the resume point) |

### Cell 4b. Path lost mid-download with a slow reader (20 Mbit/s, 80 ms; 40 MiB; the driver reads at 2 Mbit/s for 20 s, then freely; old flows dropped from 8 s) — build: as final, relay with -rome-resume-buffer-kb 24576

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **10 of 10** | 0.14 / 0.15 (0.14 [0.12, 0.15], n=10) | 33.66 / 34.02 (33.73 [33.61, 33.85], n=10) |  | 10× q→q | 1 |  |
| rome-bbr-t | **10 of 10** | 0.24 / 0.24 (0.22 [0.19, 0.25], n=10) | 32.51 / 32.67 (32.52 [32.45, 32.59], n=10) |  | 10× t→t | 5 |  |

### Cell 4bbase. The same download, undisturbed — build: relay of d44d32d (default buffer, 1 MiB), lab client with the slow-reader fix as well (52267c7)

| Row | finished byte-exact | longest stall, s (finished runs) | total time, s (finished runs) | failed runs: share of the download received, time from the start to the error | carriers (lab client's attaches) | void | errors |
|---|---|---|---|---|---|---|---|
| rome-bbr | **3 of 3** | 0.14 / 0.14 (0.12 [0.04, 0.21], n=3) | 33.58 / 33.70 (33.35 [32.08, 34.63], n=3) |  | 3× q | 5 |  |
| rome-bbr-t | **3 of 3** | 0.17 / 0.20 (0.18 [0.12, 0.24], n=3) | 32.52 / 32.52 (32.49 [32.37, 32.61], n=3) |  | 3× t | 3 |  |

Summaries are p50 / p95 (mean [95 % CI, Student's t], n) over the runs named in the column. A void run (the bridge itself lagged: p99 above 500 µs) is counted in its column, left out of every other, and was repeated with the same seed.

Executed binaries (SHA-256) per build (each run's checkout is in the JSON; the test binary was rebuilt between batches for the orchestration and the report, its origin and driver did not change):

- **as checked out (the lead's commit 75fc329)**:
  - cuven-rome-labclient: `95a8893c9d4e085e833ab23b82eeb4048ba86aef26eeef9980a35a5e69f4f122`
  - cuven-rome-relay: `b0e70bea3cdd62c4f86487b30f6597ca6c9ff22e94739a4c5d246d3cea3efdf2`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`
- **relay with the resume fix (4054712), lab client with the -carrier auto fix (6c6f004)**:
  - cuven-rome-labclient: `38fb494c300120e6844ac4c474d9a7903b2e8900be6a264182815cc0611bf134`
  - cuven-rome-relay: `6a58ea2465a386bb1961290aa1f3b8de6df9efd978add31bb8d008275164e006`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`
- **as fixed, relay with -rome-resume-buffer-kb 24576 (d44d32d)**:
  - cuven-rome-labclient: `38fb494c300120e6844ac4c474d9a7903b2e8900be6a264182815cc0611bf134`
  - cuven-rome-relay: `0ad974cca63040e3754531327608aa11021720cc39e0c0c67bc57786f31911f1`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`
- **relay of d44d32d (default buffer, 1 MiB), lab client with the slow-reader fix as well (52267c7)**:
  - cuven-rome-labclient: `8e7f48ee176ebec665444b5bb4f84a7b3c85d1e8db6f4a862039725e59a0df40`
  - cuven-rome-relay: `0ad974cca63040e3754531327608aa11021720cc39e0c0c67bc57786f31911f1`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`
- **as final, relay with -rome-resume-buffer-kb 24576**:
  - cuven-rome-labclient: `8e7f48ee176ebec665444b5bb4f84a7b3c85d1e8db6f4a862039725e59a0df40`
  - cuven-rome-relay: `0ad974cca63040e3754531327608aa11021720cc39e0c0c67bc57786f31911f1`
  - hysteria: `fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2`
  - romelab.test (origin and driver roles): `d4abee366d5b8178244e7899a3a4de70cae232b132bea8f3b9e04c88c076f2a6`

## Method

- **Lab.** `speed.Bridge` between two network namespaces, the paths `clean 20 Mbit/s 80 ms` and `clean 100 Mbit/s 80 ms`
  of `speed.BulkPaths`. Each run is a fresh bridge, origins and session; seeds are the cell's base plus the run index, the
  same for every row. Rows are `romelab.Rows` plus two of this package: `rome-bbr-noresume` (`-resume=false`) and
  `rome-bbr-auto` (`-carrier auto`). Hysteria 2 is tlab's configuration, unchanged.
- **Download.** This package's own origin and driver (roles of `continuity.test`). The origin answers `GET n seed` with
  n bytes of a ChaCha8 stream from the seed, sending with CUBIC. The driver connects through the row's SOCKS5 proxy and
  compares every byte with the same stream as it arrives. "Finished byte-exact" means all n bytes arrived, each equal,
  followed by the origin's end. The longest stall is the longest time without a byte arriving, from the request to the
  end or the error. 30 MiB at 20 Mbit/s (about 13.5 s undisturbed), 200 MiB at 100 Mbit/s, 40 MiB for the slow reader.
- **The cut.** A bridge filter (`Bridge.SetFilter`) notes every UDP and TCP flow by protocol and ports. 8.0 s after the
  driver is launched (7.98 to 8.00 s after its start in every run) it starts dropping, in both directions, without a reset and
  until the end of the run, either every packet of the flows seen until then (cells 1 and 4: new flows pass, as after
  a network change) or every UDP packet (cell 3). In cell 2 all UDP is dropped before anything starts.
- **Cell 2** uses the stock driver once the row is up: the client is restarted, then a `connect` job (first response
  byte) and a `down` job (5 s warm-up, 30 s window). "Launch to first response byte" is the restart's launch-to-ready
  time plus the connect job's time. A row counts as not connected when its client is not ready within the row's wait
  (the rows gave up 11.2 to 11.5 s after their start; Hysteria 2's client had exited by then with "connect error").
- **Slow reader (cell 4b).** The driver reads at 2 Mbit/s for the first 20 s and then as fast as it can, so that a
  run fits in 35 s; the cut at 8 s falls well inside the slow part. Decision made without the owner: a reader that is
  slow for the whole 40 MiB would take 160 s a run.
- **Void runs.** A run in which the bridge itself lagged (`Health.Void`: delivery lag p99 above 500 µs, or more than
  0.1 % of packets over 5 ms late) is void. Void runs are counted in the tables' void column, left out of every other
  column, and repeated with the same seed (automatically, up to three times, from the second test binary on; by hand
  for the first batch). There were many: the container has 4 CPUs and ran 3 to 6 cells at once, at times beside a Go
  build. No void run contradicts its row's valid runs, with one exception noted under Findings.
- **n.** 10 per row in cells 1 to 4. The undisturbed baselines have n = 5 (cell 1) and n = 3 (cell 4), a decision
  made for time; their spread is under 0.1 s.
- **Builds.** "As checked out" is the lead's commit 75fc329. The fixes below changed the Rome relay and the lab client,
  so later rows ran on later builds; each table names its build and the SHA-256 of what ran is at the end. Rows that
  the fixes cannot affect (Hysteria 2, and Rome rows that already worked) were not repeated on the later builds.
  The lab client is a lab tool, not the product client: every client-side figure here (stall, time to reattach, time
  to first byte) is the lab client's, with its defaults `-ping 1s -dead-after 3s -fallback-after 1s`.

## Caveats

- One machine, one emulated path per cell, a single flow. A real network change also changes the client's address;
  here the address stays and only the old flows die.
- Rome's stall is mostly the lab client's choice: it declares the connection dead 3 s after the last PONG, with pings
  every second, so detection takes 3 to 4 s; the reattach itself took 0.16 to 0.17 s on Q and 0.24 to 0.25 s on T (2 and 3 round
  trips at 80 ms), and 1.24 to 1.25 s from Q to T in cell 3 (the 1 s fallback delay first). A client that learns of a network change from the system could skip the wait. Not measured.
- Hysteria 2's 30 s matches a 30 s idle timeout; I did not read its source to confirm which timer it is. Whether its
  client serves *new* connections after the path changes was not measured: only the fate of the download in progress.
- The larger resume buffer was tried at one size, 24 MiB (above the lab client's 16 MiB stream receive window). The
  smallest sufficient size was not searched for, and relay memory under many stalled flows was not measured.
- Cell 4b with the default buffer ran on the build before the slow-reader fix; that fix cannot change a resume the
  server refuses.

## Commands

```sh
core/internal/fieldlab/romelab/setup.sh /tmp/romelab-bin
cd core && go test -c -tags 'fieldlab advlab' -o /tmp/romelab-bin/continuity.test ./internal/fieldlab/romelab/continuity
cd internal/fieldlab/romelab/continuity
# one job per cell and row group, at most three at a time; one JSON line per run
CONT_CELLS=1 CONT_ROWS=rome-bbr CONT_RUNS=10 CONT_OUT=/tmp/cont/c1-rome-bbr.jsonl ./run.sh /tmp/romelab-bin
CONT_CELLS=1base CONT_RUNS=5 CONT_OUT=/tmp/cont/c1base.jsonl ./run.sh /tmp/romelab-bin
CONT_CELLS=2 CONT_OUT=/tmp/cont/c2.jsonl ./run.sh /tmp/romelab-bin
CONT_CELLS=3 CONT_OUT=/tmp/cont/c3.jsonl ./run.sh /tmp/romelab-bin
# a later build: a bin directory with that build's relay and lab client, and a name for it
CONT_VARIANT=final CONT_CELLS=4a,4b CONT_OUT=/tmp/cont/c4.jsonl ./run.sh /tmp/romelab-fix2
CONT_VARIANT=final+buffer CONT_RELAY_ARGS='-rome-resume-buffer-kb 24576' CONT_CELLS=4a,4b CONT_OUT=/tmp/cont/c4buf.jsonl ./run.sh /tmp/romelab-fix2
# repeat void runs (zero-based run indices), then the tables
CONT_CELLS=1 CONT_ROWS=hysteria2-bbr CONT_RUN_LIST=0,1,2,6,7 CONT_OUT=/tmp/cont/c1r-hy.jsonl ./run.sh /tmp/romelab-bin
CONT_IN='/tmp/cont/*.jsonl' CONT_REPORT=../results/2026-12-06-continuity.md ./run.sh /tmp/romelab-bin -test.run '^TestReport$'
```
