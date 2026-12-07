# Rome against Hysteria 2: measuring every row (2026-12-06)

The owner asked for every row of the Rome-against-Hysteria 2 comparison to be measured, not estimated. The lead
(session `session_01KMDJH73qwmh5SZn5ySqiR8`, branch `claude/dazzling-cannon-a8slgc`) runs the download matrix and
merges; five sibling sessions each take one package below. Rome is a new proxy protocol in this repository
(`docs/protocol/ROME-v1.md`, `docs/roadmap/DESIGN20-rome.md`, README section 「Cuven Rome」); its server is in the
relay (`core/cuventransport/rome_*.go`), and its only client so far is the lab client `core/cmd/cuven-rome-labclient`.

**Time.** Push first results within about 45 minutes of starting and finish within about 75. Partial results on time
beat complete results late: push what you have, say what is missing, keep going.

## 1. Setup (about 3 minutes)

```sh
core/internal/fieldlab/romelab/setup.sh /tmp/romelab-bin    # iproute2, Hysteria 2 app/v2.14.0 (SHA-256 checked), Rome relay + lab client + romelab.test
ROMELAB_CELLS=bulk-down CUVEN_FIELDLAB_PATHS='clean 20 Mbit/s 80 ms' CUVEN_FIELDLAB_RUNS=1 CUVEN_FIELDLAB_SECONDS=8 \
  core/internal/fieldlab/romelab/run.sh /tmp/romelab-bin    # smoke: five rows, about 75 s, each near 18.5–19.2 Mbit/s
```

Go: `export GOTOOLCHAIN=go1.26.11`. Build tags of all lab code: `fieldlab advlab` (and `//go:build fieldlab && advlab && linux`).
Run as root. After changing lab code run `setup.sh` again (it rebuilds the binaries), or build your own test binary:
`go test -c -tags 'fieldlab advlab' -o /tmp/romelab-bin/<pkg>.test ./internal/fieldlab/romelab/<pkg>` and pass it to
the same `unshare` wrapper as `run.sh` does.

## 2. How the lab works

- **The path** (`core/internal/fieldlab/speed/bridge.go`, dns): two network namespaces, client and server, each with
  a TUN device; one process moves every packet between them through `advlab/emulate` links (rate, delay, loss, queue,
  policers), one per direction. `Bridge.SetFilter` sees every packet and may drop it; `ArmFirstUp`/`FirstUp` stamp the
  client's first packet; `Health` says whether the bridge itself lagged (a run with p99 lag above 500 µs is void).
- **Rows** implement `speed.Protocol`: `Start(b)` brings the server up in the server namespace and the client in the
  client namespace and returns a `speed.Session` (its SOCKS5 address, the origin's address, `Via`, `RestartClient`).
  - `romelab.Rome` (`romelab/rows.go`) is the Rome row. Fields: `RomeCC` (`""`/`bbrq`, Rome's default, `bbr1` or `newreno`;
    `-rome-quic-cc`; until 2026-12-06 the rows set the relay's `-quic-cc` as `RelayCC`), `ClientBBR`,
    `Turbo`, `Carrier` (`q`, `t`, `auto`), `ZeroRTT` (the restarted client keeps its ticket), `NoResume`, `Padding`,
    `EgressPolicy` (keep Rome's egress policy on), `RelayArgs`, `ClientArgs`, `LogDir`, and `Started func(Files)`, which
    hands a cell the run's relay log, client log, client event log (`events.jsonl`) and process IDs.
  - `romelab.Rows(bin, keep)` names the standard rows: `rome-newreno` (`-rome-quic-cc newreno`), `rome-bbr` (Rome's
    default `bbrq`: BBRv1 ported from Hysteria 2 v2.14.0, with PROBE_RTT at 0.75 of the BDP), `rome-bbr1` (plain
    BBRv1, the same code as Hysteria 2's), `rome-turbo` (极速模式 at the
    path rate, as Brutal states the path rate), `rome-bbr-t` (carrier T), `rome-bbr-0rtt`, `hysteria2-bbr`,
    `hysteria2-brutal` (tlab's configurations, `core/internal/fieldlab/configs/protocols.go`, taken from Hysteria 2's
    documentation: password auth, masquerade proxy to the lab site, Brutal at the path rate).
- **Cells** (`speed/cells.go`): `BulkCell`, `RPMCell`, `PageCell`, `ConnectCells`; each run is a fresh bridge, origin
  and session; seeds are `base + run`, the same for every row. The origin and the driver are roles of the test binary
  (`speed.RunRole()` in `TestMain`); `speed.Run(b, s, Job{...})` runs one driver job in the client namespace.
- **`romelab/tables_test.go`** runs the stock cells from environment variables: `ROMELAB_ROWS` (comma-separated row
  names; default the five throughput rows), `ROMELAB_CELLS` (`bulk-down`, `bulk-up`, `rpm`, `page`, `connect`),
  `CUVEN_FIELDLAB_PATHS` (substring filter on path names), `CUVEN_FIELDLAB_RUNS` (10), `CUVEN_FIELDLAB_SECONDS` (30),
  `ROMELAB_OUT` (Markdown path; `.json` beside it), `FIELDLAB_KEEP` (keep every run's logs under this directory).
  `romelab/report.go` has the helpers (`Header`, `Hashes`, `Recorder`, `KeepPaths`, `SettingsFromEnv`).
- **`run.sh`** wraps the test binary in `unshare --net --mount` with a private `/run/netns`, so several runs can share
  a container without clashing on namespace and device names. Three or four concurrent 20 Mbit/s runs fit four CPUs;
  check the `void` count in the output and rerun cells that have voids.
- **The lab client** (`core/cmd/cuven-rome-labclient`): `-link`, `-server`, `-socks`, `-carrier q|t|auto`,
  `-fallback-after`, `-0rtt` with `-state FILE`, `-resume` (default on), `-ping` (1 s), `-dead-after` (3 s), `-cc
  newreno|bbr`, `-turbo-mbps`, `-padding`, `-udp LOCAL=REMOTE`, `-events FILE`; `SIGUSR1` drops the connection without a
  close. It answers SOCKS5 CONNECT at once and sends the application's first bytes with the flow request.
- **The relay for the lab** is `cuven-wg-relay` built with the `fieldlab` tag (`cuven-rome-relay`): only that build has
  `-rome-lab-allow-private`, which lets flows reach the lab origin in the relay's own namespace. `romelab.Rome` passes
  it unless `EgressPolicy` is set.

Pitfalls the lead already hit:

- The container sets `HTTPS_PROXY` and `NO_PROXY` (covering localhost and 10.x). Tools then skip your SOCKS proxy
  silently: `curl --socks5-hostname … http://127.0.0.1…` went direct. Use `b.Command` / `speed.CleanEnv()` for every
  lab process; with curl also pass `--noproxy ''` and clear `NO_PROXY`/`no_proxy`. `speed.CheckVia` exists for this.
- Source archives of other GitHub repositories are refused by the proxy (403); release assets and
  raw.githubusercontent.com work. Hysteria 2's source at the pinned tag: `https://raw.githubusercontent.com/apernet/hysteria/app/v2.14.0/<path>`.
- Resumption by design: a flow whose unacknowledged downlink exceeds the server's resume buffer (1 MiB) keeps its
  speed and stops being resumable (`410` on the resume). On loopback with a rate-limited reader the lead saw exactly
  that on a second resume. Package C measures where this bites.

## 3. Rules

1. **Your files only.** Add code under `core/internal/fieldlab/romelab/<package>/` (your own Go package; import
   `romelab` for the rows and the report helpers) and results under
   `core/internal/fieldlab/romelab/results/2026-12-06-<name>.md` with the raw `.json` beside it. Do not edit shared
   files (`romelab/*.go`, `setup.sh`, `run.sh`, `speed/**`, `configs/**`) or anything else. If a shared file needs a
   change, or you find a defect in the Rome server or the lab client, make that fix its **own commit** with a test,
   say so in your report, and measure before and after. The lead merges.
2. **Method.** n = 10 per cell unless the package says otherwise; the same path, seeds and origin for both protocols;
   Hysteria 2 configured from its own documentation, as tlab's `configs` do; every failed or void run reported, none
   dropped silently; intervals as the harness prints them (95 %, Student's t). Record the commit and the binaries'
   SHA-256 (`romelab.Header`).
3. **Honesty.** Report what was measured, including every row where Rome loses or a cell that could not be run. The
   lab client is a lab tool, not the product client: label client-side figures so. No claims the data does not
   support; never "undetectable", "anonymous" or "quantum-proof".
4. **Results file.** Start with a five-line summary (what was measured, the headline numbers, what Rome loses), then
   the tables, then method, caveats and the exact commands. English, plain words.
5. **Report.** Commit, push to your branch, then send the lead a message (`send_message` to
   `session_01KMDJH73qwmh5SZn5ySqiR8`): your branch and commit, the summary lines, anything that blocks you. Send a
   short progress message when the first results are pushed and a final one when done.

## 4. Packages

### A. `upload` and `rpm` — uploads and working latency

- Upload goodput (`ROMELAB_CELLS=bulk-up`) on `clean 20 Mbit/s 80 ms`, `1 % loss`, `3 % loss`, `10 % loss`; rows
  `rome-newreno` (client sender NewReno), `rome-bbr` (client sender BBRv1), `hysteria2-bbr`, `hysteria2-brutal`; n = 10,
  30 s. Turbo is the server's sending mode, so it has no upload row: say so.
- RPM under a bulk download (`ROMELAB_CELLS=rpm`), both RPM paths, the five default rows, n = 10.
- If Rome's upload trails (the relay's receive windows start at 64 KiB per stream and grow only on authorized
  connections), find the cause with evidence and say what would close the gap.
- Results: `2026-12-06-upload.md`, `2026-12-06-rpm.md`.

### B. `connect` and `page` — round trips and page load

- `ROMELAB_CELLS=connect` on the three connect paths (20, 80, 200 ms); rows `rome-bbr` (cold: key login),
  `rome-bbr-0rtt` (the restarted client keeps its ticket and logs in in 0-RTT data), `rome-bbr-t` (carrier T),
  `hysteria2-bbr`, and a row you add in your package for Hysteria 2 with the client's `fastOpen: true`. Report cold
  (launch to first response byte), cold on the wire (the client's first packet to the first response byte), and warm (a
  new inner connection on the running tunnel), in ms and as multiples of the path's round trip time.
- Check per run that the 0-RTT row really used 0-RTT (`"used_0rtt": true` in the client's `events.jsonl`; `Rome.Started`
  or `FIELDLAB_KEEP` gives you the file) and report how many did.
- Page load (`ROMELAB_CELLS=page`) on the page paths; the five default rows plus `rome-bbr-t`; n = 10.
- Results: `2026-12-06-connect.md`, `2026-12-06-page.md`.

### C. `continuity` — what survives a lost connection or blocked UDP

Write the cells (your own origin and driver roles, or the stock ones plus `Bridge.SetFilter`):

1. **Path lost mid-download.** A download of a fixed, hash-checked size on clean 20 Mbit/s 80 ms; 8 s in, the bridge
   starts dropping every packet of the UDP and TCP flows that existed until then, both directions, forever; new flows
   pass (a network change: the old path is dead, the server is still reachable). Per run: did the download finish
   byte-exact, the longest stall, the total time against an undisturbed run. Rows: `rome-bbr`, `rome-bbr` with
   `NoResume` (control), `rome-bbr-t`, `hysteria2-bbr`, `hysteria2-brutal`. n = 10.
2. **UDP blocked from the start.** The filter drops all UDP. Rows: Rome with `Carrier: "auto"`, `rome-bbr` (control),
   `hysteria2-bbr`. Time to the first response byte, and 30 s download goodput for rows that connect. n = 10.
3. **UDP blocked mid-download.** As 1, but from 8 s all UDP is dropped. Rome with `Carrier: "auto"` should resume on
   carrier T (a resume across carriers, which no test covers yet). n = 10.
4. **Where resumption stops.** Cell 1 for Rome at 100 Mbit/s 80 ms (the bandwidth-delay product exceeds the 1 MiB
   resume buffer) and at 20 Mbit/s with a driver that reads at 2 Mbit/s. Report the success rate. If it fails as the
   design predicts, propose a remedy, try it in a separate commit, and report before and after.

Results: `2026-12-06-continuity.md`.

### D. `probes` — what a prober and a passive observer see

1. **Active probes.** Against the Rome relay (decoy site, persona on), Hysteria 2 with tlab's masquerade
   configuration, and Hysteria 2 with no masquerade: unauthenticated requests over HTTP/3 and over TCP 443 (TLS,
   HTTP/2 and HTTP/1.1), wrong and malformed credentials (Rome: unknown key, garbage, a valid key on a connection
   without the hybrid group; Hysteria 2: a wrong password on `POST /auth`), compared with the same server's answer to
   an ordinary request. `core/internal/advlab/probe` has a suite; `core/cuventransport/rome_e2e_test.go` shows Rome
   requests built by hand. Say what distinguishes each server from the website it shows.
2. **Parameters visible after a handshake.** QUIC transport parameters and HTTP/3 SETTINGS of the Rome relay and of
   Hysteria 2's server, field by field against the reference web server values in
   `core/cuventransport/testdata/persona/reference.json` (see `persona_probe_test.go` for how they were captured).
3. **First flight and key exchange.** Capture the client's first packets on the bridge for Rome carrier Q, Rome
   carrier T, Hysteria 2, and Hysteria 2 with Salamander obfs: is the server name in the clear
   (`core/internal/quicinitial`, `core/internal/tlshello`), does the fully-encrypted-traffic heuristic fire
   (`core/internal/fieldlab/fet`), and which key exchange group do the official Hysteria 2 client and server negotiate
   (post-quantum or not) against Rome's.
4. **Replay.** Rome: a valid `authorization` value taken from one connection, sent on another, and the client's whole
   0-RTT first flight recorded on the bridge and sent again from the same and from another address (no second session
   may appear, nothing may be forwarded). Hysteria 2: the same `Hysteria-Auth` value on a second connection.

Results: `2026-12-06-probes.md`.

### E. `behaviors` and `cost` — logs, egress, limits, CPU, overhead

In this order; stop where the time ends and say what is left.

1. **Server logs at default settings.** One TCP flow and one UDP flow through each server; then what its log holds:
   the client's address, the user or credential, the destination. Quote the lines (redact secrets).
2. **Default egress.** Rome with `EgressPolicy: true` and Hysteria 2 with its default configuration: through the
   proxy, connect to a listener on the server's loopback, on the server's own address, on a private address of a
   second interface in the server namespace, and on 169.254.169.254 (a dummy interface). Rome's status and
   `Proxy-Status`; whether Hysteria 2 reaches each.
3. **CPU and memory.** Server and client CPU seconds per GB (utime + stime from `/proc/<pid>/stat`) and peak RSS
   (`VmHWM`) for a bulk download on a clean 100 Mbit/s 20 ms path, n = 5: `rome-newreno`, `rome-bbr`, `rome-turbo`,
   `hysteria2-bbr`, `hysteria2-brutal`. Linux lab figures, not a phone's: label them so.
4. **UDP per-packet overhead.** 200 datagrams each of 64, 512 and 1200 bytes through each proxy to a UDP echo in the
   server namespace (Rome: the lab client's `-udp`; Hysteria 2: its SOCKS5 UDP associate); wire bytes per datagram on
   the bridge minus the payload; the largest payload that passes unfragmented.
5. **Idle packets.** Packets on the wire, both directions, in 60 s of idle after connecting: Hysteria 2; Rome with the
   lab client's defaults (`-ping 1s`); Rome with `-ping 10s -dead-after 25s`. The ping interval is the client's choice.
6. **Rome's per-user limits.** `rate=` against measured goodput; time from removing or disabling a user (SIGHUP) to
   the session's end; the session after `sessions=` refused.
7. **Wire overhead of a download.** Wire bytes over payload bytes for a 30 s download, Rome at padding levels 0, 1
   and 2 and Hysteria 2.

Results: `2026-12-06-behaviors.md`, `2026-12-06-cost.md`.

### Lead: download goodput

`ROMELAB_CELLS=bulk-down` on clean, 1 %, 3 % and 10 % loss, the 10 Mbit/s policer and the 1 s FIFO, the five default
rows, n = 10, 30 s: `2026-12-06-download.md`. Then the merge, an adversarial review of every results file, and the
comparison table.
