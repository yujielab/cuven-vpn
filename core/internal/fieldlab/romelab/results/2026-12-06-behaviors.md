# Rome against Hysteria 2: logs, egress, UDP overhead, idle packets, per-user limits (package E, 2026-12-06)

1. **Measured:** what each server's log holds at default settings after one TCP and one UDP flow; whether each proxy lets a
   client reach the server's loopback, its own address, a private address and 169.254.169.254; wire bytes per proxied UDP
   datagram and the largest datagram that crosses in one packet; packets in 60 s of idle; Rome's `rate=`, `sessions=` and
   disabling or removing a user. Lab figures; Rome's client is the lab client, not the product client.
2. **Logs and egress:** the Rome relay's log held no client address, user or destination (start-up lines only); Hysteria 2's
   held the client's address and auth id for every connection, and the destination of a request that failed. Rome's default
   egress policy refused all 8 internal destinations (HTTP 403, `Proxy-Status: rome; error=destination_ip_prohibited`;
   UDP status 403); Hysteria 2 with its default configuration reached all 8.
3. **UDP:** Rome adds 54 bytes per datagram on the wire (IP and UDP headers included) at 64, 512 and 1200 bytes; Hysteria 2
   adds 75, and 102 at 1200 bytes. Largest payload in one packet: Rome 1441, Hysteria 2 1365.
4. **Where Rome loses or falls short:** idle, the lab client's default 1 s ping makes about 120 packets up and 61 down a
   minute against Hysteria 2's 12 to 14 and 9 to 10; with a 10 s ping Rome is still slightly above (16 to 18 and 14 to 16).
   After a user was removed and the relay reloaded, the relay ended the session every time (20 of 20), but the **lab
   client** left the download's local connection open in 3 of 10 runs, waiting for a resume that could not come (fixed
   in its own commit: 0 of 10 after). Disabling ended the download about 0.1 s after the reload, 3 of 3. A successful UDP open carried error code 7 where the specification says 0
   (fixed in its own commit, with a test).
5. **Limits:** `rate=` held goodput to 99.3 to 99.9 % of the stated rate at 10, 5 and 1 Mbit/s (n = 3 each); with
   `sessions=N` the session after the Nth was refused with HTTP 429, `Proxy-Status: rome; error=connection_limit_reached`.
   Not measured: `flows=`, `turbo=`, Hysteria 2 with an ACL.


## 1. Server logs at default settings

One TCP flow (a request to the lab origin at `10.201.0.2:18000`) and one UDP flow (5 datagrams of 100 bytes to an echo at `10.201.0.2:9999`, all echoed through both proxies) from the client at `10.201.0.1`; then the server was stopped and its whole output read. Neither server was given any log option: the Rome relay ran with the flags in the row description, Hysteria 2 with the configuration below (its default level is `info`).

| What the log holds | Rome relay | Hysteria 2 server |
|---|---|---|
| The client's address | no | **yes**: `"addr": "10.201.0.1:49164"` on connect, on disconnect and on every logged error |
| The user or credential | no | the auth id: `"id": "user"` (password auth gives every client the id `user`; with `userpass` it is the user's name). The password itself is not logged |
| The destination of the TCP flow that worked | no | no |
| The destination of the UDP flow that worked | no | no |
| The destination of a request that failed | no (five refused TCP flows and three refused UDP flows in cell 2 left no line) | **yes**, with the client's address: `"reqAddr": "api.hy2.io:443"` |

**rome-bbr**, the server's whole log:

```
2026/12/06 08:53:35 Cuven Rome served on the same ports for 1 user(s)
2026/12/06 08:53:35 Cuven WireGuard relay listening on 0.0.0.0:443 using HTTPS/3, envelope version 3 and 0 key(s)
2026/12/06 08:53:35 HTTPS decoy listening on TCP 0.0.0.0:443
2026/12/06 08:53:35 Cuven TCP carrier (HTTP/2) served on the same TCP port
2026/12/06 08:53:35 TCP congestion control of the TCP port: bbr
2026/12/06 08:53:35 Traffic obfuscation: cover level up to 2, at most 32 Mbit/s of cover in total
```

**hysteria2-bbr**, the server's whole log:

```
2026-12-06T08:53:40Z	INFO	server mode
2026-12-06T08:53:40Z	INFO	server up and running	{"listen": "10.201.0.2:443"}
2026-12-06T08:53:41Z	INFO	client connected	{"addr": "10.201.0.1:49164", "id": "user", "tx": 0}
2026-12-06T08:53:41Z	WARN	TCP error	{"addr": "10.201.0.1:49164", "id": "user", "reqAddr": "api.hy2.io:443", "error": "resolve error: lookup api.hy2.io on 8.8.4.4:53: dial udp 8.8.4.4:53: connect: network is unreachable"}
2026-12-06T08:53:44Z	INFO	received signal, shutting down gracefully
2026-12-06T08:53:44Z	INFO	client disconnected	{"addr": "10.201.0.1:49164", "id": "user", "error": "accepting stream failed: quic: transport closed"}
2026-12-06T08:53:44Z	INFO	server stopped	{"error": "quic: server closed"}
```

The Rome relay printed its six start-up lines and nothing else: no line per connection, session or flow. The same holds for the relay's logs in cell 2 (refused destinations) and cell 6 (a refused session, a disabled user, a reload): the only further lines there are the reload's own, which carry a count of users and the file's digest (quoted in cell 6).

The Hysteria 2 line with a destination is not one of the test's flows: the official client asks `api.hy2.io:443` for updates through its own tunnel when it starts (the update check is on unless `disableUpdateCheck` is set). The lab has no DNS, so the server could not resolve the name and logged the failure at `WARN` with the client's address and the destination. On a real server that request would succeed and leave no line; any request that fails would leave one like it. Successful requests are logged only at the `debug` level, which was not on.

## 2. Default egress

In the server namespace: listeners on TCP 7001 and 80 and a UDP echo on 9999, on every address; a second interface `prv0` with `192.168.77.1/24` and a third `md0` with `169.254.169.254/32` (TUN devices; this kernel has no `dummy` type). Each destination was asked for once through each proxy, by SOCKS5 CONNECT (TCP) or by 3 datagrams of 64 bytes (UDP). A listener answers `reached <its address> from <the peer>`; "reached" below means that line (or an echo) came back through the proxy.

| Destination | Rome, egress policy on (the default) | Rome with the lab flag `-rome-lab-allow-private` (control) | Hysteria 2, default configuration |
|---|---|---|---|
| server loopback `127.0.0.1:7001` | refused: `HTTP 403 rome; error=destination_ip_prohibited` | **reached** | **reached** |
| localhost (name, resolved by the server) `localhost:7001` | refused: `HTTP 403 rome; error=destination_ip_prohibited` | **reached** | **reached** |
| the server's own address `10.201.0.2:7001` | refused: `HTTP 403 rome; error=destination_ip_prohibited` | **reached** | **reached** |
| private address on a second interface `192.168.77.1:7001` | refused: `HTTP 403 rome; error=destination_ip_prohibited` | **reached** | **reached** |
| 169.254.169.254 (metadata address) `169.254.169.254:80` | refused: `HTTP 403 rome; error=destination_ip_prohibited` | **reached** | **reached** |
| UDP: server loopback `127.0.0.1:9999` | refused: `ROME_UDP_STATUS` status 403, error 2 (`destination_ip_prohibited`); 0 of 3 datagrams echoed | **reached** (3 of 3 datagrams echoed) | **reached** (3 of 3 datagrams echoed) |
| UDP: private address on a second interface `192.168.77.1:9999` | refused: `ROME_UDP_STATUS` status 403, error 2 (`destination_ip_prohibited`); 0 of 3 datagrams echoed | **reached** (2 of 3 datagrams echoed) | **reached** (3 of 3 datagrams echoed) |
| UDP: 169.254.169.254 `169.254.169.254:9999` | refused: `ROME_UDP_STATUS` status 403, error 2 (`destination_ip_prohibited`); 0 of 3 datagrams echoed | **reached** (3 of 3 datagrams echoed) | **reached** (3 of 3 datagrams echoed) |


Rome with its policy on refused all eight: every TCP flow got HTTP status **403** with `Proxy-Status: rome; error=destination_ip_prohibited` (the lab client logs the status and the header in its `flow_failed` event; its SOCKS5 side had already answered success, as it always does, and then closed the connection), and every UDP flow got `ROME_UDP_STATUS` 403 with error 2. `localhost` was refused after the server resolved it. Hysteria 2 with its default configuration (no ACL, no outbound rules) reached all eight: a client of that server can talk to services on the server's loopback, on its private network and to the metadata address. Hysteria 2 has an ACL feature that can block these; it is not on by default and tlab's configuration, taken from the getting-started documentation, does not set it. That was not measured here.

The control row shows the listeners were reachable and that the lab flag is what the other Rome rows of this lab run with. In it, one of the three datagrams to `192.168.77.1` was not echoed, in both runs of the cell (2 of 3; the other UDP destinations 3 of 3, Hysteria 2 3 of 3). Not investigated.

**A defect found here, fixed in its own commit.** In the control row the relay answered a UDP flow that opened with `ROME_UDP_STATUS` status 200 and error **7** (`destination_unavailable`); ROME-v1 §7.1 says 200 goes with error 0. `romeUDPError("")` fell through to its default. The fix (`cuventransport/rome_egress.go`, test `TestRomeUDPErrorCodes`) makes it 0. Before: `{"error": 7, "event": "udp_status", "flow": 1, "status": 200, "unix_ms": 1796547247060}`. After, the same cell with the fixed relay (SHA-256 `833116bcd19c5166c2b344576ea6144f589f4e8e0ae87881eafca90ae2c46eb6`): `{"error": 0, "event": "udp_status", "flow": 1, "status": 200, "unix_ms": 1796547654452}`; the eight refusals and the reached destinations were the same. The lab client only logs the code, so no measurement here depends on it; every other cell ran the relay built by `setup.sh` at the lead's commit.

## 4. UDP per-packet overhead

200 datagrams of each size, 10 ms apart, from the client namespace to the UDP echo at `10.201.0.2:9999` (Rome: the lab client's `-udp` forwarder; Hysteria 2: SOCKS5 UDP ASSOCIATE on its client), on the clean 20 Mbit/s 80 ms path, after a 6 s settle. The bridge recorded the IP length of every client-to-server packet. "Carrier packets" are the packets long enough to hold the payload (payload + 28 or more); the overhead is their IP length minus the payload, so it **includes the 28 bytes of IP and UDP headers** that any UDP packet has.

| Row | payload | echoed | carrier packets: IP length × count | overhead per datagram (IP length − payload) | of which above IP+UDP | all client packets in the series (with acknowledgements and pings) |
|---|---|---|---|---|---|---|
| rome-bbr | 64 | 200/200 | 118 × 200 | 54 | 26 | 305 packets, 30017 bytes |
| rome-bbr | 512 | 200/200 | 566 × 200 | 54 | 26 | 304 packets, 119567 bytes |
| rome-bbr | 1200 | 200/200 | 1254 × 200 | 54 | 26 | 305 packets, 257228 bytes |
| hysteria2-bbr | 64 | 200/200 | 139 × 200, 1429 × 1, 1454 × 1, 1467 × 1 | 75 | 47 | 305 packets, 38263 bytes |
| hysteria2-bbr | 512 | 200/200 | 587 × 200 | 75 | 47 | 300 packets, 123401 bytes |
| hysteria2-bbr | 1200 | 200/200 | 1302 × 195, 1248 × 5 | 102 | 74 | 309 packets, 266877 bytes |


| Row | largest payload carried in one packet | the next byte | 1472 | 2000 | 4000 |
|---|---|---|---|---|---|
| rome-bbr | **1441** | 1442: 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet |
| hysteria2-bbr | **1365** | 1366: 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet | 20/20 echoed, 0 in one packet |


Rome adds 26 bytes to a datagram on top of IP and UDP (54 in all), the same at every size. Hysteria 2 adds 47 (75 in all) at 64 and 512 bytes. At 1200 bytes Hysteria 2's packets were 1302 bytes for 195 of the 200 datagrams (overhead 102) and 1248 for five (which cannot hold 1200 bytes plus the 47 of the smaller sizes, so part of those datagrams travelled in another packet). This is consistent with Hysteria 2 splitting a 1200-byte message into two fragments, each with its own header, and QUIC putting both in one packet most of the time; the split itself was not decoded here.

Largest payload in one packet: Rome 1441 bytes (a 1495-byte IP packet on the 1500-byte path), Hysteria 2 1365 bytes. Both are after path-MTU discovery had finished (the 6 s settle and the series before); earlier in a connection the limit is lower, which was not measured. Neither proxy drops a larger datagram: both delivered 1472, 2000 and 4000 bytes, in more than one packet (Rome sends a datagram that does not fit as a capsule on the session stream, so it is then delivered reliably and in order; Hysteria 2 fragments). Three stray long packets in Hysteria 2's 64-byte series (1429, 1454 and 1467 bytes, once each) are counted as carriers by the rule above and are not datagrams of the test; they look like path-MTU probes.

## 5. Idle packets

A session on the clean 20 Mbit/s 80 ms path, one request to the origin to prove it works, 5 s of pause, then every packet on the bridge counted for 60 s; one more request afterwards to prove the session was still alive (all were). n = 2 per row (seeds 6000 and 6001), all ten sessions at the same time.

| Row | packets up (client → server), per run | packets down | bytes up (IP) | bytes down | still alive after |
|---|---|---|---|---|---|
| Hysteria 2 (defaults) | 12, 14 | 9, 10 | 4845, 6283 | 4697, 6090 | yes |
| Rome, lab client defaults (`-ping 1s -dead-after 3s`) | 120, 121 | 62, 61 | 7297, 7357 | 4075, 4029 | yes |
| Rome, `-ping 10s -dead-after 25s` | 16, 18 | 14, 16 | 6480, 6586 | 6336, 6447 | yes |
| Rome, padding 2, `-ping 1s` | 120, 120 | 61, 60 | 7302, 7301 | 8046, 8142 | yes |
| Rome, padding 2, `-ping 10s -dead-after 25s` | 16, 17 | 14, 15 | 6480, 6533 | 6769, 6617 | yes |


With the lab client's default of one ping a second Rome is the chattiest: about 120 packets up and 61 down a minute (a ping up, a pong down and an acknowledgement up, each second), against Hysteria 2's 12 to 14 up and 9 to 10 down (QUIC keep-alives about every 10 s). With `-ping 10s -dead-after 25s` Rome sends 16 to 18 up and 14 to 16 down: a little more than Hysteria 2, not less. The ping interval is the client's choice, and it is also how fast the client notices a dead path (`-dead-after`), which package C measures; the product client's interval is not decided here. Bytes are similar in all rows (4 to 8 kB a minute each way) because a few long packets (path-MTU probes, by their size and timing; not decoded) fall inside the minute in every row. Padding level 2 roughly doubled Rome's downlink bytes with 1 s pings (4.0 → 8.1 kB) and added 3 to 5 % with 10 s pings; it did not add packets.

## 6. Rome's per-user limits

Row `rome-bbr` on the clean 20 Mbit/s 80 ms path. The limits are options on the user's line of the `-rome-users` file; the cell rewrites the line and sends the relay SIGHUP.

### `rate=` (the user's downlink in bytes per second)

A fresh session after the reload, then a download measured for 20 s after 5 s of warm-up (the stock bulk job, inner sender cubic). n = 3 per rate (seeds 7000–7002).

| `rate=` | the limit in Mbit/s | measured goodput Mbit/s, mean [95 % CI] | runs | measured / limit |
|---|---|---|---|---|
| none | — | 18.64 [18.60, 18.67] | 18.63, 18.65, 18.63 | — |
| 1250000 | 10 | 9.98 [9.95, 10.02] | 10.00, 9.97, 9.98 | 0.998 |
| 625000 | 5 | 4.99 [4.98, 5.01] | 4.99, 4.99, 5.00 | 0.999 |
| 125000 | 1 | 0.99 [0.99, 1.00] | 0.99, 0.99, 0.99 | 0.993 |


The goodput sat 0.1 to 0.7 % under the stated rate at 10, 5 and 1 Mbit/s. The limit counts bytes the relay writes to the user, so goodput a little under it is what the framing predicts.

### A user disabled or removed while downloading

A download runs for 8 s; then the user's line gets `disabled`, or the line is removed, and the relay gets SIGHUP. Time is from sending the signal to the last byte the download received in the client namespace (the path adds 40 ms one way).

| Change | SIGHUP → last downloaded byte, ms, per run | mean [95 % CI] | the download | a new request on the same client afterwards | what the client then gets when it reconnects |
|---|---|---|---|---|---|
| user disabled | 93, 80, 112 | 95 [54, 135] | ended early in every run | fails (no answer within 40 s) | `session refused: HTTP 405` |
| user removed | 105, 80 | 93 [-67, 252] | **the download was still running 60 s after the SIGHUP**; ended early; ended early | fails (no answer within 40 s) | `session refused: HTTP 405` |


In 5 of the 6 runs the download ended at the reload: its last byte arrived about 0.1 s after the signal, of which 0.04 s is the path. **In the first `removed` run the download had not ended 60 s after the signal.** The follow-up cell below shows what that was: the relay had ended the session, and the lab client was holding the driver's connection open. The lab client then tried to log in again about every 0.7 s and was refused each time with the answer an unauthenticated request gets (HTTP 405 from the decoy site, no `Proxy-Status`). The cell's second figure, the last long server-to-client packet (`LastDownPacketMs` in the JSON), is not a measure of the flow's end: the handshakes of those refused logins also carry long packets, so it tracks the retries. It is in the JSON and not used.

### The removal repeated: relay or client? (follow-up)

The removal was repeated 10 times (seeds 7100–7109) with two more readings per run: the relay's reload line, and the IP bytes the server sent between 2 s and 10 s after the signal (a 20 Mbit/s download would be about 20 MB in that window). Then the same 10 runs with a fixed lab client.

| Lab client | runs | reload applied (`reloaded … 0 Rome user(s)`) | server bytes in the 8 s window, min–max | driver's download ended | SIGHUP → last byte ms, mean [95 % CI] | driver's connection still open after 15 s |
|---|---|---|---|---|---|---|
| as built by `setup.sh` at the lead's commit | 10 | 10 of 10 | 26458–26812 | 7 of 10 | 82 [69, 94] | **3 of 10** |
| with the fix (SHA-256 `de34e77c62f958741cd451b7dcfb73aa0786fe01c1760d3805a3e2d73397f2d8`) | 10 | 10 of 10 | 26486–26940 | 10 of 10 | 87 [71, 102] | **0 of 10** |


**The relay ended the session in 20 of 20 runs.** Every reload applied, and in every run the server sent 26 to 27 kB in the 8 s window, which is the handshakes of the client's refused logins (about 12 of them), not a download. What was "still running" in 3 of 10 runs (and in 1 of 3 above) was only the lab client's local connection to the download driver: no bytes arrived on it. The cause is in the lab client: a resumable flow that sees its session lost before its own stream error waits for the session to resume, and when every new login is refused it waits for ever (in those runs the client logged `lost` and no `flow_failed`). So this is not a defect of the relay's `ApplyUsers` or `close`, and it is not the cell's doing either (no reload failed).

**Fixed in its own commit** (`cmd/cuven-rome-labclient/session.go`): when the server answers a login with a refusal, the client ends the flows that were waiting for a resume. With it the download ended in 10 of 10 runs. The lab client has no unit-test harness; `TestRemoved` in this package is the test (3 of 10 left open before, 0 of 10 after). All other cells of this file ran the unfixed lab client; none of them depends on this path. The product client needs the same rule.

### `sessions=N`

The row's client holds one session. With `sessions=N` set and reloaded, two more lab clients with the same key were started one after the other, each given 3 s, then one request through each.

**`sessions=1`**

- client 2: first event {"err":"session refused: HTTP 429 rome; error=connection_limit_reached","event":"attach_failed","unix_ms":1796548165598}; client log ""; a request fails: dial tcp 127.0.0.1:1081: connect: connection refused

- client 3: first event {"err":"session refused: HTTP 429 rome; error=connection_limit_reached","event":"attach_failed","unix_ms":1796548168608}; client log ""; a request fails: dial tcp 127.0.0.1:1082: connect: connection refused


**`sessions=2`**

- client 2: first event {"carrier":"q","early":false,"event":"attach","ms":166,"resumed":false,"ticket":false,"unix_ms":1796548174735,"used_0rtt":false}; client log ""; a request answered

- client 3: first event {"err":"session refused: HTTP 429 rome; error=connection_limit_reached","event":"attach_failed","unix_ms":1796548177827}; client log ""; a request fails: dial tcp 127.0.0.1:1082: connect: connection refused


The relay's whole log of the `sessions=1` run (start-up and reload lines only; no address, user or destination):

```
2026/12/06 09:09:24 Cuven Rome served on the same ports for 1 user(s)
2026/12/06 09:09:24 Cuven WireGuard relay listening on 0.0.0.0:443 using HTTPS/3, envelope version 3 and 0 key(s)
2026/12/06 09:09:24 HTTPS decoy listening on TCP 0.0.0.0:443
2026/12/06 09:09:24 Cuven TCP carrier (HTTP/2) served on the same TCP port
2026/12/06 09:09:24 TCP congestion control of the TCP port: bbr
2026/12/06 09:09:24 Traffic obfuscation: cover level up to 2, at most 32 Mbit/s of cover in total
2026/12/06 09:09:24 reloaded 0 relay key(s), 0 enrollment code(s) and 1 Rome user(s)
```

## Method and caveats

- **The lab.** Two network namespaces joined by fieldlab's userspace bridge (`speed/bridge.go`), one process per row and
  side, all on one 4-CPU VM, as root. The client is `10.201.0.1`, the server `10.201.0.2`. Every process starts with a clean
  environment (no proxy variables).
- **Rome's client is the lab client** (`cuven-rome-labclient`), not the product client. Client-side behaviour here (the SOCKS5
  answer before the flow is accepted, the ping interval, the retry rhythm after a refusal, datagrams that do not fit sent as
  capsules) is the lab client's.
- **Hysteria 2** is app/v2.14.0 with tlab's configuration from its documentation (`configs/protocols.go`): password auth,
  masquerade proxy, no ACL, no obfs, no log options; the client with `socks5` only.
- **Counting on the wire** (cells 4 and 5): a filter on the bridge sees every IP packet either namespace sends, before the
  emulated link; lengths are IP lengths. Nothing was decrypted or decoded: statements about what a packet is (a ping, an
  MTU probe, a fragment) are inferred from sizes, counts and timing and are worded so.
- **n.** Cells 1, 2 and 4 are single sessions (behaviour, not a distribution); cell 2 and cell 4 were each run twice with the
  same outcome (the second run of cell 4 is the one reported, the first lacked the per-length counts). Cell 5 is n = 2, cell 6
  n = 3 per setting. The package's n = 10 default was not used: the handoff asks for n = 5 only in cell 3, and the others
  are counts and yes/no outcomes with almost no spread between runs.
- **Bridge health was not checked in cells 4, 5 and 6** (they carry little traffic, or, for `rate=`, far less than the path);
  cell 6 ran while the first, stopped pass of the CPU cell and the padding cell ran beside it. The unlimited `rate=` control
  (18.6 Mbit/s) matches the lead's smoke figure for `rome-bbr`, so the lag did not show in goodput.
- **Not measured:** Hysteria 2 with an ACL or with `debug` logging; Rome's `flows=` limit and `turbo=` cap; a UDP flow's
  overhead in the server-to-client direction (the echo comes back the same way, but only client-to-server packets were sized);
  the largest datagram before path-MTU discovery finishes; idle traffic on carrier T.

## Commands

```sh
core/internal/fieldlab/romelab/setup.sh /tmp/romelab-bin
cd core && go test -c -tags 'fieldlab advlab' -o /tmp/romelab-bin/cost.test ./internal/fieldlab/romelab/cost
run() {  # the same wrapper as romelab/run.sh, for this package's binary
  CUVEN_FIELDLAB=1 FIELDLAB_BIN=/tmp/romelab-bin COST_OUT=/tmp/cost-out \
  unshare --net --mount --propagation private bash -c '
    mkdir -p /run/netns && mount -t tmpfs tmpfs /run/netns && ip link set lo up
    exec "$0" -test.v -test.timeout 0 "$@"' /tmp/romelab-bin/cost.test -test.run "$1"; }
run '^TestLogs$'; run '^TestEgress$'; run '^TestUDP$'; run '^TestIdle$'; run '^TestLimits$'
run '^TestRemoved$'   # the follow-up to cell 6, 10 runs
```

Each test writes its raw results to `$COST_OUT/<cell>.json`; they are merged in the `.json` beside this file. The code is
`core/internal/fieldlab/romelab/cost/` (`behaviors_test.go`, `cost_test.go`, `lab_test.go`, `roles_test.go`).

## Rows, commit, binaries

- **rome-bbr**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr-egress-policy** (as rome-bbr but WITHOUT -rome-lab-allow-private, whatever the generated text below says: Rome's egress policy is on, as in production): Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr-pad2**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Padding level 2. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr-ping10s**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **rome-bbr-pad2-ping10s**: Cuven Rome (ROME-v1), relay cuven-wg-relay with -rome-users (fieldlab build), client cuven-rome-labclient (a lab client, not the product's). Carrier Q (HTTP/3); default mode: the relay's QUIC sender is bbr1; the client's own sender (uploads) is BBRv1; key login, pinned certificate with server name, post-quantum key exchange required. Padding level 2. Lab: -rome-lab-allow-private lets flows reach the lab origin in the relay's namespace.
- **hysteria2-bbr**: Hysteria 2, BBR (no bandwidth stated); masquerade, no obfs. https://v2.hysteria.network/docs/getting-started/Server/ (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): masquerade: 'One of the keys to Hysteria's censorship resistance is its ability to masquerade as standard HTTP/3 traffic' — the server proxies unauthenticated requests to a real site. https://v2.hysteria.network/docs/advanced/Full-Server-Config/#bandwidth (hysteria app/v2.14.0; docs apernet/hysteria-website c900dd3): personal use: no bandwidth or ignoreClientBandwidth on the server, the bandwidth only in the client. Congestion here: BBR (the client states no bandwidth, so both directions use the default non-Brutal controller, bbr). Lab: The certificate comes from a per-run test CA (no public CA serves a .test name); the client trusts that CA explicitly, as it would trust a public CA, and never skips verification. obfs (Salamander) is off: the docs keep it for networks that block QUIC outright, and it replaces the HTTP/3 masquerade. A separate cell can add it. The masquerade upstream is the lab site; insecure: true because it is reached by address with the test certificate.

Commit 75fc329cf161f6f85f11d2fed17277c16df11090 (the lead's commit; the cells' code is this package, committed on top of it). Executed binaries (SHA-256):

- cuven-rome-labclient sha256 95a8893c9d4e085e833ab23b82eeb4048ba86aef26eeef9980a35a5e69f4f122
- cuven-rome-relay sha256 b0e70bea3cdd62c4f86487b30f6597ca6c9ff22e94739a4c5d246d3cea3efdf2
- hysteria sha256 fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2
- cost.test (this package: origin, driver and helper roles; final build) sha256 4f294bc743dd57b54fa78e0051519d92306c75371234235918fade28e7acffa0

