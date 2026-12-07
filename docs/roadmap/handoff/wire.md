# Handoff from the wire track (WP-NEG, WP-PQ, WP-OPS, WP-CHAIN, WP-BULLETIN)

UI needs for the app track. Every switch here lives on 设置 › 通用 › 实验性功能 (D-05), off by default.

## 后量子前向安全（实验性） — WP-PQ

- Go API: one switch sets both fields: `wg.Config.RawUDPPostQuantum` (raw UDP profiles, I12a) and
  `wg.Config.PQPresharedKeyRotation` (HTTPS profiles, I12b: WireGuard pre-shared key rotated with ML-KEM-768 before
  the first handshake and every 2 h; needs a relay started with `-pq-psk-rotation`, installer `--pq-psk`).
- Behaviour: with the switch on, a raw UDP profile sends nothing but the key exchange until it succeeds; against a
  relay without support the connection fails with `wg.ErrPostQuantumUnavailable`.
- Copy (switch footnote, DESIGN15 §9): 「每次连接和每两小时为 WireGuard 更换一次预共享密钥（标准 ML-KEM-768）。开启后，在完成
  更换之前不放行流量。需要服务器支持。」
- Error text for `ErrPostQuantumUnavailable`: 「服务器未完成后量子密钥协商。请关闭「后量子前向安全」或更新服务器。」
- Honest-claims limit: forward secrecy against a recorder who later learns the QR, keychain or server keys, under
  one assumption (ML-KEM-768). Not against an active attacker who already holds those keys. Never "quantum-proof".
- In the carrier (DESIGN19 PRIV-1, NEG `pqi`, REGISTRY §1): when the relay grants `pqi` and the carrier's TLS key
  exchange is X25519MLKEM768, the rotation and the revert are one more request on the carrier's own connection
  (HTTP/3 request or HTTP/2 stream), request and answer padded to 1280 B each; no second TCP connection. Otherwise,
  or when the in-carrier request fails, the separate, unpadded connection (`pqr`) is used, unless `wg.Config.PQInCarrierOnly` is set, which fails closed
  with `ErrPostQuantumUnavailable` instead. **App: set `PQInCarrierOnly` with the switch in 智能 and 高安全** (no
  silent fallback there); the switch stays a user switch, never implied by a mode. The display row of the key
  exchange per layer (PRIV-A) can use `Tunnel.KeyExchange()`.
- Connect-time cell (`TestPQConnectTimeCell`, `CUVEN_PQ_CELL=20`, loopback relay, HTTPS/3, 25 ms each way on QUIC
  and TCP, n=20 per arm): off median 207.5 ms (p95 208.4); on in the carrier 260.3 ms (262.8), one round trip more;
  on over the separate connection 314.6 ms (316.3). Lab only; no device or field number yet.
- Still open: the request is not inside a cover episode (WP-OPEN); nothing in core/mobile sets `PQInCarrierOnly`
  yet, so every mode falls back today (the lead routes the wiring to app/decide); in 标准 a failed in-carrier
  request falls back to the separate connection, the pattern PRIV-1 removes; a rotation and a revert differ in
  timing (ML-KEM encapsulation only on rotate), to be measured in the §5 gate; status codes differ by a few HPACK
  bytes (refusals are padded to 1280 B like the answers since R1's review). The
  §5 substitute gate's distinguishability AUC (hundreds of traces) is not run. On TCP 443 dropped: in the lab an
  HTTPS/3 tunnel rotates without opening any TCP connection (`TestPQRotationInCarrier`); no field cell yet. The relay
  side is off by default; installer `--pq-psk` turns it on. Its D-25 gates passed in CI on 3908bf6 (Formal models;
  pq-chaos.sh in the VPS job, Actions run 47044612785); it has not been tested in the field.
- 诊断 › PQ status per layer (TLS · 信封 · WireGuard): 信封 = 后量子（会话密钥） when the raw UDP carrier's codec is a PQ
  session (`Tunnel` will expose it with I12b; ask wire for the getter when the card is built).

## Negotiation (WP-NEG)

- `Tunnel.RelayGranted()` returns the positions the relay granted (`cuventransport.NegSet`, names via `String()`).
  Useful for a 诊断 row 「服务器支持」; items show 「未授予」 when a relay does not grant them.

## 下行整形（实验性，需服务器支持） — WP-NEG client half of D12-U6

- Go API: `wg.Config.DownstreamShaping bool` asks HTTPS relays for NEG bit `shp`. A relay started with `-shape`
  grants it and sizes that session's downstream envelopes with the provable channel; a relay without it, or an old
  relay, grants nothing and the tunnel works as before (TestIntegrationDownstreamShaping). Raw UDP profiles ignore it.
- Switch: its own row on 设置 › 通用 › 实验性功能, 「下行整形」, off by default (ROADMAP16 lists it apart from
  「报文与时序整形」). It takes effect at the next connect.
- Copy (DESIGN12 §9): 「服务器开启后，下行封装按同样的方法加长。旧服务器不支持时显示“未授予”，流量照常。」
- 诊断 row 「下行整形：已授予 / 未授予」 from `Tunnel.RelayGranted().Has(cuventransport.NegShp)`; hide the row while the
  switch is off.

## 隧道拥塞控制 — DESIGN17 E4 (NEG) and E6 (controller lab)

- Go API (E4/E7): `wg.Config.TunnelCC` (`TunnelCCNewReno` 0, `TunnelCCBreaker` 1, `TunnelCCBBR3` 2, `TunnelCCAuto` 3)
  and `Config.CCChooser func() wg.TunnelCC` for 自动 (decide's ccauto; nil means NewReno). On HTTPS/3 each carrier
  connection asks the relay for the downlink controller with NEG `tcc` (断路器) or `bb3` (BBRv3); the relay grants
  at most one, only on HTTPS/3 (`TestDownlinkCCMatrix`, `TestIntegrationTunnelCC`). 诊断 shows the granted downlink
  controller from `Tunnel.RelayGranted()` (`NegTCC`/`NegBB3`), else 「服务器未启用」. hs threads the upload side.
- Installer: `--quic-cc newreno|bbr1|bbr3` (relay-wide controller for sessions that ask for none; `--quic-bbr` is
  `bbr1`) and `--tunnel-cc-allow none|breaker|bbr3|breaker,bbr3|default`; both pass through to a relay with agile's
  flags (an older build gets `-bbr` for bbr1 and a warning otherwise). `--quic-cc bbr3` is refused while the
  installer's `BBR3_GATE` is 0, because the relay refuses to start with it until BBRv3 passes its gate; agile's gate
  commit and the installer's `BBR3_GATE=1` go together.

### E6 table (sets decide's `L`)

Lab numbers, not field numbers. `TestCCLab` (`-tags advlab`, `CUVEN_PERF=1`): one HTTPS/3 tunnel per cell over
advlab/emulate links in both directions, inner gVisor TCP (Reno; CUBIC in the fairness cells), 2 s warm-up and a 6 s
window, **one run per cell**, on a 4-core container. Two full runs differed by up to about 30 % in single cells
(bare WireGuard's Jain index was 0.999 in one and 0.939 in the other), so read only large differences.

Cells: clean at 20/80/200 ms RTT (50 Mbit/s); random loss 1 % at 200 ms and 3 % at 80 and 200 ms; a 20 Mbit/s
token-bucket policer (30 KB burst) on a 100 Mbit/s line; a 20 Mbit/s token-bucket shaper (BDP queue); bloat
(20 Mbit/s, 2 s queue); jitter 0-30 ms; app-limited (a paced 2 Mbit/s flow). Probes measure **one-way** delay in the
transfer's direction (half the RTT is the floor). Fairness: the tunnel and a bare WireGuard tunnel, both carrying
CUBIC, share one 20 Mbit/s, 40 ms bottleneck; Jain's index of the two goodputs (bare's row pairs two bare flows).
FOCI: the tunnel carries a fixed-rate inner flood (15 Mbit/s on a 20 Mbit/s link, so it never backs off by itself)
and the sender's link gets a 10 % loss episode for 2 s; "responsive" when the sender's offered rate during it falls
to ≤ 0.7 of the 4 s before. Bare WireGuard is the negative control and must be unresponsive.

| Controller | Dir | Cell | Goodput Mbit/s | Probe one-way p99 ms | Jain vs CUBIC | FOCI | Note |
|---|---|---|---|---|---|---|---|
| newreno | down | clean_20ms | 42.9 | 41.6 |  |  |  |
| newreno | down | clean_80ms | 31.7 | 61.6 |  |  |  |
| newreno | down | clean_200ms | 4.1 | 102.8 |  |  |  |
| newreno | down | loss1_200ms | 0.4 | 1077.8 |  |  |  |
| newreno | down | loss3_80ms | 0.8 | 193.8 |  |  |  |
| newreno | down | loss3_200ms | 0.3 | 808.8 |  |  |  |
| newreno | down | policer_20mbit | 9.7 | 66.2 |  |  |  |
| newreno | down | tokenbucket_20mbit | 16.2 | 83.5 |  |  |  |
| newreno | down | bloat_2s | 15.5 | 86.9 |  |  |  |
| newreno | down | jitter_30ms | 6.1 | 79.8 |  |  |  |
| newreno | down | applimited_2mbit | 2.0 | 41.9 |  |  |  |
| newreno | down | fairness | 7.6 | — | 0.976 |  | CUBIC 10.4 Mbit/s |
| newreno | down | foci | — | — |  | responsive | rate in loss episode 0.10 of before |
| newreno | up | clean_20ms | 42.7 | 42.3 |  |  |  |
| newreno | up | clean_80ms | 29.4 | 120.0 |  |  |  |
| newreno | up | clean_200ms | 3.6 | 102.7 |  |  |  |
| newreno | up | loss1_200ms | 0.7 | 255.7 |  |  |  |
| newreno | up | loss3_80ms | 0.7 | 261.5 |  |  |  |
| newreno | up | loss3_200ms | 0.3 | 1111.9 |  |  |  |
| newreno | up | policer_20mbit | 10.6 | 60.4 |  |  |  |
| newreno | up | tokenbucket_20mbit | 14.9 | 77.0 |  |  |  |
| newreno | up | bloat_2s | 15.3 | 80.4 |  |  |  |
| newreno | up | jitter_30ms | 4.4 | 75.0 |  |  |  |
| newreno | up | applimited_2mbit | 2.0 | 43.1 |  |  |  |
| newreno | up | fairness | 6.9 | — | 0.948 |  | CUBIC 11.1 Mbit/s |
| newreno | up | foci | — | — |  | responsive | rate in loss episode 0.11 of before |
| bbr1 | down | clean_20ms | 43.0 | 36.0 |  |  |  |
| bbr1 | down | clean_80ms | 26.9 | 44.3 |  |  |  |
| bbr1 | down | clean_200ms | 5.0 | 103.7 |  |  |  |
| bbr1 | down | loss1_200ms | 0.8 | 102.3 |  |  |  |
| bbr1 | down | loss3_80ms | 1.4 | 42.4 |  |  |  |
| bbr1 | down | loss3_200ms | 0.6 | 101.9 |  |  |  |
| bbr1 | down | policer_20mbit | 4.4 | 43.2 |  |  |  |
| bbr1 | down | tokenbucket_20mbit | 14.4 | 61.3 |  |  |  |
| bbr1 | down | bloat_2s | 14.2 | 61.7 |  |  |  |
| bbr1 | down | jitter_30ms | 6.4 | 94.6 |  |  |  |
| bbr1 | down | applimited_2mbit | 2.0 | 41.8 |  |  |  |
| bbr1 | down | fairness | 7.9 | — | 0.986 |  | CUBIC 10.0 Mbit/s |
| bbr1 | down | foci | — | — |  | unresponsive | rate in loss episode 1.00 of before |
| bbr1 | up | every cell | pending | | | | client option (hs, E7) not landed |
| breaker | down | every cell | pending | | | | patch 15 (I14) not landed |
| breaker | up | every cell | pending | | | | patch 15 (I14) not landed |
| bbr3 | down | every cell | pending | | | | bbr3 (agile, E3) not landed |
| bbr3 | up | every cell | pending | | | | bbr3 (agile, E3) not landed |
| auto | down | every cell | pending | | | | ccauto (decide, E5) not landed |
| auto | up | every cell | pending | | | | ccauto (decide, E5) not landed |
| bare WireGuard | down | foci | — | — |  | unresponsive | rate in loss episode 1.00 of before (negative control) |
| bare WireGuard | down | fairness | 6.9 | — | 0.939 |  | CUBIC 11.6 Mbit/s |

Reading (with the limits above):
- **L cannot be set yet.** E5's `L` is BBRv3 or 断路器, whichever wins the lossy-long cells, and neither has landed.
  Their rows fill in when patch 15 and `bbr3` land; the lab never measures a stand-in.
- **BBRv1 is unresponsive to loss** (offered rate 1.00 of before during the episode, like bare WireGuard), so the
  FOCI detector can tell it from a congestion-controlled tunnel; NewReno is responsive (0.10-0.11). This matters for
  E3's gate ("the FOCI detector labels the tunnel responsive") and for any use of BBRv1 as a default.
- In all three loss cells BBRv1 (download) gets 1.75-2× NewReno's goodput (0.6-1.4 vs 0.3-0.8 Mbit/s) and keeps
  one-way probe p99 near its floor (42-102 ms against NewReno's 194-1078 ms), the BENCH7 pattern.
- Under the 20 Mbit/s policer BBRv1 gets 4.4 Mbit/s against NewReno's 9.7. That is evidence for E5's rule to pick
  NewReno when the throttle controller detects a policer; this lab says nothing about plain loss suspicion.
- Fairness against CUBIC: NewReno 0.98 (down) / 0.95 (up), BBRv1 0.99, bare WireGuard 0.94 in this run (0.999 in the
  previous one): no measured controller is less fair than bare WireGuard beyond the noise.
- App-limited: every measured controller delivers the 2 Mbit/s with one-way probe p99 ≈ 42 ms; no controller acts.

**高安全模式.** E4 says 高安全 users never change controller. `wg` has no security mode, so the engine must enforce
it: app and decide set `Config.TunnelCC = TunnelCCNewReno` (and no CCChooser) in 高安全模式 and 智能模式 and lock the
「隧道拥塞控制」 row there.

CI runs the short cells (NewReno both ways on clean 80 ms and 1 % loss at 200 ms, 3 s windows, plus NewReno's and
bare WireGuard's FOCI checks; about 1.5 min); it checks goodput on the clean cells and that the detector separates
NewReno from bare WireGuard. Rerun the full table with `cd core && CUVEN_PERF=1 CUVEN_CCLAB_TABLE=/path/table.md go
test -tags advlab ./wg -run '^TestCCLab$' -count=1 -timeout 0 -v` (about 9 minutes).

## Relay forwarding cost — DESIGN17 A6a

- Harness: `TestPerfRelayCost` (`CUVEN_PERF=1`) floods 1280-byte inner packets each way per carrier and attributes
  CPU with BENCH7's role labels. On the 4-core container (in-process, no softirq, no kernel WireGuard):

  | Carrier | Dir | Delivered Mbit/s | Relay cores | Relay µs per delivered packet |
  |---|---|---|---|---|
  | https3 | up | 782 | 0.54 | 7.1 |
  | https3 | down | 228 | 1.10 | 49.3 |
  | tcp | up | 1082 | 1.07 | 10.1 |
  | tcp | down | 213 | 1.02 | 49.1 |
  | udp | up | 1810 | 0.88 | 5.0 |
  | udp | down | 1043 | 0.61 | 6.0 |

  The downstream HTTPS figures count CPU per delivered packet of a flood that the client side drops much of, so they
  overstate the per-packet cost; they are an upper bound until a paced run replaces them. Three cells show the
  in-process relay at about one core: in a loopback flood with no emulated link, the relay is what limits the rate.
  That is not A6b's trigger, which needs the owner's VPS reading or an A7b cell whose relay saturates before its
  emulated link; the harness only says where to look if the VPS reading fires.
- VPS reading (owner gate): during the 测速 relay segment run `sudo cuvenctl perf 30` on the server and send the text
  back. It prints the relay's, the enrollment helper's and softirq's CPU as % of one core, the default interface's
  Mbit/s each way and the relay's % per 100 Mbit/s; it stores nothing. A6b's trigger: relay plus softirq ≥ 50 % of
  one core at line rate.

## 失联时获取新地址（实验性） — WP-BULLETIN

- Go API: `bulletin.Watcher{Enabled, FailedFor, Interval, Base: bulletin.BaseURL(ModulesSourceDefault),
  Resolver: <DoH preset>, Verifier: bulletin.NewVerifier(relayKey, trustedKeys)}`; `Endpoints(...)` returns the new
  endpoints. With today's GitHub module source `BaseURL` is empty, so the row should show 「模块源为 GitHub 时不可用」.
- Copy (DESIGN15 §9): 「所有地址都失败若干分钟后，经内置 HTTPS DNS 从所有者的存储（R2）获取签名的新地址。该存储会看到你的 IP。
  默认关闭。」 Privacy page: the R2 host is listed while the switch is on.
- Not wired yet: the endpoint source hook in `wg/carriers_race.go` (WP-HOP) and the DoH resolver (dns track).

## 链路模式 — WP-CHAIN

- Server-side only; the app shows 「经过 2 个中继」 in 诊断 when `RelayFeatures.X.Hops == 2` (granted `ch`).
- Copy (server README, DESIGN15 §9): 「双供应商链路：入口服务器只知道你的 IP，出口服务器只知道访问目标。两家供应商合谋或同时观察
  两端时仍可关联，单个用户没有匿名集。」

## Signed relay releases — DESIGN19 PRIV-4

- **What is signed.** A release's `SHA256SUMS`, whose first line is `# cuven-release v1 seq=N version=V`, signed with an
  offline Ed25519 key into `SHA256SUMS.sig` (64 raw bytes, base64). The header binds the file list to one version and a
  sequence that only grows. The installer itself (`cuven-install.sh`) is one of the signed files.
- **What checks it.** The pinned public keys `RELEASE_KEYS` (current and next, for rotation) live in the shared block
  of `cuven-install.sh` and `cuvenctl`. `cuven-install.sh` verifies a downloaded release's `SHA256SUMS.sig` with
  OpenSSL 3 and refuses a tampered binary, `SHA256SUMS`, signature or header, a sequence below the server's
  `release_seq` (recorded in `/etc/cuven/cuven.conf` as soon as the new binaries are in place), and an unsigned
  release once a signed one was installed. A local `--binary`/`--cuvenctl` is the operator's own and is not checked.
- **Upgrading safely.** Pinning protects an upgrade only if the code that checks it is the code already on the server.
  `curl … | sudo bash` runs whatever installer the release now holds, with its own keys. The protected path is two
  commands: download the new release's `cuven-install.sh`, `SHA256SUMS` and `SHA256SUMS.sig` into a directory, then
  `sudo cuvenctl upgrade DIR vX.Y.Z`. The installed `cuvenctl` verifies the installer, the signature and the sequence
  with the keys pinned on this server, and only then runs it; the installer then verifies its own downloads.
  `cuvenctl verify-release DIR VERSION` checks a downloaded release by hand.
- **First install.** Protected only if the user checks the installer out of band: publish the public keys and the
  installer's SHA-256 outside the release account, and document the two-command install (download `cuven-install.sh`,
  compare `sha256sum cuven-install.sh` with the published value, then `sudo bash cuven-install.sh …`).
- **OpenSSL 3.** Verification needs `openssl pkeyutl -rawin` (OpenSSL 3: Debian 12, Ubuntu 22.04 and later). On
  Debian 11 or Ubuntu 20.04 (OpenSSL 1.1) a signed release is refused with a message that says so, and once signatures
  are required those hosts cannot install at all. That needs an owner decision (drop them, or accept it).
- **Today (owner Q13 open).** Both pinned keys are placeholders that never verify, so every signed release is refused
  (fail closed), and `RELEASE_SIGNED_REQUIRED=0` keeps unsigned releases installable with a warning. Rule, enforced by
  `test_release_signature`: pinning real keys and `RELEASE_SIGNED_REQUIRED=1` go in the same commit, so there is no
  window in which a release can drop its signature.
- **Owner steps (offline computer, in a checkout that has the release tag, with the Go release named by core/go.mod's
  `go` line installed: the reproducible build runs with `GOTOOLCHAIN=local` and never downloads one).**
  `scripts/release/sign-release.sh keygen release-1-release-key.pem` (and `release-2-release-key.pem`, the rotation
  key; keygen accepts only names ending in `release-key.pem`, which `.gitignore` excludes); for each release, download
  its assets into DIR, then `sign-release.sh sign DIR vX.Y.Z SEQ release-1-release-key.pem`. Before signing it checks
  that DIR holds exactly what the tag builds: the relay binaries against a reproducible build of the tag, `cuvenctl` and
  `cuven-install.sh` against the tag's sources, and refuses anything else, so a release tampered with before the owner
  downloads it is never signed. `release.seq` next to the key (or `--seq-file FILE`) records the highest sequence
  signed for the release line, whichever key signed it, and a sequence at or below it is refused (keygen creates it with 0; a missing
  record is refused unless `--first-release`); keep both keys in one
  directory so a rotation does not restart the count. Upload `SHA256SUMS` and `SHA256SUMS.sig`, replacing the
  workflow's unsigned `SHA256SUMS`. The private keys never leave that computer.
- **Test signatures.** `sign --unattested` (no source check) needs `CUVEN_SIGN_TEST_ONLY=1`, refuses any key pinned in
  the checkout's `RELEASE_KEYS`, keeps the sequence record too, and writes the header `… unattested`, which the shipped
  installer and `cuvenctl` refuse; `test_release_signature` relaxes the pattern in its own copies.
- **`cuvenctl upgrade` copies first.** It copies `SHA256SUMS`, `SHA256SUMS.sig` and `cuven-install.sh` once each
  (symbolic links followed) into a root-only directory under /run, verifies and runs only those copies, and removes
  them on exit, so a user who can write DIR cannot swap a file between the check and the run. A signed release on a
  host without OpenSSL installs the `openssl` package first (it is in the package list too).
- **Reproducibility.** `scripts/release/repro-relay.sh` builds the relay twice from source archives at different paths
  with empty caches and requires the same bytes; CI's `repro` job runs it on two runner images and compares (on pushes
  to main and by hand, not on pull requests); the release workflow builds with the same flags (`-buildvcs=false`) and
  fails unless its binaries equal a reproducible build of the tag. The app and xcframework are not covered: their reproducibility is "not verified".

## GC arm — DESIGN19 COST-B

- Go API (NE): `mobile.SetGCArm(percent int64)` (0 off, the default; otherwise GOGC clamped to 200–400) and
  `mobile.GCArmStats()` → "arm-GOGC applied-GOGC checks held live-heap-bytes" for the device read-out (COST-A):
  applied is 100 when off; checks counts collections only; held counts collections at which no soft memory limit
  was set. Package `core/internal/gctune`.
- Behaviour: GOGC raised to the arm's value while a soft memory limit is set, else held at 100. SetGCArm sets the
  engine's 32 MiB limit if no engine has yet (same once). Go's heap goal is the smaller of the GOGC goal and the
  limit's, so the limit is the guard and the arm saves collections only while the live heap is well below it (about
  10–13 MiB live); there is no heap gate (the earlier 24/18 MiB gate did nothing under the limit, per the lead's
  review). The 24 MiB below is the §5 listing criterion only. The arm looks only after a collection (finalizer
  sentinel), never on a timer, so an idle tunnel wakes nothing. Nothing stored. The arm owns GOGC while on.
- Not listed yet: the app lists it in 实验性功能 only after a device reading shows live heap ≤ 24 MiB and the GC
  share of CPU down (DESIGN19 §5). No claim before that.

## Staggered address race — DESIGN19 REL-A

- Go API: `wg.Config.AddressRace bool` (实验性, off by default). With it, a relay with several addresses (a host name
  with A and AAAA records) is raced RFC 8305 style: the address last used first, then families interleaved, the next
  one 250 ms later or at once when one fails. Only phase 1 (the TCP/TLS and QUIC handshakes) is raced; the first
  pending carrier wins, the others are cancelled or abandoned before they send a request, and only the winner is
  authorized. A loser therefore never reaches the relay's lease registry, whose takeover would end the winner 2 s
  later (R5). A failure in phase 2, a rejection included (a stale address now serving another site), is that
  address's alone: the race runs again over the addresses left. Client only, nothing on the wire changes. Without
  it the addresses are tried one after another, as before.
- Lab (`TestAddressRaceDeadAddress`, fake carriers): first address dead → connected in ≈ 250 ms with the race; the
  sequential order was still waiting for the dead address when the test's 3 s limit ended it. Healthy relay → same
  time as before (under 1 ms with fake carriers), second address never dialled.
  `TestIntegrationAddressRaceOneSession` (real relay at 127.0.0.1 and 127.0.0.2, HTTPS/3, 200 ms and 100 ms one
  way): no reconnect after 5 s and one session on the relay; the previous full-connect race failed it with one
  forced reconnect. `TestAddressRaceRejectionFallsThrough`: a fast rejecting address does not stop a slower correct
  one, and the correct address is authorized once.
- Before listing: DESIGN19 §5's device gate (20 cold starts per network type, wake-to-first-byte). No claim before.

## Relay amnesia — DESIGN19 PRIV-2

- Operator option, off by default: installer `--peer-scrub` (`--no-peer-scrub`), relay `-peer-scrub`. The relay asks
  the root helper every minute (`pqpsk.PeerScrubLine`); the helper, under its lock, first finishes any interrupted
  transaction (`Recover`), then removes every WireGuard peer whose latest handshake is more than 5 minutes old and adds
  it back from the configuration, which zeroes its handshake time and transfer counters. It converges: a configured
  peer missing from the interface (a sync that failed after a removal, or a helper that died in between) is put back
  on the next scrub, and the sync error is returned until then (`TestPeerScrubHealsFailedSync`).
- Why a live Cuven session is never scrubbed: the client sends a keepalive every 25 s (or the obfuscation's own), so
  WireGuard handshakes at least every 2 minutes, and it declares its tunnel dead after 200 s without a handshake
  (`wg/tunnel.go`): a live session's handshake age at the relay stays under about 235 s, below 300 s. A plain
  WireGuard client without keepalives can be scrubbed while idle; the relay then cannot reach it until it sends again
  (its next packet costs one ordinary handshake). A peer that rotated its PQ key within 5 minutes is skipped, as the
  stale sweep skips it. Under the helper's lock the scrub never overlaps a rotation, a revert, an enrollment, a
  revocation or a revert-all (`TestPeerScrubRacesEverything`, failing syncs included). The helper logs nothing on
  success. The liveness signal is the kernel's handshake age: the relay does not know which peer a session is.
- `cuvenctl status` shows the interface and a peer count; per-peer handshake times and counters only with `--peers`.
- Other residue the option handles: the helper's tmpfs rotation log (`/run/cuven-pq/rotations`, "hash(peer) kind
  time" lines) is pruned of entries past the 5-minute window on every scrub and removed when empty; a drop-in
  (`cuven-enroll@.service.d/cuven-quiet.conf`, `LogLevelMax=notice`) keeps the helper's info lines out of the
  journal, enrollment lines included; the helper logs its failures (refusals, a failed scrub, fatal errors) with
  sd-daemon prefixes at warning or err, so they stay. Whether systemd's own per-instance lines (Started/Deactivated for each
  socket-activated request) are filtered by it depends on the systemd version and is not verified here:
  `residue.sh` prints the measured count of journal lines about the helper's instances on the runner. The summary
  line about the scrub appears only when the relay build has `-peer-scrub`.
- Residue cells: `TestPeerScrubResidue` (store, fake WireGuard, T+5 min) and `scripts/vps/test/residue.sh` in its own
  CI job (pushes to main, tags, by hand, and pull requests touching scripts/vps, the store or pqpsk; real kernel
  WireGuard: positive control after a session, then handshake time and counters zero at T+5 min + one period).
  Conntrack and the resolver are not judged yet (on the CI runner the client is 127.0.0.1); process memory is not
  claimed. Claim wording: "a test you can rerun on your own relay", never "no logs" for the host.

## Selective duplication — DESIGN19 LOSSY-E

- Go API: `wg.Config.FlowDuplication bool` (实验性, off by default); `Tunnel.FlowDuplicates()` counts the copies
  sent. The app must not set it in 高安全 or 智能; it acts only while the carrier is HTTPS/3.
- What is copied, once, 8–15 ms (drawn per copy) after the original: WireGuard handshake initiations and responses; the transport
  message carrying an inner TCP SYN, a QUIC Initial (long header, ≥ 1200 B) or a DNS query (UDP or TCP to port
  53); and a burst's last data message after 4–8 ms (drawn per burst) of silence (whose loss the inner sender only finds by its RTO).
  Copies are capped at 3 % of the bytes sent plus 16 KiB at the start. The inner packets are classified as
  wireguard-go reads them from the TUN and matched in order (and by padded length) to the messages the bind sends;
  with the switch off neither the TUN nor the bind is wrapped.
- No wire change, no NEG bit: the receiver's WireGuard drops the copies (replay window by counter for transport
  messages, the timestamp for an initiation, no waiting handshake for a response). `TestFlowDuplicationOnce`
  (real relay and WireGuard server over HTTPS/3): a SYN, a DNS query and a burst tail are each copied and each
  reaches the server's inner stack exactly once.
- Relay → client (NEG `dup`, bit 17): the client asks for it with the same switch; the relay grants it only with
  its operator flag `-flow-duplication` (installer `--flow-duplication`, off by default), so a client that did not
  ask never pays for copies. The relay holds no WireGuard keys and cannot see inner SYN-ACKs or DNS answers, so it
  copies what it can tell: handshake messages, the first transport message after 50 ms without downstream data
  (which carries the start of what the client asked for), and the burst tail; same spacing and budget
  (`cuventransport/relay_dup.go`). `TestFlowDuplicationRelayDirection`: copies sent when asked, none when not, each
  packet delivered once. The copies carry the DUP tag of REGISTRY §11.3 (counters only; the cover/budget report
  itself is agile's).
- Not yet: the §5 cell (page-load p95 at 1–3 % loss, 80 and 200 ms, on
  dns's page cell in fieldlab once it merges; classifiers no worse). No claim before that.

## Envelope v4 (design, not built)

`docs/roadmap/ENVELOPE-V4.md`: a constant 21 B envelope (TLS 1.3 inner-plaintext layout) for the HTTPS/3 and TCP carriers instead of v3's 47 B,
behind a proposed NEG bit 19 `ev4`. It uses a counter nonce under the per-stream exporter-bound key and keeps the
AEAD tag; raw UDP stays v3. By byte count, about +1.9 % throughput at inner MTU 1280; that is not measured yet. It
waits for R1 and R3; nothing for the app until it is built and the classifier cell is in.
