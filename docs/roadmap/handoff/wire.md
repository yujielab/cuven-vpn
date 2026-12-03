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
- Known gap (REGISTRY §1, `pqr`): each rotation is a separate, unpadded TCP connection on the carrier's path and
  ClientHello, not yet inside a cover episode (waits on WP-OPEN). The relay side is off by default and the installer
  refuses `--pq-psk` until the formal model and fault-injection gates are green in CI.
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
  `bbr1`) and `--tunnel-cc-allow none|breaker|bbr3|breaker,bbr3`; both pass through once the relay has agile's flags.

### E6 table (sets decide's `L`)

Lab numbers, not field numbers. `TestCCLab` (`-tags advlab`, `CUVEN_PERF=1`): one HTTPS/3 tunnel per cell over
advlab/emulate links in both directions, inner gVisor TCP (Reno; CUBIC in the fairness cells), 2 s warm-up and a 6 s
window, one run per cell (no repeats yet, so differences under about 20 % are noise), on a 4-core container, part of
it while other tests ran. Cells: clean at 20/80/200 ms RTT (50 Mbit/s); random loss 1 % at 200 ms and 3 % at 80 and
200 ms; a 20 Mbit/s token-bucket policer (30 KB burst) on a 100 Mbit/s line; a 20 Mbit/s token-bucket shaper (BDP
queue); bloat (20 Mbit/s, 2 s queue); jitter 0-30 ms; app-limited (a paced 2 Mbit/s flow). Fairness: the tunnel and
a bare WireGuard tunnel, both carrying CUBIC, share one 20 Mbit/s, 40 ms bottleneck; Jain's index of the two
goodputs. FOCI: a 10 % loss episode for 2 s on the sender's link; "responsive" when the sender's offered rate during
it falls to ≤ 0.7 of the 4 s before (a fixed-rate sender would keep it).

| Controller | Dir | Cell | Goodput Mbit/s | Probe p99 ms | Jain vs CUBIC | FOCI | Note |
|---|---|---|---|---|---|---|---|
| newreno | down | clean_20ms | 43.1 | 38.3 |  |  |  |
| newreno | down | clean_80ms | 20.7 | 43.9 |  |  |  |
| newreno | down | clean_200ms | 4.3 | 103.7 |  |  |  |
| newreno | down | loss1_200ms | 0.5 | 640.3 |  |  |  |
| newreno | down | loss3_80ms | 0.9 | 209.9 |  |  |  |
| newreno | down | loss3_200ms | 0.2 | 1321.9 |  |  |  |
| newreno | down | policer_20mbit | 11.0 | 71.0 |  |  |  |
| newreno | down | tokenbucket_20mbit | 15.3 | 74.6 |  |  |  |
| newreno | down | bloat_2s | 15.9 | 80.8 |  |  |  |
| newreno | down | jitter_30ms | 6.6 | 78.5 |  |  |  |
| newreno | down | applimited_2mbit | 2.0 | 41.7 |  |  |  |
| newreno | down | fairness | 7.7 | — | 0.980 |  | CUBIC 10.3 Mbit/s |
| newreno | down | foci | — | — |  | responsive | rate in loss episode 0.10 of before |
| newreno | up | clean_20ms | 42.6 | 45.5 |  |  |  |
| newreno | up | clean_80ms | 29.8 | 66.5 |  |  |  |
| newreno | up | clean_200ms | 4.5 | 104.2 |  |  |  |
| newreno | up | loss1_200ms | 0.7 | 266.6 |  |  |  |
| newreno | up | loss3_80ms | 0.8 | 218.5 |  |  |  |
| newreno | up | loss3_200ms | 0.0 | 1428.2 |  |  |  |
| newreno | up | policer_20mbit | 9.7 | 60.2 |  |  |  |
| newreno | up | tokenbucket_20mbit | 14.6 | 71.5 |  |  |  |
| newreno | up | bloat_2s | 15.2 | 75.9 |  |  |  |
| newreno | up | jitter_30ms | 4.8 | 81.5 |  |  |  |
| newreno | up | applimited_2mbit | 2.0 | 42.5 |  |  |  |
| newreno | up | fairness | 7.5 | — | 0.974 |  | CUBIC 10.4 Mbit/s |
| newreno | up | foci | — | — |  | responsive | rate in loss episode 0.12 of before |
| bbr1 | down | clean_20ms | 42.7 | 32.0 |  |  |  |
| bbr1 | down | clean_80ms | 23.2 | 44.8 |  |  |  |
| bbr1 | down | clean_200ms | 4.0 | 103.8 |  |  |  |
| bbr1 | down | loss1_200ms | 1.0 | 102.9 |  |  |  |
| bbr1 | down | loss3_80ms | 1.0 | 42.2 |  |  |  |
| bbr1 | down | loss3_200ms | 0.7 | 103.2 |  |  |  |
| bbr1 | down | policer_20mbit | 3.2 | 43.2 |  |  |  |
| bbr1 | down | tokenbucket_20mbit | 14.3 | 61.7 |  |  |  |
| bbr1 | down | bloat_2s | 9.5 | 59.4 |  |  |  |
| bbr1 | down | jitter_30ms | 5.6 | 96.3 |  |  |  |
| bbr1 | down | applimited_2mbit | 2.0 | 42.6 |  |  |  |
| bbr1 | down | fairness | 7.3 | — | 0.966 |  | CUBIC 10.7 Mbit/s |
| bbr1 | down | foci | — | — |  | responsive | rate in loss episode 0.05 of before |
| bare WireGuard | down | fairness | 9.0 | — | 0.999 |  | CUBIC 9.5 Mbit/s |
| bbr1 | up | every cell | pending | | | | client option (hs, E7) not landed |
| breaker | both | every cell | pending | | | | patch 15 (I14) not landed |
| bbr3 | both | every cell | pending | | | | bbr3 (agile, E3) not landed |
| auto | both | every cell | pending | | | | ccauto (decide, E5) not landed |

Reading (with the limits above):
- **L cannot be set yet.** E5's `L` is BBRv3 or 断路器, whichever wins the lossy-long cells, and neither has landed.
  The lab marks them pending rather than measuring a stand-in; their rows fill in when patch 15 and `bbr3` land.
- What the comparator shows: in the loss cells BBRv1 (download) keeps 1.1-3.5× NewReno's goodput (0.7-1.0 vs
  0.2-0.9 Mbit/s) and a probe p99 near the base RTT (42-103 ms against NewReno's 210-1322 ms), the BENCH7 pattern. Under the
  policer it collapses to 3.2 Mbit/s against NewReno's 11.0, which supports E5's rule to pick NewReno while the
  throttle suspicion is active. In the bloat cell it keeps the queue shorter (p99 59 vs 81 ms) at lower goodput.
- Fairness against CUBIC: NewReno 0.98 (down) / 0.97 (up), BBRv1 0.97, bare WireGuard 0.999. All three tunnels are
  labelled responsive by the FOCI check (offered rate 0.05-0.12 of before during the episode).
- App-limited: every measured controller delivers the 2 Mbit/s with probe p99 ≈ 42 ms; no controller acts there.

CI runs the short cells (NewReno both ways, clean 80 ms and 1 % loss at 200 ms, 3 s windows; about 1 min).
Rerun the full table with `cd core && CUVEN_PERF=1 CUVEN_CCLAB_TABLE=/path/table.md go test -tags advlab ./wg -run
'^TestCCLab$' -count=1 -timeout 0 -v` (about 9 minutes today).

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
  overstate the per-packet cost; they are an upper bound until a paced run replaces them.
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
