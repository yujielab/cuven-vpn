# R18 stealth — transport diversity under UDP/QUIC blocking (lab)

Baseline dev `314acd61` (Cuven 0.2.1 build 327). Build tags `fieldlab advlab`, container (no device). Rival
binaries are built by `scripts/lab/build-rivals.sh` into `FIELDLAB_BIN`. The censor is the lab's model of the
GFW's published behaviour (Zohaib et al., USENIX Security 2025); every figure is this lab's, not a measurement of
any real censor.

> **Correction (lead's re-check of 85446177, see docs/research/R18-stealth.md §2):** the "standing QUIC/UDP block"
> here is `QUICInitialBlock(nil)` — a QUIC-**Initial parser**, not a UDP-wide block; non-Initial UDP (HY2+Salamander,
> WireGuard-shaped UDP) passes it, and HY2 was run obfs-**off**. The rival-residual outcome and the "≥180 s / ~460×"
> margin are **argued, not measured**; HY2 port-hopping escapes a 3-tuple residual; NaiveProxy supports `quic://`.
> The fair best rival is a multi-protocol urltest/fallback client, which survives both blocks. Read the matrix below
> as a convenience/latency edge, not a large lead; the fair blocking cells are the robustness track's.

## Solomon, measured

`TestGFWQUICCells` (spoof-triggered 180 s QUIC residual block, relay name listed), time to first inner KiB:

| cell | carrier | first KiB after |
|---|---|---|
| connect | QUIC (unread) | 14–19 ms |
| reconnect | QUIC (unread) | 253–264 ms (one 5.3 s) |
| reconnect during the 180 s residual block | **TCP, same relay** | **median 402 ms, n=15** (321–440 ms for 14/15; one 5.06 s) |

All 15 residual runs recovered over TCP on the same relay with 0 UDP bytes carried during the block.

`TestGFWQUICBroadBlock` (standing all-QUIC-Initial block, no spoof, no residual), n=5: Solomon reaches the relay
over **TCP at connect time in 327–434 ms**, 0 UDP bytes. This removes any reliance on the split-ClientHello
evading the first-datagram SNI read.

`TestGFWTCPBlockedQUICSurvives` (the mirror: TCP to the relay refused, UDP open), n=5: Solomon carries over
**QUIC in 15–19 ms**, not even attempting TCP (QUIC is the preferred carrier and wins the race). Together with
the UDP-block cells this is the dual-transport result: Solomon keeps a working carrier under a UDP block (→ TCP)
**and** under a TCP block (→ QUIC).

Active probing (`TestSolomonRealFlights`, baseline 314acd61): across all relay forms (no decoy, static
decoy+persona, Mirage compat), both carriers, a replayed/changed first flight to the relay is judged
`proxy=false` and the relay "behaves as a TLS server" / "behaves as an HTTP/3 server". Solomon resists
probe-then-block — a tie with VLESS-Reality (borrows a real site) and NaiveProxy (real Caddy, probe_resistance),
not a lead. The HTTPS/3 flight carries an empty SNI (a separate property, noted below).

Note on connect/reconnect passing unread (0 censor events): Solomon's post-quantum ClientHello spans several
Initial datagrams, and the GFW model reads the first datagram only (Zohaib et al.), so the listed relay name is
never read. The labelled upper-bound variant `GFWReassembling` (reassembles the first 4 Initials) reads and blocks
it; against that censor Solomon would fall to TCP as in the residual/standing cells.

Residual-recovery distribution, n=45 (15 + 30 reruns): 44 runs in 293–440 ms (median ~390 ms), one 5.06 s
outlier (~2 %). The outlier is the **reconnect storm-backoff** (`reconnectBackoff = {0, 250 ms, 500 ms, 1 s, 2 s,
4 s}`, capped at 4 s, jittered ±25 %; `core/wg/carriers_supervise.go`) reaching its 4 s step when the blocked QUIC
carrier dies "young" and the storm guard continues the backoff — not DNS (there is none on this loopback path) and
not a dedicated fallback timer. It is tunable without a new tell: the backoff spaces only the client's own
reconnect attempts and changes no wire bytes or shapes; the trade-off of lowering it is the storm guard's
protection against a hostile relay that kills carriers to induce a reconnect storm (R4 audit), not detectability.
`EnableTCPFirstOnBlockedUDP` / pre-dial-on-suspicion removes the tail after the first encounter on a network (the
client learns UDP is blocked and dials TCP first).

## Rivals, measured (real binaries + plain HTTP/3, through the same proxies)

Real rival binaries from `scripts/lab/build-rivals.sh` (pinned in versions.txt), run on loopback through the same
probe proxies, target 64 KiB, want 8 KiB; a zero-value censor is the pass-through control. plain HTTP/3 is the
vendored quic-go/http3, in-process.

| protocol | transport | control | standing QUIC/UDP block | TCP block, UDP open |
|---|---|---|---|---|
| Solomon (this track) | QUIC + TCP | QUIC ✓ | → TCP ✓ (327–434 ms) | → QUIC ✓ (15–19 ms) |
| Hysteria 2 (BBR, no obfs) | UDP-only | ✓ 8192 B | **0** (SOCKS never usable) | ✓ 8192 B |
| plain HTTP/3 | UDP-only | ✓ 8192 B | **0** (handshake timeout) | (QUIC open — n/a) |
| VLESS + REALITY (Vision) | TCP-only | ✓ 8192 B | ✓ 8192 B | **0** (read 0 bytes) |

Tests: `TestRivalHysteriaUnderBlocks`, `TestRivalRealityUnderBlocks`, `TestRivalPlainH3UnderBlocks` (stable over 3
reruns each). TUIC and WireGuard are the same UDP-only class as Hysteria 2 / plain HTTP/3 (configs/protocols.go);
NaiveProxy is the same TCP-only class as REALITY.

So, measured on both sides: under a QUIC/UDP block Solomon carries (→ TCP) while the UDP-only rivals carry 0;
under a TCP block Solomon carries (→ QUIC) while the TCP-only rivals carry 0. Solomon survives **both** single-
vector blocks; each rival survives exactly one. The lead holds only where the censor still allows the other
transport to the relay (the GFW's QUIC residual does: "TCP to the same port passes").
