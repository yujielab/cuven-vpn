# R18 stealth — transport diversity under UDP/QUIC blocking (lab)

Baseline dev `314acd61` (Cuven 0.2.1 build 327). Build tags `fieldlab advlab`, container (no device, no rival
binaries). The censor is the lab's model of the GFW's published behaviour (Zohaib et al., USENIX Security 2025);
every figure is this lab's, not a measurement of any real censor.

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

## Rivals, argued (not run here)

The four UDP-only rivals — Hysteria 2, TUIC, WireGuard, plain HTTP/3 — have no non-UDP transport
(configs/protocols.go; the fet rivals table records all four as UDP). Under the same verified UDP-only block they
carry nothing on that relay: for the 180 s residual block, nothing for 180 s; under a standing UDP/QUIC block,
nothing until it lifts. The two TCP rivals — VLESS-Reality and NaiveProxy — survive a UDP block on their own TCP
transport, so this is a tie with them, not a lead.

So: categorical lead (carries traffic vs zero) over 4 of 6 rivals; tie with 2; the lead holds only where the
censor still allows TCP to the relay (the GFW's QUIC residual does: "TCP to the same port passes").
