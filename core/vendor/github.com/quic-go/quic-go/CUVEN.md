# quic-go, patched for Cuven Solomon

This directory is quic-go v0.66.0 (module `github.com/quic-go/quic-go`, MIT licence, see LICENSE) with a few small
patches. `core/go.mod` replaces the upstream module with it, and `go mod vendor` copies it into `core/vendor`, so CI's
vendor check keeps the two in sync.

## How it was made

1. The non-test files of the verified module from the Go module cache
   (`go mod download github.com/quic-go/quic-go@v0.66.0`, hash `h1:NCsBBGZrI2HZC6aKt4I89T5i4Crt39EYNqkh0w2Wgmg=`),
   without `integrationtests`, `interop`, `example`, `internal/mocks`, `testutils`, `testdata` and `assets`.
   The first commit that adds this directory leaves `core/vendor` byte for byte as it was.
2. The patches below, each marked `// Cuven:` in the source.

## Patches

Numbers are assigned in core/REGISTRY.md, which reserves 7 to 16 for planned patches. The stream-window hook
landed in stage 11 as 7 and was renumbered 18 in W0, because 7 was already reserved for the client TLS driver.

| # | File | Change | Why |
|---|---|---|---|
| 1 | `datagram_queue.go` | receive queue 128 → 1024 DATAGRAM frames | a burst of datagrams faster than one scheduler slice dropped 0.3–0.8 % of a tunnel's packets (BENCH7) |
| 2 | `http3/state_tracking_stream.go` | per-stream datagram queue 32 → 1024 | the same, one level up |
| 3 | `datagram_queue.go` | send queue 32 → 8 DATAGRAM frames | the tunnel's writer queues in front with CoDel (core/internal/sendq); 32 frames behind it were an unmanaged queue of up to seconds at low rates |
| 4 | `internal/congestion/bbr/*` (new), `internal/congestion/interface.go`, `internal/ackhandler/sent_packet_handler.go`, `interface.go`, `config.go`, `connection.go` | `Config.CongestionControlBBR` selects BBRv1 instead of NewReno; the ack handler reports bytes in flight at send time and one event per ACK with what it acknowledged and declared lost (`SendAlgorithmEx`) | the BBR sender is Hysteria 2 v2.14.0's port of Chromium's BBRv1 (MIT, `internal/congestion/bbr/LICENSE-hysteria.md`), adapted to v0.66's interface, with debug output and environment variables removed. Experimental, off unless the relay is started with `-bbr`: in BENCH7 it cut queueing delay under random loss but slowed clean and rate-limited paths |
| 5 | `internal/ackhandler/received_packet_tracker.go`, `received_packet_handler.go`, `internal/utils/connstats.go`, `connection.go` | `ConnectionStats.PacketsMissing`: the peer's 1-RTT packet numbers that a newer packet skipped and that never arrived later | the receiver's view of loss on the path from the peer. `PacketsLost` is the sender's view only, so a client never saw throttling or loss on the download direction (RESEARCH7-throttle §1.6); the carrier controller in core/wg needs both. On an emulated 1 % loss path it reads 1.1 % |
| 6 | `connection.go` | `switchToNewPath` replaces `c.conn` under `connStateMutex`, and `LocalAddr`/`RemoteAddr` read it under the same lock (`ConnectionState` already did) | upstream data race: path migration rewrote `c.conn` on the run loop while another goroutine read it through `ConnectionState`, `LocalAddr` or `RemoteAddr`; the race detector caught it in core/wg's migration test once the carrier controller read stats right after a migration |
| 11 | `interface.go`, `config.go`, `connection.go`, `packet_packer.go` | `Config.PacketSizePolicy`: an interface asked for the wire size of every 1-RTT packet this side sends (alone in its datagram: data, ACK-only, PTO probes and CONNECTION_CLOSE; never path MTU or path probes, nor a 1-RTT packet coalesced behind a handshake packet); the packer pads with PADDING frames, clamped to [unpadded size, max packet size]. Nil leaves packets as upstream; full packets never reach the policy. The policy is shared by every connection of a Config (safe for concurrent use), and padding on ACK-only packets bypasses congestion control | DESIGN14 P5a shapes the unit the observer sees, the QUIC packet, rather than only the envelope inside it; several envelopes share a packet (`packet_packer.go` datagram coalescing), so envelope padding alone is partly invisible. W2 lands the hook; Cuven sets no policy until X6's wire policy (W5). Tested end to end in `core/internal/quicpatch` |
| 14 | `internal/monotime/time.go`, `internal/monotime/now.go` (new), `internal/monotime/now_sim.go` (new, tag `sim`), `cuven_sim.go` (new, tag `sim`) | `monotime.Now` reads `now()`; outside builds tagged `sim` that is upstream's clock, compiled the same. With tag `sim`, `quic.PinClock(source)` replaces the clock of every connection of the process (nil restores it). Timers keep firing on the real clock | Cuven Sim (`core/internal/sim`, DESIGN12 N13) drives loss detection, pacing and idle timers from simulated time. Never compiled into the app or the relay |
| 17 | `internal/utils/log.go`, `internal/udp/conn.go`, `internal/udp/conn_oob.go`, `qlogwriter/writer.go`, `qlog/qlog_dir.go`, `cuven_log.go` (new) | every message the fork writes through the standard logger goes through `utils.Printf` or `utils.Fatalf`; `SilenceLogs()` turns all of them off for the rest of the process, and `LogsSilenced()` reports it | the gomobile frameworks send Go's standard logger to os_log; core/internal/quiet points it at io.Discard at every exported entry and also calls `SilenceLogs`, so the fork stays silent even if something points the standard logger elsewhere again (DESIGN13 H1). A process that never calls it, such as the relay, logs as upstream. The warning for an invalid `QUIC_GO_LOG_LEVEL` is printed at package initialization, before any call; Cuven never sets that variable |
| 18 | `interface.go`, `config.go`, `connection.go` | `Config.AllowStreamWindowIncrease(conn, size)`: each stream's flow controller asks it before auto-tuning grows the stream's receive window to `size` | upstream lets every stream window grow to `MaxStreamReceiveWindow` unchecked (only the connection window has a hook). The relay raises that maximum for speed test uploads, and without the hook every connection, an unauthenticated prober's included, saw stream credit far past the 256 KiB of a relay without the speed test (core/cuventransport, `allowStreamWindowIncrease`) |

## Updating

Upstream security fixes do not reach this copy by themselves, and govulncheck cannot match a replaced module to
advisories. When quic-go releases a fix: copy the new version the same way, re-apply the patches (search for
`// Cuven:`), run `go mod vendor`, the core tests and the performance harness (`CUVEN_PERF=1`, core/wg/perf_test.go).
Watch https://github.com/quic-go/quic-go/security/advisories.
