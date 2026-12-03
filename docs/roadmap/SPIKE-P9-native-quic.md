# SPIKE D14-P9: an Apple-native HTTP/3 carrier (paper only)

Track hs, ROADMAP16 W4 NATIVE-SPIKE (X9). This spike was planned as 2 ew with Xcode and a device; neither exists for
this programme (DECISIONS: R-05 and R-12 not provided), so it is done on paper. **Nothing here has run.** Every API
fact below comes from memory of Apple's documentation and is marked *(verify)* until someone checks it on a Mac.
D-23's default stands: **not built**.

## 1. What the carrier would be

- The QUIC connection, its TLS 1.3 handshake, congestion control and packetization come from Network.framework
  (`NWConnectionGroup` over `NWMultiplexGroup` with `NWProtocolQUIC.Options`, ALPN `h3`) *(verify: iOS 15+)*.
- Cuven keeps everything above QUIC in Go, over byte pipes between Swift and the extension's Go core:
  - a minimal in-house HTTP/3: SETTINGS with extended CONNECT and H3_DATAGRAM, the CONNECT-UDP request (RFC 9298),
    QPACK static table and literals only, DATAGRAM capsules on the request stream;
  - QUIC DATAGRAM frames with the quarter-stream-ID prefix (RFC 9297), sent through the group's datagram flow
    *(verify: `NWProtocolQUIC.Options.isDatagram` / `maxDatagramFrameSize`)*.
- Authentication stays Cuven's:
  - the pin, checked in `sec_protocol_options_set_verify_block` against SHA-256 of the leaf DER;
  - the exporter, from `sec_protocol_metadata_create_secret_with_context` with label `EXPORTER-Cuven-HTTP3-WireGuard`
    and the stream-ID context of `cuventransport/connect_udp.go` *(verify: this call is an RFC 8446 exporter and is
    available on QUIC connections)*.
- The relay is unchanged. The TCP fallback wears a safari-ios persona (a new persona, from captures).

Why: the handshake would be the one iOS keeps current for every app, instead of a persona Cuven must keep in step with
Chrome, and the extension might use less memory than quic-go.

## 2. Go / no-go list (DESIGN14 P9, unchanged)

Every item needs a Mac with Xcode and an iPhone; none was run.

| # | Check | How | Result |
|---|---|---|---|
| 1 | Exporter bytes equal the relay's | carrier against today's relay; compare `HTTPS3Authorization` | not run |
| 2 | Pin mismatch fails closed, also on a resumed session | wrong pin; stored ticket with another leaf | not run |
| 3 | DATAGRAM frames on iOS 17 | 10^5 envelopes, loss counted per side | not run |
| 4 | X25519MLKEM768 negotiated | read the group in the verify block's metadata | not run |
| 5 | No OS persistence of tickets or NEW_TOKEN across launches | relaunch, check for resumption | not run |
| 6 | Throughput within −10 % on a matrix subset | perf cells on device | not run |
| 7 | Energy ≤ +10 % | Instruments, 1 h | not run |
| 8 | NE peak memory ≤ today | 诊断 › 扩展资源 | not run |
| 9 | Adversary Lab vs safari-ios: AUC ≈ 0.5 | captures of Safari per iOS release | not run |

Known losses even if every check passes: quic-go patch 5 (`PacketsMissing`, the receiver's loss view) and the BBR
option are fork-only, so the throttle controller would fall back to relay-reported loss.

## 3. What would decide it

- Items 1, 2 and 4 are hard gates: without an exporter or without the hybrid group the carrier is not built.
- Item 5 decides whether resumption stays on.
- Item 9 decides the automatic use: only if the is-VPN battery rates it less separable than P2 (quic-go with the
  chrome-desktop persona) on iPhone traces.

## 4. Landing if built (D-23 = build)

- `CarrierHTTPS3Native`, an explicit choice on 实验性功能, never a fourth 传输方式 option. It is never in 高安全模式
  until promoted, and never offered against a Mirage-strict relay (ROADMAP16 decision 30).
- Files: `ios/Tunnel/NativeQUIC*.swift` (app), `core/wg/native_h3.go`, `core/mobile/native.go`.
- Effort: 8–12 ew.

## 5. Recommendation

Keep D-23 at its default (not built) until a Mac and a test iPhone exist. The persona path (P1/P2, now in code behind
the 「QUIC 握手伪装（实验性）」 switch) addresses the same fingerprint without a second QUIC stack.
