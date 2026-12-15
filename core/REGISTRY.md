# Cuven registry

One place for every number, name and budget that more than one lane depends on: wire values, labels, module slots,
matrix rows and the extension's ledgers (ROADMAP16 §1.4 and §1.7, landed in W0). An assignment here is binding. A
lane that needs a new value asks the lead, who adds it here and, where the value lives in code, as a reserved constant
in its owning file, before the lane branches. A value moves from *reserved* to *landed* in the commit that first uses
it on the wire or in a release.

`core/internal/registry` (TestRegistryUnique) parses the tables marked `<!-- table:… -->` below and checks them
against the code: keys and names are unique, the constants in the owning files say the same, today's values exist,
and every `"cuven/…"` or `"EXPORTER-Cuven-…"` string literal in the Go and Swift sources is registered. Edit a table
and its constant in the same commit.

Statuses: **landed** (in use today), **reserved** (assigned, not used yet), **free** (never assigned; ask first).

## 1. Negotiation (WP-NEG; constants: `cuventransport/features.go`, `NegBit`)

Header items (landed with WP-NEG, W2). `Cuven-Relay` is frozen as of stage 11: `v`, `tcp`, `takeover`, `cover`,
`speed`. `Cuven-Client` keeps one length per client version (< 256 B; 95 B since WP-NEG, `TestClientHeaderFixedLength`):
`v`, `sid`, `cover`, then, always sent, `x=<16 hex>` (the bits below, lowercase, big-endian, bit 0 never set),
`cm=<16 hex>` (cover-machine digest, zeros = built-in) and `pqe=<8 hex>` (reserved, always zero; see `pqr` below); they count
only all three together and valid, else the relay treats the client as one from before WP-NEG (session id and level
still count). Relays from `caa0d38` on read the new header exactly as the old one
(`TestOldRelaysReadNewClientHeader` runs their parser). Relay items go only in `Cuven-Relay-X` (≤ 512 B; every key at
maximum width is 304 B, `TestRelayXMaximumWidth`), sent only to a client that sent `x`, only next to `Cuven-Relay`:
`v=1`, `x=<16 hex>` (granted bits, same positions, always a subset of the client's), then the optional items, each
present only with a value: `hs=<43 base64url>` (32-byte hop secret), `he=<8 hex>` (hop epoch, UTC day), `v6p=<IPv6
/64>` (canonical, masked), `hr=<first>-<last>` (decimal UDP ports), `hops=<1-9>`, `cg=<8 hex>` (cover grant, kbit/s),
`tw=<address:port>` (twin address), `ae=<base64url>` (1 to 4 alternate addresses, 18 bytes each: the address as 16
bytes, IPv4 mapped, and the port; 101 B at most); `tw` addresses must be routable (not unspecified, loopback, multicast
or link-local); `ae` entries must not be unspecified, multicast or link-local, and the client drops one whose loopback
scope differs from its primary's.
Items belong to a position and are dropped, on both ends, when it is not granted: `hs`, `he`, `v6p`, `hr` to `hop`,
`hops` to `ch`, `cg` to `cmr`, `ae` to `alt`; `tw` has none. Any invalid item voids the whole `Cuven-Relay-X`, which then grants
nothing; unknown items are ignored. Relay flags that offer a position live in `cmd/cuven-wg-relay/flags_<wp>.go` and register
with `registerRelayExtension` (`flags.go`), which refuses positions owned by another extension. DESIGN14 P5c's
random-length response header is `Cuven-Relay-P`, outside the 512 B budget. Anything sent before a relay header is
seen ships only after the compatibility matrix proves today's relays unaffected, else only to relays remembered in
memory (ROADMAP16 §1.3). A position stays *reserved* below until its own lane first grants it.

<!-- table:neg -->
| Bit | Name | Item | Owner | Status |
|---|---|---|---|---|
| 0 | — | never assigned: DESIGN15's `pad` was dropped, padding is `shp` or `wsh` | — | reserved |
| 1 | `morph` | D15-I2a morphed first flight | WP-OPEN | reserved |
| 2 | `cw` | D15-I2b / D19 REL-1a WireGuard initiation coalesced with the carrier request (握手合并): asked by `wg/opening.go` (`openingScheduler.bits`, while the 实验性 switch is on and not with `pqr`; 高安全模式 refuses the switch); offered by the relay by default (`cmd/cuven-wg-relay/flags_open.go`, `-coalesced-handshake`, on). A first contact coalesces too: relays from before NEG handle it as today (`wg/oldrelay_test.go`) | WP-OPEN | landed |
| 3 | `cmr` | D15 cover-machine runtime (`cm=` stays the digest) | WP-CMR | reserved |
| 4 | `pqr` | D15-I12b post-quantum PSK rotation (relay `-pq-psk-rotation`) | WP-PQ | landed |
| 5 | `boot` | D14-R1 (D15-I4) QUIC handshake hiding bootstrap | X11 | reserved |
| 6 | `ch` | D15-I13 chain mode (relay `-chain-to`; `hops=2`). Side: relay landed; the client side exists only in in-process tests | WP-CHAIN | landed |
| 7 | `hop` | D15-I8 endpoint hopping. Side: relay landed (offered with `-hop-prefix`/`-hop-ports`, Relay-X `hs`/`he`/`v6p`); client pending (nothing asks), so never granted | WP-HOP | reserved |
| 8 | `tcc` | D15-I14 tunnel congestion control (断路器). Side: client landed (asked by `wg/tunnel_cc.go`); the relay grants nothing yet. `offer()` needs `breakerAvailable`, which stays false until the relay wires patch 15's downlink bypass, and a `DownlinkSwitch` in the relay binary (edge's E4 wiring, in review) | WP-CC | landed |
| 9 | `wsh` | D14-P5a relay pads downstream QUIC packets | X6 | reserved |
| 10 | `rot` | D14-P6 rotation-aware takeover ledger | X7 | reserved |
| 11 | `shp` | D12-U6 relay downstream size shaping (granted by relay_hub.go when -shape is available; asked by Config.DownstreamShaping) | N10 | landed |
| 12 | `prs` | D12-U3c relay-reported path statistics (DataReport envelopes) | N10 | reserved |
| 13 | `rel` | D12-U7 relay half of the release scheduler | N11 | reserved |
| 14 | `bb3` | D17-E4 downlink BBRv3 for this session. Side: client landed (asked by `wg/tunnel_cc.go`); the relay grants nothing yet. That needs `bbr3.GatePassed` (false: E6 gate not met), `bbr3Available` and a `DownlinkSwitch` that installs it | WP-CC | landed |
| 15 | `pqi` | D19-PRIV-1 PQ pre-shared key rotation inside the carrier connection, padded to `pqpsk.PaddedSize` (relay `-pq-psk-rotation`) | WP-PQ | landed |
| 16 | `fec` | D19-LOSSY-1 loss repair on the HTTPS/3 DATAGRAM path: SeqData and Repair envelopes, the NACK TLV, hybrid ARQ (`core/internal/fec`, shield's codec; `cuventransport/fec_session.go`, asked by `wg.Config.LossRepair` / `wg.EnableLossRepair`, the 实验性 row 隧道丢包修复; offered with the relay's `-fec`, on by default, `-fec-max-sessions`). HTTPS/3 only; beside `spl` while the relay's `FECWithSplit` is on (the default): Split carries a Data message too large for the room and fec the rest, at the relay and at the client; granted beside `ev4` (19; wg's TestHTTPS3LossRepairOverEnvelopeV4); never in 高安全; in 智能 the engine asks for it too (`mobile/push_defaults.go` pushLossFeatures: repair carries WireGuard ciphertext, so the relay stays blind) | WP-LOSSY | landed |
| 17 | `dup` | D19-LOSSY-E: the relay sends one spaced copy of the flow-start WireGuard messages toward this client (handshakes, the first transport message after 50 ms without data, the burst tail), within 3 % of the bytes plus 16 KiB; with `trm`, both sides also send two copies of each CONNECT stream's first 1200 B, 8–15 ms apart (quic-go patch 38, skipped on a connection that sent > 8 KiB meanwhile, never on the speculative opening); asked by `wg.Config.FlowDuplication`, offered with the relay's `-flow-duplication` (on by default), HTTPS/3 only | WP-LOSSY | landed |
| 18 | `spl` | D19 throughput option C: Split envelopes (kind 10) carry a WireGuard message whose sealed Data envelope would not fit the HTTPS/3 DATAGRAM room, in two pieces, instead of the capsule fallback on the reliable stream; granted by the relay, HTTPS/3 only; beside `fec` while the relay's `FECWithSplit` is on (the default), and the client then splits and reassembles too | hs (carrier), wire (envelope) | landed |
| 19 | `ev4` | ENVELOPE-V4: the version 4 envelope (counter 4, AEAD(payload \| kind \| zeros), tag 16: a constant 21 B) under the per-request exporter-bound key, on HTTPS/3 and TCP; asked by the client, granted per carrier kind (relay `-envelope-v4=h3,tcp`); the early key of 快速恢复连接 stays v3 (`docs/roadmap/ENVELOPE-V4.md`) | wire | reserved |
| 20 | `e4c` | ENVELOPE-V4 §4.1a: with `ev4`, the client lacks hardware AES and asks for ChaCha20-Poly1305 instead of AES-256-GCM; the relay echoes it with `ev4` only, and the choice is part of the v4 key derivation, so a mismatch fails at derivation | wire | reserved |
| 21 | `trm` | TCP-TERM (DECISIONS #7, docs/roadmap/TCP-TERM.md): the relay terminates the client's TCP connections on CONNECT streams of the same connection and dials their destinations; asked only in 标准模式 (never 高安全 or 智能), offered with the relay's `-tcp-termination` (实验性, off by default) and only with a loopback WireGuard upstream; Side: relay landed (slice 1, HTTPS/3 only); client pending | edge (relay), hs (client) | landed |
| 22 | `bb1` | Solomon push (lead 2026-12-07): the relay runs BBRv1 (the fork's `internal/congestion/bbr`) as this HTTPS/3 session's downlink controller, through patch 19 like `tcc`/`bb3`; asked by the client's 自动 on a lossy or long path (`mobile/ccauto.go`), offered unless `-tunnel-cc-allow` leaves out `bbr1`; withdrawn when the switch fails | wire | landed |
| 23 | `spc` | r18 cold connect (实验性, off by default on both sides): with `trm`, the relay serves TCP-TERM CONNECT streams the client sends in the same flight as its CONNECT-UDP request, before that request's 200. Such a stream carries the header `Cuven-Carrier` (the CONNECT-UDP path of the relay key) and the session's exporter-bound bearer; the relay looks the key up, verifies the bearer in constant time and only then waits (at most 2 s) for the connection's session; a verified stream whose session has no `trm` gets 503, anything unverified the decoy at once (`cuventransport/tcp_term_speculative.go`). Asked by the client only with `wg.SetSpeculativeFirstFlight` in 标准模式 with TCP-TERM (`wg/tcpterm_speculative.go`); offered with the relay's `-tcp-termination-speculative`; granted only together with `trm`, HTTPS/3 only. The app keeps the grant as one bit per saved server (`mobile.Engine.RelayGrantedSpeculative` → `mobile.SetRelayGrantedSpeculative`); the core stores nothing. Lab only so far | r18 latency | landed |
| 24 | `utm` | UDP-TERM (owner, SGT 2026-12-09; docs/design/UDP-TERM.md): with `trm`, the relay terminates the client's non-DNS UDP flows, one RFC 9298 CONNECT-UDP request per flow on the carrier's HTTP/3 connection (HTTP/3 datagrams on the request's quarter stream ID, DATAGRAM capsules when a payload does not fit or before the 200), authorized by the session's exporter-bound bearer on the same connection, the decoy otherwise; asked only in 标准 with `trm` (`wg.Config.UDPTermination`, lab `CUVEN_R18_UDPTERM=1`), offered with the relay's `-udp-termination` (实验性, off by default) only where `trm` is offered; granted only with `trm`, HTTPS/3 only (`cuventransport/udp_term.go`, `wg/udpterm.go`); lab only so far | solomon-udpterm | landed |
| 25 | `ufec` | UDP-TERM loss repair (solomon-udpterm-eval, docs/research/SOLOMON-UDPTERM-EVAL.md): with `utm`, each terminated flow may carry FEC on its own RFC 9298 context IDs (client 2 data, 4 repair; relay 1 data, 3 repair): Solomon's FECSession with Rome's udpfec loss gate, plain datagrams on a clean path. Asked by the client only with `utm` (lab `CUVEN_R18_UDPFEC=1`), offered with the relay's `-udp-termination-fec` (实验性, off by default) only where `utm` is offered; granted only with `utm`. The relay sends FEC on a flow only after the client's hello (an empty context-2 datagram) (`cuventransport/udpterm_fec*.go`); lab only so far | solomon-udpterm-eval | landed |
| 26 | `alt` | 备用服务器地址 (security review M6, solomon-failover): the relay sends its alternate addresses inside the tunnel, as the `ae` item of `Cuven-Relay-X`, to an authorized session that asked; codes carry none. Asked by the client while `wg.EnableAlternateRelays` is on; offered with the relay's `-alternate-endpoint` (repeatable, at most 4); HTTPS/3 and TCP. The client keeps the list for this session and the app stores it per saved server (`mobile.Engine.LearnedAlternateEndpoints`, given back with `SetAlternateEndpoints`) | solomon-failover | landed |
| 27 | `rcg` | Gated reliable carriage, assigned by the lead (SGT 12/15) for 智能 (`cuventransport/gated_carriage.go`). The session keeps `fec`, `dup` and `spl`; each sender (the relay for the download, the client for the upload) sends every data envelope as a DATAGRAM capsule on the CONNECT-UDP request stream only while it measures its path as lossy (on above 1 % loss, off below 0.5 %) and itself as backlogged, and as today otherwise and at the start; while on the stream it makes no repair and no flow-start copy. No controller changes. Asked by `wg.Config.ReliableGated` (HELD on the client: off by default, the engine sets it for 智能 over HTTPS/3 only with the lab's `CUVEN_R18_SMART_RCG=1`; the relay's offer is inert until a client asks), offered with the relay's `-reliable-carriage` (`auto`, the default, `on` and `all`); HTTPS/3 only; never granted together with `rc` (a client asking both gets `rc`). A relay from before `rcg` grants nothing and the session runs as before | r21-robustness | landed |
| 28–37 | — | — | — | free |
| 38 | `ord` | **R18 robustness proposal, not assigned by the lead** (the row exists because the registry test wants every named position listed): ordered loss repair. With `fec`, both sides release SeqData in sequence order and keep the resend ring at every level, under the loss-tolerant controller (`cuventransport/fec_order.go`); asked by `wg.SetOrderedRepair` (a lab switch; nothing in the app asks), offered with the relay's `-reliable-carriage=on` (off by default); HTTPS/3 only, never with `rc` | R18 robustness | reserved |
| 39 | `rc` | Reliable carriage, assigned by the lead (SGT 12/9) for 高安全's download (DESIGN19 §3 #1; docs/research/solomon-loss2.md §1). The relay sends the session's downlink as DATAGRAM capsules on the CONNECT-UDP request stream under plain BBRv1 (`police.Wrap(solcc.BBRv1())`, never losstol, whatever `-trm-cc` says; `cuventransport/reliable_carriage.go`). Asked by `wg.Config.ReliableDownload` (the client's upload stays DATAGRAMs under its own controller); the lab switch `wg.SetReliableCarriage` also sends the upload as capsules under the loss-tolerant controller. Offered by default (`-reliable-carriage=auto`) on HTTPS/3 only; a session granted it gets no `fec`, `spl`, `dup` or `ord` | R18 robustness, solomon-loss2 | landed |
| 40–63 | — | — | — | free |

`pqr` as landed differs from DESIGN15 I12b in three ways, recorded here until WP-OPEN or a design change closes
them (the first now closed by `pqi` where it is granted):

- *Transport.* Under `pqr` alone each rotation is its own TCP connection to the relay (`wg/pq_psk.go`), on the TCP
  carrier's path, ClientHello and TLS session cache, with the request (1249 or 65 B) and answer (1088 B) unpadded.
  **Closed by D19-PRIV-1 (`pqi`, bit 15)** where the relay grants `pqi` and the carrier's TLS key exchange is
  X25519MLKEM768: the rotation and the revert are one more request on the carrier's own connection (an HTTP/3
  request, or an HTTP/2 stream), request and answer padded to `pqpsk.PaddedSize` (1280 B) each (`wg/pq_carrier.go`).
  A relay older than `pqi`, a carrier without the hybrid group, or an in-carrier request that fails, still gets
  the separate connection, unless `wg.Config.PQInCarrierOnly` is set (the app's 智能 and 高安全), which fails
  closed instead. Not yet done: placing
  the request inside a cover episode (WP-OPEN). Refusals of a padded request are padded too. The feature
  stays 实验性 and off.
- *Revert.* `pqe=` is reserved and always zero; no relay reads it. A client restores its static key with an
  explicit `OpRevert` request under the same proof, and the helper's stale sweep restores any rotated peer with no
  handshake within 5 min of its last rotation.
- *Rate.* The helper allows 3 rotations (and 3 reverts) per peer per minute, not 1, so a client whose answer was
  lost recovers at once; the relay also allows 12 per relay key per minute and 30 in a burst across all keys.

## 2. Envelope kinds (constants: `cuventransport/codec.go`, Cover in `cover_codec.go`)

`validPayload` holds the rules per kind and direction; reserved kinds are refused until their lane lands. Version 3
semantics are otherwise unchanged.

<!-- table:kinds -->
| Kind | Name | Directions | Owner | Status |
|---|---|---|---|---|
| 1 | `Data` | both | — | landed |
| 2 | `Probe` | client → relay | — | landed |
| 3 | `ProbeAck` | relay → client | — | landed |
| 4 | `Cover` | both, version 3 only | WP-CMR | landed |
| 5 | `PQInit` | client → relay, version 3 only, in two fragments: index byte (0, 1) + 608 B each (1216 B: X25519 + ML-KEM-768 key), sealed unpadded at 656 B so each fits 1232 B; the relay answers once per complete round (D15-I12a). Exception (lead, 2026-12-02): sent inline before the WireGuard handshake on raw UDP, which has no DPI-resistance goal, until WP-OPEN's opening scheduler lands; then it moves there | WP-PQ | landed |
| 6 | `PQAck` | relay → client, exactly 1136 B (16 B echo of SHA-256(PQInit), X25519, ML-KEM-768 ciphertext), version 3 only, sealed unpadded (1183 B, fits 1232 B) | WP-PQ | landed |
| 7 | `DataReport` | both: a Data envelope whose padding holds one TLV, only after `prs` (replaces D12-U3c's flag in padding) | N10 | reserved |
| 8 | `SeqData` | both, version 3 only, HTTPS/3 only, after `fec`: payload `seq u32 | tlvLen u8 | TLVs | WireGuard message` (big endian; seq per direction, set at seal time; the message may be empty when only a TLV is sent; `cuventransport/seqdata.go`) (D19-LOSSY-1) | WP-LOSSY | landed |
| 9 | `Repair` | both, version 3 only, HTTPS/3 only, after `fec`: one repair symbol of `core/internal/fec` with its header, at most the path's envelope payload (≤ 1405 B) (D19-LOSSY-1) | WP-LOSSY | landed |
| 10 | `Split` | both, version 3 only, HTTPS/3 only, after `spl`: payload `id u16 | index u8 | count u8 | piece` (big endian; id per direction and session, wrapping; count 2; index 0 or 1; piece ≥ 1 B; piece 0 is as much as fits the room after sealing (`SplitPiece(room)`), piece 1 the remainder; `cuventransport/split.go`). Only when a sealed Data envelope would exceed the DATAGRAM room; each piece padded per the normal policy with the room as its maximum size (piece 0 fills the room, so the clamp leaves it no padding), so padding cannot undo the split; the policy is never bypassed. Never for Cover, PQInit/PQAck, DataReport, SeqData or Repair. Reassembly in memory per session: at most 32 pending ids, each expires after max(2·srtt, 200 ms) capped at 1 s or goes oldest-first when full; a repeated (id, index) is dropped; an incomplete pair is a lost packet (`SplitsIncomplete`), never retransmitted (D19 option C) | hs (carrier), wire (envelope) | landed |

DataReport TLVs (constants: `cuventransport/path_report.go`): type 1 is the 27-byte big-endian path report of D12-U3c
(N10, reserved until `prs` is granted). New TLV types are added here before first use.

SeqData TLVs (D19-LOSSY-1, WP-LOSSY, landed with `fec`; in the payload's TLV area, not in the padding,
which stays random): type 1, length 8, is a NACK, a big-endian u32 first sequence number and a u32 mask of the 32
sequence numbers from it that the receiver still misses after repair, for the bounded retransmission; type 2,
length 9, is the loss report, the sender of the TLV's running totals over what it receives, `lost u32 | judged u32
| flags u8` (big endian, wrapping; bit 0 of flags: the sender is in Low Data Mode, the other side then uses its
constrained levels; other bits sent 0 and ignored), sent every 50 ms so the other side sets its repair level
(`internal/fec` `LossJudge` and `Controller`). Each type at most once;
unknown types are skipped. LOSSY-1 stores nothing: codec, ARQ and window state live in memory per session and are
dropped with it (storage check: no file, no log line per packet). Its repair and retransmitted bytes are tagged FEC
in the data report (§11.3) and charged to the outer congestion window.

## 3. Cover body flags (constants: `cover/request.go`)

No new Mix value: DESIGN14 P8 is a built-in CMR machine, and old relays simply never answer a fragment.

<!-- table:coverflags -->
| Flag | Name | Meaning | Owner | Status |
|---|---|---|---|---|
| 0x01 | `FlagRequest` | downstream cover request (9-byte body) | WP-CMR | landed |
| 0x02 | `FlagMachineFragment` | cover-machine definition fragment: seq/total header, ≤ 4 KiB reassembled | WP-CMR | reserved |

## 4. Capsule types

The TCP carrier carries the same capsule format on its stream (X3). Flight-template and bootstrap capsules get their
values from X2 here before first use.

<!-- table:capsules -->
| Type | Name | Owner | Status |
|---|---|---|---|
| 0x00 | `DATAGRAM` (RFC 9297) | — | landed |

## 5. quic-go patches (`third_party/quic-go/CUVEN.md`; owner X2)

Each landed patch has its row in CUVEN.md under the same number and is marked `// Cuven:` in the source.

<!-- table:quicpatches -->
| # | Patch | Owner | Status |
|---|---|---|---|
| 1 | receive queue 1024 DATAGRAM frames | — | landed |
| 2 | per-stream datagram queue 1024 | — | landed |
| 3 | send queue 8 DATAGRAM frames | — | landed |
| 4 | BBRv1 congestion control (`CongestionControlBBR`) | — | landed |
| 5 | `PacketsMissing` | — | landed |
| 6 | path-migration data race | — | landed |
| 7 | client TLS driver; extension: a `ClientSessionStoringDriver`'s tickets land in crypto/tls's cache (PROBE-1, hs) | X2 | landed |
| 8 | transport-parameter program (`active_connection_id_limit` allows hop churn) | X2 | landed |
| 9 | CID and Initial shape (its empty-SCID test includes hopping; partial: the empty client SCID waits for WP-HOP) | X2 | landed |
| 10 | server CRYPTO tap | X2 | landed |
| 11 | PacketSizePolicy | X2 | landed |
| 12 | careful resume | X2 | landed |
| 13 | choreography (was "9b"; partial: Handshake sizes only, ACK timing in the Initial and Handshake spaces not built) | X2 | landed |
| 14 | monotime pin (tag `sim` only) | X2 | landed |
| 15 | congestion-control bypass (D15-I14; lands after 12) | WP-CC | landed |
| 16 | server TLS driver for cuventls | X1 | landed |
| 17 | fork log silence (`SilenceLogs`) | lead | landed |
| 18 | stream-window hook (`AllowStreamWindowIncrease`; stage 11, numbered 7 before W0) | — | landed |
| 19 | congestion-controller interface, `Conn.SetCongestionControl` (D17-E1) | X2 | landed |
| 20 | `Conn.MaxDatagramPayload` (D17-E2) | X2 | landed |
| 21 | early Extended CONNECT on 0-RTT (`http3.Transport.RememberedSettings`, `ConnectionState.Offered0RTT`; REL-1b C1) | X2 | landed |
| 22 | receive-window raise and unsent bytes (`ReceiveStream.RaiseReceiveWindow`, `SendStream.UnsentBytes`; hs throughput spec A) | X2 | landed |
| 23 | ConnContext cancellation closes the connection (`Conn.closeForContext`; PROBE-D, the relay's unfinished handshakes) | edge (Hook) | landed |
| 24 | PMTUD re-probe 30 s after a search capped below its maximum (`mtuReprobeAfter`; hs drop table) | hs | landed |
| 25 | `Config.IgnoreUnauthenticatedClose` (Version Negotiation and Initial-level CONNECTION_CLOSE ignored by the client; owner plan A8) | hs | landed |
| 26 | HyStart++ (RFC 9406) in the NewReno sender's slow start | hs | landed |
| 27 | `Conn.RaiseMaxIncomingStreams` (TCP-TERM, raised after authorization) | hs | landed |
| 28 | ACK decimation as Chromium's (`Config.AckDecimation`; Cuven Rome's client) | lead | landed |
| 29 | BBRv1 with PROBE_RTT at 0.75 of the BDP (`congestion.BBRv1BDPProbe`; Cuven Rome's default sender `bbrq`) | lead | landed |
| 30 | first Initial's packet number length (`Config.InitialPacketNumberLength`; Chromium 158 sends 1 byte) | lead | landed |
| 31 | `Conn.SendDatagramOwned`, http3 datagrams without the second copy (COST-1) | r17-clientalloc (Hook) | landed |
| 32 | per-connection DATAGRAM under the ClientHello tap's `ServerChoice.NoDatagrams` (`Conn.DatagramsEnabledLocally`, http3 SETTINGS_H3_DATAGRAM = 0; edge's DATAGRAM mark) | hs (Hook) | landed |
| 34 | the ClientHello tap's `DatagramsOnResume`: DATAGRAM decided on the session crypto/tls resumes, before its binder check aborts a bad one (edge's DATAGRAM mark; 33 is parked on claude/r16-hs) | edge | landed |
| 35 | `TransportParameters.DatagramPad`: a reserved parameter exactly as long as max_datagram_frame_size where the ClientHello tap gave NoDatagrams (never the grease's identifier), so marked and unmarked handshakes are the same size (tlab: AUC 0.67–0.74 → 0.54) | hs, edge (Hook) | landed |
| 36 | BBRv1 with options (`congestion.BBRv1With(BBROptions)`: patch 29's PROBE_RTT gain, `MinRTTConfirm`, the loss-tolerant options; Cuven Rome's romecc, `-rome-quic-cc losstol`) | rome (cc) | landed |
| 37 | a ceiling on application-data PTO probe spacing (`Config.ProbeCeiling`, `ProbeCeilingWindow`, `Conn.SetProbeDemand`; Cuven Rome's recover-keep) | rome (recovery) | landed |
| 38 | a delayed copy of a stream's first bytes (`SendStream.SetRepeat`, `SetRepeatCopies`: again after a spacing, n times, skipped when acknowledged or the connection is busy; `SetRepeatWhole`, R21: at most n copy frames per stream, each the first bytes sent so far in one frame; Cuven Solomon's TCP-TERM flow-start copy under `dup`, Cuven Rome's `flowcopy`) | solomon (connect), rome (R21 flowcopy) | landed |
| 39 | — | — | free |
| 40 | tail duplication (`Conn.SetTailDuplication`: when the send loop runs out of data, outstanding stream data is sent once more within a token budget; of a copied pair, a packet lost after the other one's acknowledgement is no loss event for an installed controller and queues nothing again; one lost before it is an ordinary loss, reported spurious when the other one is then acknowledged (a controller with a loss book refunds it); Cuven Rome's `tail-repair`) | rome (loss) | landed |
| 41 | a 1500-byte path MTU (`Config.MaxPacketSize` up to 1472, `SetMaxReceivePacketSize`, ceiling-first `Config.FastPMTUD`; Cuven Rome's pmtu1500) | rome (goodput) | landed |
| 42 | — | — | free |
| 43 | `SendStream.WriteDeferred`: a few bytes queued for the next write's first STREAM frame, without waking the sender (Cuven Rome's coalesce) | rome (recovery) | landed |
| 44 | `http3.Stream.SetReadAhead`: frame headers parsed from a 32 KiB read-ahead buffer, one Read returns every buffered DATA frame (Cuven Rome's readahead-relay) | rome (cpu) | landed |
| 45 | a jittered probe ceiling (`Config.ProbeCeilingJitter`: patch 37's capped intervals drawn uniformly over ceiling ± jitter; Cuven Solomon's 断网快速恢复) | solomon (reconnect) | landed |
| 46 | split probe pairs (`Config.ProbeSplit`: one application-data PTO probe per timeout, the interval doubling every second one, never more packets than upstream's pairs; Cuven Solomon's bounded 断网快速恢复, review M3/P7) | solomon (privacy) | landed |
| 47 | bounded drain-to-target (`BBROptions.DrainMaxRounds`: patch 36's low gain held for at most N gain-cycle phases; Cuven Solomon's solcc `drainmax`) | solomon (cc) | landed |
| 48 | offset-ordered stream retransmission (`SetOrderedStreamRetransmission`, process-wide; the fork's default is off, both ends turn it on since R21: relay `-ordered-retransmit` default true, client built-in `ordered-retransmit` with a `CUVEN_LAB_OFF` opt-out, `wg.EnableOrderedRetransmit`): after a path migration a stream's lowest lost offset is resent first | r20-robustness | landed |
| 49–50 | — | — | free |
| 51 | a receive stream's data hook (`http3.Stream.SetDataHook`, `TryRead`, `WaitReadable`, `Buffered`; quic `ReceiveStream.SetDataHook`, `TryRead`, `WaitReadable`): a stream's arrived bytes taken on the connection's goroutine once per batch of packets (Cuven Rome's inline-relay); `Config.InlineSend`, small batches sent on the connection's goroutine (sendinline-relay) | rome (relaycost) | landed |
| 52 | ACK decimation paused on loss (`Config.AckDecimationLossPause`: every 2 packets again while ≥ 1 % of a 256-packet window is missing; Cuven Rome's ackdec-loss), and patch 19's pacing guard taking a zero deadline as now | rome (goodput) | landed |
| 53–54 | — | — | free |
| 55 | a held first flight (`Config.FlightHold`, `Conn.ReleaseFlight(sizes)`: what a side sends once its handshake completes waits, bounded, for the application's answer, then leaves as one flight padded to given sizes, PING packets filling sizes no packet used; `Conn.PadPing(size)`, a padded PING at a chosen time; `Config.InitialGap`, the gap between a client's two Initial datagrams; Cuven Solomon's browser flight and -browser-answer) | solomon (stealth) | landed |
| 56 | kept writes (`SendStream.WriteKept`, `http3.Stream.WriteKept`: STREAM frames hold slices of the written buffer, which the caller never changes again, instead of copies; Cuven Rome's keptwrite-relay) | rome (cpu2) | landed |
| 57 | a request stream's send priority (`http3.RequestStream.SetPriority`: the client side of what `http3.Stream` already exposes; local scheduling, nothing on the wire; Cuven Rome's sched, `core/rome/sched`; and `http3.Stream.WaitReadableQUIC`, a wait that reads no read-ahead state, for the relay's inline uplink) | rome (r20 sched) | landed |
| 58 | the reactive probe (`Config.ProbeOnHeard`, `Conn.SetProbeOnHeard`, `Conn.ProbeNow`: one application-data probe at once when a 1-RTT packet is heard while PTOs run, or on the application's path event; one extra packet per event, at most one per PTO interval; the PTO timer's expiries and their probes are upstream's); built in: client carriers, and the relay's authorized Solomon sessions (`-quic-probe-heard`) | Solomon R20 outage recovery | landed |
| 59 | — | — | free |
| 60 | queueing without waking the sender (`Stream.QueueDeferred`, `Stream.RaiseReceiveWindowQueued`, `http3.RequestStream.SetDeferRequestHeader`: deferred bytes and a window raise join the next packet the connection sends instead of causing one; Cuven Solomon's `spec-shape`, the speculative stream's HEADERS in the flight's second datagram) | solomon (R21 opening shape) | landed |
| 61–99 | — | — | free |

## 6. Labels: HKDF, HMAC, signature contexts, cache keys and TLS exporters

Every `"cuven/…"` and `"EXPORTER-Cuven-…"` string literal in Go and Swift is one of these, character for character.
A label is never reused for a second purpose (the two enrollment uses of `cuven/enroll/v1 proof` predate this rule
and stay, since saved codes depend on them). DESIGN12 U6's shared trajectory (`cuven/shape`) runs only on HTTPS
carriers: raw UDP has no exporter.

<!-- table:labels -->
| Label | Use | Owner file | Status |
|---|---|---|---|
| `cuven/carrier-session/v1` | HMAC label of the carrier session id | `wg/tunnel.go` | landed |
| `cuven/wireguard-envelope/v1/` | HKDF info prefix, + `client-to-server` / `server-to-client` | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/v2/` | the same, version 2 | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/v3/` | the same, version 3 | `cuventransport/codec.go` | landed |
| `cuven/wireguard-envelope/https3` | HKDF info of the HTTP/3 carrier key | `cuventransport/connect_udp.go` | landed |
| `cuven/wireguard-envelope/h2` | HKDF info of the HTTP/2 carrier key | `cuventransport/h2_carrier.go` | landed |
| `cuven/connect-udp-path` | HMAC label of the CONNECT-UDP path | `cuventransport/connect_udp.go` | landed |
| `cuven/https3-early-authorization` | HKDF info of the early CONNECT-UDP authorization key (REL-1b) | `cuventransport/connect_udp.go` | landed |
| `cuven/connect-udp-early` | HMAC label of the early CONNECT-UDP authorization (REL-1b) | `cuventransport/connect_udp.go` | landed |
| `cuven/wireguard-envelope/https3-early` | HKDF info of an early HTTP/3 session's envelope key (REL-1b) | `cuventransport/connect_udp.go` | landed |
| `cuven/h2-stream-path` | HMAC label of the HTTP/2 stream path | `cuventransport/h2_carrier.go` | landed |
| `cuven/speed-path` | HMAC label of the speed-test path | `cuventransport/speed.go` | landed |
| `cuven/enroll/v1` | HKDF salt of a code's derived values | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll-kid` | HMAC label of a code's key id | `cuvenenroll/derive.go` | landed |
| `cuven/enroll-path` | HMAC label of the enrollment path | `cuvenenroll/derive.go` | landed |
| `cuven/enroll/v1 proof` | HKDF info of the proof key, and the proof's signed context | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll/v1 seal` | HKDF info of the seal key | `cuvenenroll/derive.go`, `DeviceRegistration.swift` | landed |
| `cuven/enroll/v1 response` | HKDF info of the response key | `cuvenenroll/derive.go` | landed |
| `cuven/enroll/v1 sealed` | context of the sealed response | `cuvenenroll/derive.go` | landed |
| `cuven/hy2` | session-cache key label, Hysteria 2 profiles | `mobile/engine.go` | landed |
| `cuven/wg/udp` | session-cache key label, WireGuard raw UDP | `mobile/engine.go` | landed |
| `cuven/wg/https3` | session-cache key label, WireGuard HTTPS carriers | `mobile/engine.go` | landed |
| `EXPORTER-Cuven-HTTP3-Authorization` | TLS exporter of the HTTP/3 carrier's authorization | `cuventransport/connect_udp.go` | landed |
| `EXPORTER-Cuven-HTTP3-WireGuard` | TLS exporter of the HTTP/3 carrier key | `cuventransport/connect_udp.go` | landed |
| `EXPORTER-Cuven-H2-Authorization` | TLS exporter of the HTTP/2 carrier's authorization | `cuventransport/h2_carrier.go` | landed |
| `EXPORTER-Cuven-H2-WireGuard` | TLS exporter of the HTTP/2 carrier key | `cuventransport/h2_carrier.go` | landed |
| `EXPORTER-Cuven-H2-WireGuard-v4` | TLS exporter of a TCP carrier v4 key, with the request value r as context (ENVELOPE-V4 §4.1) | `cuventransport/envelope_v4.go` | landed |
| `cuven/wireguard-envelope/v4` | HKDF info of a v4 request key (HTTPS/3 and TCP) | `cuventransport/envelope_v4.go` | landed |
| `cuven/wireguard-envelope/v4/` | HKDF info prefix of the v4 per-direction keys (`client-to-server`, `server-to-client`) | `cuventransport/envelope_v4.go` | landed |
| `cuven/v4/epoch` | HKDF info prefix of a v4 AES-GCM subkey, followed by the 64-bit epoch (counter >> 23) | `cuventransport/envelope_v4.go` | landed |
| `cuven/h2-auth/v4` | HMAC domain of the TCP carrier v4 bearer (r ‖ HMAC) | `cuventransport/envelope_v4.go` | landed |
| `cuven/rome/tickets/v1` | SHA-256 domain of the Rome ticket export's link digest (hosts, port, SNI, pin, key ID) | `romeclient/tickets.go` | landed |
| `cuven/rome/tickets/v1 export` | HKDF info of the Rome ticket export's sealing key (secret = the link's seed, salt = the link digest; AES-256-GCM) | `romeclient/tickets.go` | landed |
| `EXPORTER-Cuven-Enroll-Authorization` | TLS exporter of enrollment authorization | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Enroll-Hello` | TLS exporter of the enrollment hello | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Enroll-Proof` | TLS exporter of the enrollment proof | `cuvenenroll/derive.go` | landed |
| `EXPORTER-Cuven-Rome-Authorization` | TLS exporter of a Rome type 1 authorization (ROME-v1 §5.2) | `rome/rome.go` | landed |
| `EXPORTER-Cuven-Rome-Ticket` | TLS exporter of a Rome type 2 authorization sent after the handshake | `rome/rome.go` | landed |
| `cuven/rome/1` | Rome exporter context and its prefix | `rome/rome.go` | landed |
| `cuven/rome/authorization/v1` | Prefix of the message a Rome type 1 authorization signs | `rome/rome.go` | landed |
| `cuven/rome/ticket-auth/v1` | Prefix of the HMAC input of a Rome type 2 authorization | `rome/rome.go` | landed |
| `cuven/rome/ticket/v1` | AEAD additional data of a sealed Rome ticket | `rome/rome.go` | landed |
| `EXPORTER-Cuven-Test` | tests only | `chrometls/chrometls_test.go` | landed |
| `cuven/shape` | HKDF info of D12-U6's shared trajectory seed (HTTPS carriers only) | N5, N10 | reserved |
| `cuven/mirage/v1` | HKDF info of D14-P3's `k_dev` | `mirage/token.go` | landed |
| `cuven/flight` | HMAC label varying D15-I2a's flight per relay (key pin ‖ host) | `wg/opening_morph.go` | landed |
| `cuven/hop` | HKDF info prefix of D15-I8's daily hop secret (+ UTC `YYYYMMDD`) | `netpath/hop.go` | landed |
| `cuven/bulletin` | HKDF info of the endpoint bulletin key (D-27) | `bulletin/bulletin.go` | landed |
| `cuven/bulletin-name` | HMAC label of a bulletin's object name | `bulletin/bulletin.go` | landed |
| `cuven/bulletin-sig/v1` | signature context of bulletins (Ed25519), key id = SHA-256 of the public key, first 8 bytes | `bulletin/bulletin.go` | landed |
| `cuven/v4` | HKDF info of D15-I12a's raw UDP post-quantum schedule (root from rk, then the session key) | `cuventransport/pq_raw.go` | landed |
| `cuven/pq-psk` | HKDF info of D15-I12b's PSK' | `pqpsk/pqpsk.go` | landed |
| `cuven/pq-psk/proof` | HKDF info of D15-I12b's proof key (from the device/server DH, salted with the EKM) | `pqpsk/pqpsk.go` | landed |
| `cuven/pq-path` | HMAC label of D15-I12b's rotation route path | `cuventransport/routes_pq.go` | landed |
| `EXPORTER-Cuven-PQ-PSK` | TLS exporter binding a D15-I12b request to its connection | `pqpsk/pqpsk.go` | landed |
| `cuven/dns-probe` | HKDF info of D13-C6's probe key `Kp` | `resolver/probe.go` | landed |
| `cuven/tracker-core` | id of the tracker catalogue's licence notice (D13 §10.2) | lead (docs), N4 | landed |

## 7. Modules (constants: `modules/definitions.go`, `slots`)

Kinds self-register from their kind file's `init` under these slots; only N8 edits the slot table, the order and the
fixed components. The order key orders ModulesList and the exports. Site says where the payload is used. Caps are KiB
of inflated payload in the extension, enforced from W2 at `ModulesActivate` and at import; the extension's total is
≤ 2 MiB compressed and ≤ 4 MiB inflated (KTX). New payload formats need `minCore` 2; BoundsVersion becomes per module
in the manifest (W2).

`sulfur` (Cuven Sulfur, `modules/kind_sulfur.go`) is one package with two heads, each with its own files, site and
cap: names (app, 512 KiB: the domain-risk model and lists) and throttle (ext, 32 KiB). Its cap here covers only the
extension heads; the extension hashes the whole package (transfer limit: every head's cap) but decodes only those.
While active its heads supersede `domain-risk` and `throttle`; at its built-in v1 those two run as before.

<!-- table:modules -->
| Order | ID | Kind | Site | Cap KiB | Owner | Status |
|---|---|---|---|---|---|---|
| 10 | `shaper` | model | ext | 56 | N5, N8 | landed |
| 15 | `sulfur` | model | both | 32 | SULFUR | landed |
| 20 | `domain-risk` | model | app | 0 | N6, N8 | landed |
| 30 | `exemption-guard` | ruleset | both | 64 | N8 | landed |
| 40 | `throttle` | params | ext | 32 | N7, N8 | landed |
| 50 | `tracker-core` | ruleset | both | 1024 | D13-MODULE | reserved |
| 60 | `fingerprint` | params | both | 64 | X10 | reserved |
| 70 | `cover-machine` | params | ext | 64 | WP-KINDS | reserved |
| 80 | `flight-profile` | params | ext | 16 | WP-KINDS | reserved |
| 90 | `selfcheck` | model | ext | 64 | WP-KINDS | reserved |
| 100 | `release` | model | ext | 8 | N11 | reserved |
| 110 | `trackerflow` | model | ext | 128 | N12 | reserved |

## 8. Module status reasons (`ListEntry.Reason`; constants: `modules/registry.go`, codes in `modules/errors.go`)

Statuses stay `builtin`, `active` and `fallback`. The optional `reason` says in one stable word why a module does not
use the version it would otherwise use; it is absent when there is nothing to explain. A fallback's reason is the code
of the refusal that caused it.

<!-- table:reasons -->
| Reason | Meaning | Status |
|---|---|---|
| `notInitialized` | refusal code | landed |
| `unknownModule` | refusal code | landed |
| `tooLarge` | refusal code | landed |
| `format` | refusal code | landed |
| `unknownKey` | refusal code: signed by a key the app does not trust | landed |
| `signature` | refusal code | landed |
| `expired` | refusal code | landed |
| `rollback` | refusal code | landed |
| `noIndex` | refusal code | landed |
| `notInIndex` | refusal code | landed |
| `incompatible` | refusal code: needs a newer core | landed |
| `hash` | refusal code: bytes differ from the signed entry | landed |
| `bounds` | refusal code | landed |
| `requiredCase` | refusal code | landed |
| `notStaged` | refusal code | landed |
| `builtin` | refusal code: at or below the built-in version | landed |
| `storage` | refusal code | landed |
| `verify` | verification failed with an error that has no code | landed |
| `locked` | the extension started before the first unlock and uses built-ins (KTX) | landed |
| `transfer` | the module data did not reach the extension intact (KTX) | landed |

## 9. Security matrix rows (constants: `modules/definitions.go`, `fixedComponents` and `reservedRows`; N8)

One Go list. The registered modules follow as module rows (§7: `cover-machine` joins when it registers). A reserved
row joins `fixedComponents`, with its group and notes, in the release where its component ships; ModulesList never
shows a row for something that does not exist.

<!-- table:rows -->
| Order | ID | Title | Owner | Status |
|---|---|---|---|---|
| 1 | `certificate-pinning` | 证书固定 | — | landed |
| 2 | `envelope-v3` | v3 信封加密 | — | landed |
| 3 | `post-quantum` | 后量子加密 | — | landed |
| 4 | `fail-closed` | 断开时阻止流量 | — | landed |
| 5 | `always-blocked` | 始终阻止的地址 | — | landed |
| 6 | `prevent-bypass` | 防止应用绕过 VPN | — | landed |
| 7 | `lan-blocking` | 阻止局域网访问 | — | landed |
| 8 | `cover-traffic` | 掩护流量 (the fixed cover engine) | WP-CMR | landed |
| 9 | `local-hardening` | 本机加固 | D13-HARDEN | reserved |
| 10 | `tracker-shield` | 追踪器拦截 | D13-GATE | reserved |
| 11 | `encrypted-resolver` | 加密解析 | D13-RESOLVE | reserved |
| 12 | `mirage` | Mirage | X4 | reserved |
| 13 | `pq-forward-secrecy` | 后量子前向安全 | WP-PQ | reserved |
| 14 | `chain-mode` | 链路模式 | WP-CHAIN | reserved |
| 15 | `tunnel-cc` | 隧道拥塞控制 (NewReno · 断路器 · BBRv3 · 自动; D17-E7) | WP-CC | reserved |

## 10. Engine slots (`mobile/engine.go`, ROADMAP16 decision 7; N8)

Fixed by the W0 SEAM commit; every slot exists, empty slots pass every packet (TestOutboundSlotOrder,
TestInboundSlotOrder).

- **Device → tunnel** (`writeFrom`): shield `Intercept` → packet policy (drops the resolver's addresses, DESIGN13 I7)
  → shield `Outbound` → `synedit` (D17-A5, reserved) → connection tracking (`recordOutbound`) → flow detector (`flows.outbound`) → ACK thinning (X8)
  → `tunnel.WritePacket`. The core's own client stack (`writeCore`) skips `Intercept` and `Outbound`.
- **Tunnel → device** (`deliver`): inbound filter (`admit`) → shield `Divert` (the core stack's replies) → `synedit`
  (D17-A5, reserved) → flow detector (`flows.inbound`) → shield `Inbound` → exemption rewrite (`rewriteInbound`).
- Fillers: D13-CORE-INT (the shield's four hooks and the resolver addresses), X8 (`*ackthin.Thinner`, landed: off by default, 实验性), N5 (policy lines of
  the shaper, if any), D17-A5 (`*synedit.Editor`, `core/internal/synedit`, built; decide wires the slot). WriteBatch
  stays allocation-free (TestWriteBatchDoesNotAllocate).
- D17-A5's pinned constants (`internal/synedit`): `MSSLow4` = 1112 and `MSSLow6` = 1092, the clamped MSS of a device
  SYN or an inbound SYN-ACK (a full-size segment, padded to 16 by WireGuard, fits one DATAGRAM on a 1280-byte QUIC
  path: envelope 1231 ≤ 1238; TestConstantsFit derives them); `FullEnvelope` = 1359 (1280 + 32 + 47), below which a
  direction's limit engages it.
  Changing a value is a new row, never an edit (a site may learn which constant a client uses).

## 11. Ledgers (lead-owned)

The extension's budgets per design, above the baseline B0. B0 is measured first, on the oldest supported iPhone with
诊断 › 扩展资源 (device gate B0, §4 of ROADMAP16); every lane fills its own line with a measurement and a benchmark
against its allotment. Memory in MiB only.

### 11.1 Memory (MiB above B0)

<!-- table:memory -->
| Line | Allotment | Measured | Gate |
|---|---|---|---|
| DESIGN13 | 2.0 | resolver steady ≤ 0.53 (≤ 1.00 with 分散解析), host-measured worst of runs; shield and C9 not yet | fails at 2.0; D13-G4 is this ledger's device check. The parts' bounded sum (≈ 2.5–2.85) exceeds 2.0, so they fit only at typical load; the resolver's bounded worst case (≤ 1.62, ≤ 2.10 with three presets) counts against the peak line. The parts at their bounds: ≈ 2.6–3.1 |
| DESIGN12 | 0.5 | — | — |
| DESIGN14 | 0.75 | — | — |
| DESIGN15 | 0.75 | — | — |
| total steady | 4.0 | — | — |
| peak | 8.0 | — | KTX import, P6 overlap, two-stack transitions, the resolver's bounded worst case (≤ 2.10), pending dial-first connects (≤ 0.65 at the 96 cap, only with 连接前先确认目标 on); the TCP carrier's download window, the largest buffer a relay can fill, is 4 MiB (`TCPCarrierWindow`, 8 MiB before; 2, 4 and 8 MiB measured equal in goodput, handoff edge.md), so R4's worst case during a QUIC/TCP overlap (≈ 11.5 MiB at 8 MiB) falls by 4 MiB; the HTTPS/3 carrier's receive windows, raised after the 200 (hs A, patch 22: 2 MiB stream / 2.5 MiB connection, auto-tuned to at most 4 / 5 MiB), add up to 5 MiB per carrier, 10 MiB with two overlapping (was 2 MiB), so +8 MiB: ≈ 15.5 MiB in theory for the overlap. In practice what can be held is about the relay's congestion window (0.2–0.4 MiB at 20 Mbit/s, 80 ms) plus the capsule backlog bound (handoff hs.md, HTTPS/3 throughput); not measured on a device |
| W0 contracts | 0 | 0 (no new state: empty slots, constants) | — |
| W1 safety | 0 | 0 steady (no new state); `ReadMemory` 56 B in 2 allocations per 监控 reply, garbage at once | — |

Ceilings: `phys_footprint` p99 ≤ 40 MiB; live Go heap ≤ 24 MiB (the core's soft limit is 32 MiB). Rules: no P6
rotation while the capsule fallback is active; utls or cuventls and x/net or h2lite are never both instantiated for
one connection; hop sockets keep default socket buffers until measured. B0: not measured yet (needs a device); since W1
it is read on the device in 诊断 › 扩展资源 (footprint, ledger peak, headroom to the system limit, live Go heap), whose
拷贝 text the owner sends back.

### 11.2 CPU (µs per packet at 平衡, against BENCH7's 36 µs)

<!-- table:cpu -->
| Line | Allotment | Measured | Note |
|---|---|---|---|
| DESIGN13 | 0.5 | — | fast path, U9b counting inside |
| DESIGN12 | 0.3 | — | U1 0.15, U10 0.02 |
| DESIGN14 | 0.5 | — | patch 11, wire policy, ackthin |
| DESIGN15 | 0.4 | — | CMR events |
| reserve | 0.1 | — | — |
| total | 1.8 | — | 5 % of 36 µs |
| W0 contracts | 0 | ≤ 0.003 | empty slots and `quiet()`: BenchmarkEngineWriteBatch/ReadBatch within one standard deviation of 9827cba |
| W1 floor | 0 | 0 | the interim floor costs what the v1 network did (2.1–2.5 µs per upstream envelope, 0 allocs, BenchmarkNeuralTargetSize), only under the opt-in EXP switch; replaced by U1 in W3 |

### 11.3 Data (per direction; `cover/budget.go`, WP-CMR)

One report tags every non-payload byte by source: U1, U5, U6, morph, CMR, P5, P8; the 混淆强度 hint shows its total.
FEC (D19-LOSSY-1, reserved: repair symbols and bounded retransmissions) is its own tag, outside the 混淆 caps: it is
charged to the outer congestion window, shown on its own, and a FOCI cell must show offered bytes do not rise under
injected loss. DUP (D19-LOSSY-E: the copies of flow-start messages, both directions) is another tag outside the 混淆
caps, capped at 3 % of the bytes sent plus 16 KiB in each direction; counted by `wg.Tunnel.FlowDuplicates` and
`FlowDuplicateBytes` (client; the copies are sealed outside the 混淆 layer, which neither holds nor counts them) and
`cuventransport.FlowDupCopies` (relay). Copies go 8–15 ms after their originals and the burst-tail gap is 4–8 ms, both
drawn uniformly per copy or burst, and each copy gets its own envelope padding. The remaining tell: a second datagram
of about the original's size within 8–15 ms after handshakes, flow starts, burst ends and (relay) the first data after
50 ms of downstream silence. The client sends no copy while its 混淆 level 2 delay line holds data, since a copy sealed
outside the delay line could leave before its delayed original (the relay's delay line takes a message before the
duplicator sees it, so the relay copies only what it sends undelayed). LOSSY-E stays off and 实验性 until a classifier
cell shows it is no worse.
Split (`spl`, D19 option C, reserved) adds no bytes beyond a second envelope's overhead and padding per split
message (not tagged: it is payload). Its tell: a full-size piece followed by a short one, each padded per policy,
sent back to back about once per full-size packet, only when a sealed Data envelope exceeds the room (paths under
about 1446 B, and during PMTUD). The padding blurs the short piece's size but not the pairing or the timing; the
same class of tell as datagram size today. Nothing is stored; `SplitsIncomplete` is an in-memory counter.
Caps over today: 关闭 0, 平衡 ≤ +4 %, 强 ≤ +12 %. U1 keeps its own β budget (theorem precondition P1), sized inside
the cap. Low Data Mode turns off U1/U5/U6 identity, morph, new machines, P6, P8 and hop probing.

<!-- table:data -->
| Level | Cap over today | Measured |
|---|---|---|
| 关闭 | 0 % | — |
| 平衡 | 4 % | — |
| 强 | 12 % | — |
