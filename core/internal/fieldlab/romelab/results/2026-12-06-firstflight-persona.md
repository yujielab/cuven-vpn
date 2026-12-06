# First flight with a browser persona (ROME-v1 §4.4), 2026-12-06

The owner chose the first-flight shaping specification as Rome's own privacy measure: the client's first flight is a
current browser's. This file measures what the lab client's carrier Q first flight looks like with
`-persona core/chrometls/persona/testdata/chromium-158-loopback.json`. That persona was compiled by `cuven-fpc` from 60
captured Chromium 158 first flights. The same cell measures the lab client's stock first flight and Hysteria 2's.

Passive observer on the bridge (package D's `TestFirstFlight`, 3 runs per row, a fresh bridge and fresh processes
each; relay and lab client of this commit):

| Row | First packet | ClientHello readable (packets) | Server name in the first packet's CRYPTO data read in offset order | Groups offered | Key shares | ECH extension |
|---|---|---|---|---|---|---|
| Rome, carrier Q, lab client (stock quic-go hello) | UDP, 1280 bytes | yes (2) | 0 of 3 | X25519MLKEM768 | X25519MLKEM768 | no |
| **Rome, carrier Q, lab client with the Chromium 158 persona** | UDP, 1250 bytes | yes (2) | 2 of 3 | X25519MLKEM768, X25519, P-256, P-384 | X25519MLKEM768, X25519 | no |
| Rome, carrier T, lab client | TCP, 1448 bytes | yes (2) | — | X25519MLKEM768 | X25519MLKEM768 | no |
| Hysteria 2 (official client) | UDP, 1250 bytes | yes (2) | 0 of 3 | X25519MLKEM768, X25519, P-256, P-384 | X25519MLKEM768, X25519 | yes |
| Hysteria 2 with Salamander | UDP, 1258 bytes, does not open as a QUIC Initial | no | — | — | — | — |

In every Rome row the server selected X25519MLKEM768.

- **What the persona changes.**
  - The hello's groups, key shares, extensions and transport parameters are the captured browser's.
  - The Initials are 1250 bytes, and the ClientHello is cut into pieces in random order with PINGs and PADDING.
  - The stock lab client offered only X25519MLKEM768. No browser or common library sends that, so it is a mark of its
    own.
- **What it does not change.**
  - An observer that reassembles the two Initials still reads the server name, in every row that opens as QUIC.
  - The Chromium layout puts the name at a random place, so a reader of the first packet in offset order found it in 2
    of 3 flights.
  - quic-go's own scrambling, which the stock lab client and Hysteria 2 both use, cuts the name deliberately: 0 of 3.
    No browser does that, so the scrambling is itself a mark.
- **ECH:** the Chromium 158 QUIC capture carries no ECH extension, so the persona sends none. Hysteria 2's Go client
  sends one.
- **Server conformance:** `TestRomeChromeFirstFlight` (`core/cuventransport/rome_firstflight_test.go`) dials the Rome
  relay with this persona. The ClientHello is complete only with the second datagram, and key login, a session and a
  flow follow.

Raw data: `after-improvements/probes-firstflight-persona.json`. Command: `core/internal/fieldlab/romelab/probes/run.sh
/tmp/romelab-bin -test.run '^TestFirstFlight$'` with `ROMELAB_OUT_DIR`. The 0-RTT replay part of that test ran as
well. Its rows are in the JSON and match section 4.2 (b) of `2026-12-06-probes.md`.
