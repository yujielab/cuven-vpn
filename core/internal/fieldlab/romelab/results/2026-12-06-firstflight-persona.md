# First flight with a browser persona (ROME-v1 §4.4), 2026-12-06

The owner chose the first-flight shaping specification as Rome's own privacy measure: the client's first flight is a
current browser's. This file measures what the lab client's carrier Q first flight looks like with
`-persona core/chrometls/persona/testdata/chromium-158-loopback.json`. That persona was compiled by `cuven-fpc` from 60
captured Chromium 158 first flights. The same cell measures the lab client's stock first flight and Hysteria 2's.

Passive observer on the bridge: package D's `TestFirstFlight`, 3 runs per row, a fresh bridge and fresh processes for
each. The relay and lab client were built from 36e6506 with this change not yet committed (`+dirty` in the raw data);
it was committed as a947ce1.

| Row | First packet | ClientHello readable (packets) | Server name in the first packet's bytes from offset 0 | Groups offered | Key shares | ECH extension |
|---|---|---|---|---|---|---|
| Rome, carrier Q, lab client (stock quic-go hello) | UDP, 1280 bytes | yes (2) | 0 of 3 | X25519MLKEM768 | X25519MLKEM768 | no |
| **Rome, carrier Q, lab client with the Chromium 158 persona** | UDP, 1250 bytes | yes (2) | 2 of 3 | X25519MLKEM768, X25519, P-256, P-384 | X25519MLKEM768, X25519 | no |
| Rome, carrier T, lab client | TCP, 1448 bytes | yes (2) | — | X25519MLKEM768 | X25519MLKEM768 | no |
| Hysteria 2 (official client) | UDP, 1250 bytes | yes (2) | 0 of 3 | X25519MLKEM768, X25519, P-256, P-384 | X25519MLKEM768, X25519 | yes |
| Hysteria 2 with Salamander | UDP, 1258 bytes, does not open as a QUIC Initial | no | — | — | — | — |

In every Rome row the server selected X25519MLKEM768.

**Chromium 158's own first flights.** The 60 captured flights in `core/testdata/personas/chromium-158-quic-flights.jsonl`
were opened the same way:

- every flight is two 1250-byte Initials;
- the first packet carries the hello's first 55–86 bytes and its last 759–796 bytes, the second one contiguous middle
  range;
- the server name is in the first packet in 36 of 60 flights, and in its bytes from offset 0 in 3 of 60.

What the persona changes:

- The stock lab client offered X25519MLKEM768 alone. No browser or common library does that, so it is a mark of its
  own. The persona's groups and key shares are Chromium's.
- Its Initials are 1250 bytes, two per flight, with the ClientHello cut into pieces in random order with PINGs and
  PADDING.

What it does not change, or not yet:

- It does not reproduce Chromium's layout. It places pieces in random packets, so the first packet often lacks offset
  0; Chromium's always carries the head and the tail.
- `core/testdata/personas/README.md` measures the persona against Chromium at 60 flights a side and keeps it
  experimental:
  - transport parameters: AUC 1.00;
  - Initial packetization: AUC 1.00;
  - hello: AUC 0.85–0.93.
- An observer that reassembles the two Initials reads the server name in every row that opens as QUIC.
- quic-go's own scrambling, used by the stock lab client and by Hysteria 2, cut the name out of the first packet's
  offset-0 bytes in all 3 runs, which Chromium does not do (3 of 60 there).
- ECH: neither the captured Chromium 158 QUIC hello nor the persona carries an ECH extension. Hysteria 2's Go client
  sends one.

**Server conformance:** `TestRomeChromeFirstFlight` (`core/cuventransport/rome_firstflight_test.go`) dials the Rome relay
with this persona. The ClientHello is complete only with the second datagram, and key login, a session and a flow
follow. It shows that the server takes such a flight, not that the persona looks like Chromium.

Raw data: `after-improvements/probes-firstflight-persona.json`. Command: `core/internal/fieldlab/romelab/probes/run.sh
/tmp/romelab-bin -test.run '^TestFirstFlight$'` with `ROMELAB_OUT_DIR`.

The 0-RTT replay part of the test ran as well. Its rows are in the JSON. Section 4.2 (b)'s conclusion of
`2026-12-06-probes.md` holds: no replay opened a connection at the sink. The datagram sizes differ slightly from the
ranges stated there: one 94-byte answer, and 0-RTT datagrams of 49–57 and 299–309 bytes.
