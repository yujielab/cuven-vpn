# D14-R1 (X11): QUIC handshake hiding — status

Track hs, ROADMAP16 W6 BOOT. ROADMAP16 says: dropped unless its hard gate passes. **Not built in this pass.**

## What R1 is

Carry the QUIC Initial and Handshake packets as capsules over the already open TCP carrier, inject them into the
relay's quic-go through a PacketConn wrapper under a synthetic address per authorized carrier, then migrate the
connection to UDP, so only short-header packets ever appear on UDP. It hides the QUIC fingerprint, not the SNI.

## Why it is not built yet

1. **Its hard gate cannot be measured here.** The gate is an encapsulated-handshake true-positive rate no higher
   than today's TCP opening, and an allow-list emulator that does not rate the Initial-less UDP flow worse than today.
   Both need the Adversary Lab's `classify` and emulators (WP-LAB, X0), which have not landed.
2. **It depends on the opening scheduler** (`wg/opening.go`, WP-OPEN, agile track): the bootstrap is one more thing
   sent at the opening and must be scheduled with morph, coalescing and cover startup, never stacked.
3. **The case for it is weaker than when it was planned.** The persona work in this track already gives the QUIC
   Initials a captured browser's shape (Chromium 158: hello, transport parameters and chaos-protected first flight,
   see `core/chrometls/persona/testdata/README.md`). R1 would hide that handshake entirely, at the cost of a nested
   handshake inside TLS (the detector of Xue et al., USENIX Security 2024) and a flow without Initials, which no
   browser produces. Which is less separable is exactly what the gate measures.

## What exists that R1 would build on

- quic-go patch 10 (server ClientHello tap) and patch 16 (server TLS driver): the relay can already choose per
  connection how a handshake is served.
- The NEG bit `boot` (5) is reserved in `core/REGISTRY.md`.

## To resume

When WP-LAB's classifier and WP-OPEN's scheduler have landed: build the client bootstrap (`wg/bootstrap_h3.go`) and the
relay injector (`cuventransport/bootstrap_relay.go`) behind `boot`, run the gate, and keep R1 only if it passes.
