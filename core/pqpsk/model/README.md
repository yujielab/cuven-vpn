# Formal model of DESIGN15 I12b

`i12b.pv` models the post-quantum pre-shared key rotation of package `pqpsk` in ProVerif (a test tool, never
shipped). Run `proverif i12b.pv`; every query must print `is true`:

1. `attacker(payload)`: what the device sends under PSK' stays secret even after the attacker learns the static
   pre-shared key and both long-term WireGuard keys (phase 1), so the rotation gives forward secrecy.
2. `HelperSet ==> DeviceRequested`: the helper sets a key only for a request the device made; a relay (which
   chooses the exporter here) cannot forge or retarget one.
3. `DeviceUses ==> HelperSet`: the device uses a key only when the helper set the same one (the WireGuard
   handshake is modelled as the helper's key confirmation MAC).

The CI job that runs it is the lead's (`.github/workflows/ci.yml`). It was not run in the wire session: building
ProVerif from source was not allowed there.
