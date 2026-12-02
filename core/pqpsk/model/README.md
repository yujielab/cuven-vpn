# Formal model of DESIGN15 I12b

`i12b.pv` models the post-quantum pre-shared key rotation of package `pqpsk` in ProVerif (a test tool, never
shipped). Run `proverif i12b.pv`; every query must print `is true`:

1. `attacker(payload)`: what the device sends under PSK' stays secret even after the attacker learns the static
   pre-shared key and both long-term WireGuard keys (phase 1), so the rotation gives forward secrecy.
2. `HelperSet ==> DeviceRequested`: the helper sets a key only for a request the device made; a relay (which
   chooses the exporter here) cannot forge or retarget one.
3. `DeviceUses ==> HelperSet`: the device uses a key only when the helper set the same one (the WireGuard
   handshake is modelled as the helper's key confirmation MAC).

Limits of the model, stated so nobody reads more into it: the exporter is chosen by the attacker (a compromised
relay), so it shows nothing about binding a request to its TLS connection, and the correspondences are
non-injective (a captured request can be replayed to the helper, which only rotates the key again: a denial of
service, never a disclosure). Reverts (`OpRevert`, the stale sweep) are not modelled. Key confirmation is an
explicit MAC standing in for the WireGuard handshake.

The CI job that runs it is the lead's (`.github/workflows/ci.yml`). It was not run in the wire session: building
ProVerif from source was not allowed there.
