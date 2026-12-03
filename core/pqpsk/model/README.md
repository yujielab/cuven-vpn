# Formal model of DESIGN15 I12b

`i12b.pv` models the post-quantum pre-shared key rotation of package `pqpsk` in ProVerif (a test tool, never
shipped). Run `proverif i12b.pv`; every query must print `is true`:

1. `attacker(payload)`: what the device sends under PSK' stays secret even after the attacker learns the static
   pre-shared key and both long-term WireGuard keys (phase 1), so the rotation gives forward secrecy.
2. `HelperSet ==> DeviceRequested`: the helper sets a key only for a request the device made; a relay (which
   chooses the exporter here) cannot forge or retarget one.
3. `DeviceUses ==> HelperSet`: the device uses a key only when the helper set the same one (the WireGuard
   handshake is modelled as the helper's key confirmation MAC).
4. `HelperReverted ==> DeviceRequestedRevert`: the helper reverts only for an `OpRevert` request the device made,
   and the key it restores is the device's own static pre-shared key, so a revert never leaves the helper with a
   key the device does not hold.

`mutants/` holds deliberately broken copies; `scripts/check-models.sh` requires each to have a false query, which
shows the queries above can fail at all:

- `no-kem.pv`: PSK' without the ML-KEM secret `ss`; query 1 (forward secrecy) is false.
- `no-proof-check.pv`: the helper rotates without checking the proof; query 2 is false.
- `no-revert-proof.pv`: the helper reverts without checking the proof; query 4 is false.

Limits of the model, stated so nobody reads more into it: the exporter is chosen by the attacker (a compromised
relay), so it shows nothing about binding a request to its TLS connection, and the correspondences are
non-injective (a captured request can be replayed to the helper, which only rotates the key again: a denial of
service, never a disclosure). Two reverts are not modelled because they take no device proof and only restore
the static key: the stale sweep, and the relay's "revert all" (`pqpsk.RevertAllLine`), which the relay sends at
startup with rotation off and which any local user the helper admits (the relay user included) can send. Query 4
covers `OpRevert` only; the unmodelled paths can end a device's PQ session (it rotates again), never leave the
helper on a key the device lacks. That a lost answer leaves the helper on a key the device never received is an availability matter (the
attacker can always drop messages), handled by the rotation burst and the stale sweep and tested by
TestStorePQChaos and `scripts/vps/test/pq-chaos.sh`, not by this model. Key confirmation is an explicit MAC
standing in for the WireGuard handshake.

The CI job that runs it is the lead's (`.github/workflows/ci.yml`, `Formal models (ProVerif)`). The revert query
and the mutants were not run in the wire session: building ProVerif from source was not allowed there.
