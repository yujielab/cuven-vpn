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

## DESIGN19 PRIV-1 (the rotation inside the carrier connection)

PRIV-1 changes where the rotation request travels (one more request on the carrier's own TLS or QUIC connection,
padded to 1280 bytes, behind a hybrid X25519MLKEM768 handshake), not what is computed. The model already lets the
attacker choose the exporter EKM, which covers any connection the request rides, so `i12b.pv` holds for it
unchanged. What the in-carrier path adds is outside a symbolic model and is tested instead: that the exporter and
the bearer come from the connection the request travels on (`wg/pq_carrier.go`, TestPQRotationInCarrier), the
padding (pqpsk/padding.go, FuzzUnpad), and that `PQInCarrierOnly` never falls back (TestPQRotationInCarrierOnly).

# Formal model of DESIGN15 I12a

`i12a.pv` models the hybrid key schedule of raw UDP envelopes (`cuventransport/pq_raw.go`): PQInit and PQAck under
the static relay key, then `k = HKDF(root ‖ ss_x25519 ‖ ss_mlkem, SHA-256(PQInit ‖ PQAck), "cuven/v4")`. Phase 1
gives the attacker the relay key and every X25519 secret of phase 0 (a later quantum computer); ML-KEM-768 is ideal.
Every query must print `is true`:

1. `attacker(payload)`: what the session carries under k stays secret after that compromise, so forward secrecy
   rests on ML-KEM-768 alone against a quantum recorder (and on either primitive against a classical one).
2. `ClientKey ==> RelayKey`: the client uses a key only when the relay derived the same key from the same PQInit
   and PQAck; before the compromise only a holder of the relay key can seal either envelope.

`mutants/i12a-no-kem.pv` derives k without ss_mlkem; query 1 is false. `mutants/i12a-no-echo.pv` drops the
client's check of the ack's echo; query 2 is false.

Limits: ML-KEM decapsulation uses implicit rejection (a foreign ciphertext yields an unrelated secret, never a
failure), as ML-KEM-768 does, so query 2 rests on the echo check and not on a decapsulation failure. A holder of the relay key in phase 0 can be an active man in the middle, as the code's comment states (the
model does not claim otherwise: query 2 is about phase 0 without the key). The correspondence is non-injective, the
fragmenting of PQInit and the echo's 16-byte truncation are not modelled, and "cuven/v4" names two derivations whose
inputs differ (the root's ikm is the relay key, k's is the concatenation), which the random-oracle model treats as
separate.

The CI job that runs it is the lead's (`.github/workflows/ci.yml`, `Formal models (ProVerif)`). The revert query
and the mutants were not run in the wire session: building ProVerif from source was not allowed there.
