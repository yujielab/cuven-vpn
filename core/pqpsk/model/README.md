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

# Formal model of DESIGN19 REL-1b (快速恢复连接)

`rel1b-early.pv` models the replay defence of the HTTPS/3 carrier's 0-RTT resume (protocol v2 in
`docs/roadmap/handoff/hs.md` §REL-1b). Run `proverif rel1b-early.pv`; every query must print `is true`.
The attacker replays any message any number of times, to any relay process, and holds tickets of its own, but
not the relay key. A relay restart is a new relay process with a fresh ticket key and an empty cache.

1. `inj-event(SessionCreated(cid, n)) ==> inj-event(Begin(cid, n))`: every relay session is an honest client's
   early request, one session per request. A replayed first flight, to the same process or after a restart,
   creates no second session.
2. `Forward(cid, n, p) ==> Sent(cid, n, p)`: WireGuard gets only what the client sent in that session; the early
   codec key (salted with the nonce) keeps envelopes from moving between sessions.
3. `Forward(cid, n, p) ==> SessionCreated(cid, n)`: nothing is forwarded outside a created session.
4. `attacker(probe_secret)`: the early codec keeps the first envelope secret.

Mutants, each refuted:

- `mutants/rel1b-no-freshness.pv`: no nonce cache; query 1 is false.
- `mutants/rel1b-codec-without-nonce.pv`: the codec salt omits the nonce; query 2 is false.
- `mutants/rel1b-no-tag-check.pv`: the tag is not checked; query 1 is false (the attacker's own ticket).
- `mutants/rel1b-persisted-ticket-key.pv`: the ticket key outlives a restart, the cache does not; query 1 is false.
- `mutants/rel1b-ticket-outlives-cache.pv`: a ticket is accepted one epoch after the cache forgot its epoch (R4's wall-clock bug, or a cache shorter than the ticket window); query 1 is false.

Limits of the model. ProVerif cannot express an atomic check-and-insert in a table, so the freshness cache is a
restriction: within one relay process and one epoch a nonce passes at most once. The code makes that true with a
mutex and insert-if-absent. ProVerif has no clock, so time is two epochs (phases): the cache forgets at the
boundary and a ticket carries early data only in the epoch it was issued in. That stands for the code's bounds: a
ticket carries early data within 10 minutes of issue, measured on the monotonic clock since the relay process
started, and the caches keep each entry 20 minutes, so a ticket young enough to be accepted is always still
remembered (TestEarlyTicketAdmission, TestOnceCache). The mutant where a ticket outlives the cache by an epoch
fails, which is the bug a wall-clock age check had. Nothing in the model depends on the
single-use ticket check either, which is defence in depth. A full cache is not modelled: it answers 425, and the
client redoes the request in 1-RTT with today's exporter-bound authorization, outside this model. TLS 1.3 is
abstracted to a ticket that encrypts the resumption secret under the process's ticket key, and an early key
derived from it and the ClientHello random. TLS's own properties (its handshake, the transcript, the 1-RTT keys)
are assumed, not modelled. Replay within a session is the envelope codec's sliding window, so query 2 is
non-injective. Another holder of the same relay key is trusted, as on the 1-RTT path: the attacker holds no relay key. Whether a relay key belongs to one device or to every device enrolled with one code is a deployment fact the model does not settle (enrollment derives a relay key per code, cuvenenroll); where devices share one, either can forge the other's early request, exactly as it can its 1-RTT one. Query 4 (secrecy of the first envelope) rests on the relay key's secrecy alone (the early codec key is HKDF(relay key, nonce, …) and the relay key never leaks in the model); it is not forward secrecy, which 0-RTT data does not have. The code salts the early codec with nonce ‖ stream ID; the model uses the nonce only, which already makes each session's key unique (query 2). Not modelled: the 425 path and the 1-RTT redo, and the teardown of a session whose handshake never completes; the relay in the model forwards at 0.5-RTT with no Finished at all, the conservative side. The model keeps the early codec for the whole session; the code moves both sides to the TLS-exporter-bound codec once the handshake completes (`Codec.Upgrade`) and then refuses the early key, which only narrows what query 2 allows. 0-RTT data has no forward secrecy (its keys come from the resumption secret), which the model does not claim. ProVerif 2.05 prints the
results of a model with a restriction as ` - Query …`, which `scripts/check-models.sh` now accepts.
