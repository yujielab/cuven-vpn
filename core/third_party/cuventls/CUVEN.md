# cuventls: Cuven's fork of Go's crypto/tls

DESIGN14 P1 stage B (D15-I3 stage 2), steward X1. This directory is Go 1.26.11's `src/crypto/tls` (BSD licence, see
LICENSE), package `cuventls`, inside the core module. It exists so that Cuven has one auditable TLS state machine for the
client and the relay, with the hooks a persona and Mirage need, and so that the third-party presets of uTLS can go. It is
**not used by any carrier yet**: it ships experimental per carrier, and becomes the default only after the gates below.
Until then it is not even linked into a shipping build: chrometls's stage B (`stageb.go`, `quic_stageb.go`) builds only
with the `cuvenstageb` tag, and without it a request for stage B refuses the handshake (never uTLS or stock in its place);
`chrometls.TestShippingBuildLinksNoStageBNorAdvlab` checks that `core/mobile` (host and iOS) links neither cuventls nor
advlab. A template may list TLS 1.2 suites crypto/tls does not offer (RSA key exchange) advertise-only: a server that
picks one, or any suite outside what crypto/tls would offer from the configuration, fails the handshake.

## How it was made

1. The non-test files of `src/crypto/tls` from the Go toolchain named in `UPSTREAM.txt` (one SHA-256 per file), without
   `generate_cert.go`, `defaults_boring.go` and `defaults_fips140.go`.
2. `crypto/internal/fips140/tls13` and `tls12` copied to `internal/tls13` and `internal/tls12`, on the public
   `crypto/hkdf` and `crypto/hmac` (the FIPS service-indicator calls removed).
3. Imports a package outside GOROOT cannot use are replaced by `cuven_shims.go`, keeping crypto/tls's defaults:
   - `internal/godebug`: every setting reads as unset, so the defaults are fixed (no GODEBUG knobs);
   - `crypto/tls/internal/fips140tls`: FIPS 140-3 mode is never required (cuventls has no FIPS mode);
   - `crypto/internal/boring`: never enabled; `internal/byteorder`: encoding/binary;
   - `internal/cpu`: `golang.org/x/sys/cpu` (AES-GCM hardware detection for suite order);
   - `crypto/internal/fips140/aes/gcm`'s TLS wrappers: `cipher.NewGCM` (the wrappers only enforce FIPS nonce rules;
     the record layer's own sequence numbers make nonces unique).
4. `//go:linkname` push directives removed; package renamed; gofmt.

## Tests

Go's own crypto/tls tests run against the fork (`go test ./third_party/cuventls`), with the recorded handshakes in
`testdata`. Not carried over: `fips140_test.go` (no FIPS mode), `bogo_shim_test.go` (the BoringSSL BoGo runner needs
the network; BoGo-style interop is a separate stage B gate, not run yet), `link_test.go` and `example_test.go`. Cases
that flip a GODEBUG setting are skipped (no GODEBUG knobs), as are FIPS-mode subtests and the two that need external
network.

`TestUpstreamUnchanged` fails when the toolchain's crypto/tls differs from `UPSTREAM.txt`: a Go security release that
touches crypto/tls fails CI until the fork is redone.

## Cuven changes

| Change | Files | What |
|---|---|---|
| ClientHello template | `cuven_hello.go` (new), `handshake_messages.go`, `handshake_client.go`, `common.go` | `Config.HelloTemplate` lays out each ClientHello: suite and extension order with GREASE, the lists of supported_groups, signature_algorithms, supported_versions and key_share from the template, bodies for the extensions crypto/tls does not produce (GREASE, ALPS, compress_certificate, GREASE-ECH; BoringSSL-style padding computed). crypto/tls's own extensions keep its encoding; a template that drops one, overrides one, offers a version the Config does not allow or a key share that was not generated fails the handshake. core/chrometls `TemplateFor` compiles a persona into it; with the built-in persona the hello matches uTLS's HelloChrome_133 extension for extension (`TestStageBHelloMatchesHelloChrome133`), and it handshakes and resumes against crypto/tls |
| client_random | `cuven_random.go` (new), `handshake_client.go`, `common.go` | `Config.ClientRandom` chooses client_random from the whole ClientHello handshake message as built, its random zeroed; PSK binders, if any, are stale there and recomputed over the final hello afterwards, so the hook binds only up to the binders (as `mirage.Digest` does). Not with ECH. Tested on TCP (fresh, resumed) and on QUIC, where quic-go patch 10's server tap reads the token (the Mirage-on-QUIC path) |
| TLS 1.2-only extensions | `cuven_hello.go` | a TLS 1.3-only template may leave out ec_point_formats, renegotiation_info, extended_master_secret and session_ticket |
| HelloRetryRequest | `cuven_hello.go`, `handshake_client_tls13.go`, `handshake_messages.go` | after an HRR for a group the second hello carries only the requested share (no GREASE share, as BoringSSL and as servers require); an HRR cookie, which a template taken from first hellos has no place for, goes last before pre_shared_key |
| Advertised-only signature schemes | `key_agreement.go` | a template may advertise schemes this stack does not verify (ML-DSA, SHA-1, as Chromium does). TLS 1.3 already verifies CertificateVerify only against crypto/tls's own list; a TLS 1.2 ServerKeyExchange is now checked against it too, so a server picking such a scheme fails the handshake. Tested with a server forced to sign or label with one (`testingOnlyRelabelSignature`, test-only) |
| TLS 1.2 tickets | `cuven_hello.go`, `handshake_client.go` | a template's empty session_ticket asks a TLS 1.2 server for a ticket: it is accepted, and kept only with a session cache |

core/chrometls drives it on QUIC too (`QUICOptions.StageB`, `SetQUICStageB`, off): it reports the negotiated group,
which uTLS cannot, and carries client_random.

Planned, each marked `// Cuven:` and listed here: record cut and record padding control, a buffer
zeroing option and a DoH-usable client configuration (ROADMAP16 decision 26), and the server hooks P4 needs
(NewSessionTicket count). quic-go patch 16 will drive it as the relay's server TLS stack.

## Gates before any carrier uses it by default (ROADMAP16 W6)

Full crypto/tls test suite (here), BoGo-style interop (not run), structural parity with the persona against uTLS (here, TCP; QUIC not yet), the Go
security-release check (here), then uTLS is removed.

## Updating

When `TestUpstreamUnchanged` fails: copy the new `src/crypto/tls` the same way (steps 1–4), re-apply every `// Cuven:`
change, refresh `UPSTREAM.txt`, run the tests.
