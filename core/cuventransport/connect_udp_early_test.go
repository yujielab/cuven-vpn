package cuventransport

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

func earlyTestKey() []byte { return bytes.Repeat([]byte{7}, KeySize) }

func TestHTTPS3EarlyAuthorization(t *testing.T) {
	key := earlyTestKey()
	nonce := [EarlyNonceSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	const client = "v=1; s=abc; n=8"
	value, err := HTTPS3EarlyAuthorization(key, nonce, client)
	if err != nil {
		t.Fatal(err)
	}
	if !IsHTTPS3EarlyAuthorization(value) {
		t.Fatalf("%q is not the early form", value)
	}
	got, err := VerifyHTTPS3EarlyAuthorization(key, value, client)
	if err != nil || got != nonce {
		t.Fatalf("verify: %x, %v", got, err)
	}
	other := bytes.Repeat([]byte{8}, KeySize)
	if _, err := VerifyHTTPS3EarlyAuthorization(other, value, client); err == nil {
		t.Fatal("another relay key verified")
	}
	if _, err := VerifyHTTPS3EarlyAuthorization(key, value, client+"x"); err == nil {
		t.Fatal("another Cuven-Client value verified")
	}
	if _, err := VerifyHTTPS3EarlyAuthorization(key, value, ""); err == nil {
		t.Fatal("no Cuven-Client value verified")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(value, "Bearer "))
	for i := range raw {
		flipped := bytes.Clone(raw)
		flipped[i] ^= 1
		if _, err := VerifyHTTPS3EarlyAuthorization(key, "Bearer "+base64.RawURLEncoding.EncodeToString(flipped), client); err == nil {
			t.Fatalf("a flipped byte %d verified", i)
		}
	}
	for _, bad := range []string{"", "Bearer", "Bearer ", "bearer " + value[7:], value + "A", value[:len(value)-1], "Basic " + value[7:],
		"Bearer " + strings.Repeat("!", len(value)-7)} {
		if _, err := VerifyHTTPS3EarlyAuthorization(key, bad, client); err == nil {
			t.Fatalf("%q verified", bad)
		}
	}
	if _, err := HTTPS3EarlyAuthorization(make([]byte, KeySize), nonce, client); err == nil {
		t.Fatal("a zero key signed")
	}
	// Fixed vector, for the relay and the formal model.
	const want = "Bearer AQIDBAUGBwgJCgsMDQ4PEJlIAdz1lFmXwRLN2gnuxlyb3e_CVM3rN_pAdUBmzsX0"
	if value != want {
		t.Fatalf("encoding changed: %q", value)
	}
}

// The 1-RTT bearer value (32 bytes, from the exporter) is never taken for the early form, and the other way round.
func TestHTTPS3EarlyAuthorizationForms(t *testing.T) {
	key := earlyTestKey()
	session := TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13, NegotiatedProtocol: "h3",
		ExportKeyingMaterial: func(label string, context []byte, n int) ([]byte, error) { return bytes.Repeat([]byte{3}, n), nil }}
	full, err := HTTPS3AuthorizationSession(key, session)
	if err != nil {
		t.Fatal(err)
	}
	if IsHTTPS3EarlyAuthorization(full) {
		t.Fatal("the 1-RTT form looks early")
	}
	if _, err := VerifyHTTPS3EarlyAuthorization(key, full, ""); err == nil {
		t.Fatal("the 1-RTT form verified as early")
	}
}

func FuzzVerifyHTTPS3EarlyAuthorization(f *testing.F) {
	key := earlyTestKey()
	good, _ := HTTPS3EarlyAuthorization(key, [EarlyNonceSize]byte{9}, "c")
	f.Add(good, "c")
	f.Add("Bearer ", "")
	f.Add(good[:len(good)-2]+"==", "c")
	f.Fuzz(func(t *testing.T, value, client string) {
		nonce, err := VerifyHTTPS3EarlyAuthorization(key, value, client)
		if err != nil {
			return
		}
		again, err := HTTPS3EarlyAuthorization(key, nonce, client)
		if err != nil || again != value {
			t.Fatalf("verified %q but signs %q", value, again)
		}
	})
}

func TestHTTPS3EarlyCodec(t *testing.T) {
	key := earlyTestKey()
	a, err := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := a.Seal(ClientToServer, Probe, make([]byte, TokenSize))
	if err != nil {
		t.Fatal(err)
	}
	same, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	if kind, _, err := same.Open(ClientToServer, sealed); err != nil || kind != Probe {
		t.Fatalf("the same nonce and stream: %v", err)
	}
	for name, other := range map[string]func() (*Codec, error){
		"nonce":  func() (*Codec, error) { return NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{2}, 0) },
		"stream": func() (*Codec, error) { return NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 4) },
		"key": func() (*Codec, error) {
			return NewHTTPS3EarlyCodec(bytes.Repeat([]byte{8}, KeySize), [EarlyNonceSize]byte{1}, 0)
		},
	} {
		c, err := other()
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := c.Open(ClientToServer, sealed); err == nil {
			t.Fatalf("another %s opened the envelope", name)
		}
	}
	if _, err := NewHTTPS3EarlyCodec(make([]byte, KeySize), [EarlyNonceSize]byte{1}, 0); err == nil {
		t.Fatal("a zero key")
	}
}

// After the handshake an early codec moves to the exporter-bound one (Upgrade): it seals with it, and the early key
// is opened in a direction only until the peer's first envelope under the session key.
func TestHTTPS3EarlyCodecUpgrade(t *testing.T) {
	key := earlyTestKey()
	early, err := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	padded := early.WithSizePolicy(nil) // a copy, as the carriers hold
	exporter := func(label string, context []byte, n int) ([]byte, error) { return bytes.Repeat([]byte{3}, n), nil }
	session, err := NewHTTPS3CodecSession(key, TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13,
		NegotiatedProtocol: "h3", ExportKeyingMaterial: exporter}, 0)
	if err != nil {
		t.Fatal(err)
	}
	peerEarly, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0) // the other side, not upgraded yet
	token := make([]byte, TokenSize)
	fromPeerEarly, _ := peerEarly.Seal(ClientToServer, Probe, token)
	if padded.Upgraded() {
		t.Fatal("upgraded before Upgrade")
	}
	if err := early.Upgrade(session); err != nil {
		t.Fatal(err)
	}
	if !padded.Upgraded() {
		t.Fatal("a copy did not follow the upgrade")
	}
	if err := session.Upgrade(early); err == nil {
		t.Fatal("a session codec upgraded")
	}
	// Sealing uses the session key: the peer's early codec cannot open it.
	sealed, err := padded.Seal(ServerToClient, ProbeAck, token)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := peerEarly.Open(ServerToClient, sealed); err == nil {
		t.Fatal("an upgraded codec sealed with the early key")
	}
	if _, _, err := session.Open(ServerToClient, sealed); err != nil {
		t.Fatal("an upgraded codec did not seal with the session key")
	}
	// The early key is still opened until the peer's first session-key envelope...
	if kind, _, err := padded.Open(ClientToServer, fromPeerEarly); err != nil || kind != Probe {
		t.Fatalf("an early envelope before the peer upgraded: %v", err)
	}
	fromPeerSession, _ := session.Seal(ClientToServer, Data, wireGuardData(1))
	if _, _, err := padded.Open(ClientToServer, fromPeerSession); err != nil {
		t.Fatal(err)
	}
	// ...and refused after it, in that direction only.
	late, _ := peerEarly.Seal(ClientToServer, Data, wireGuardData(2))
	if _, _, err := padded.Open(ClientToServer, late); err == nil {
		t.Fatal("the early key opened after the peer upgraded")
	}
	fromRelayEarly, _ := peerEarly.Seal(ServerToClient, ProbeAck, token)
	if _, _, err := padded.Open(ServerToClient, fromRelayEarly); err != nil {
		t.Fatal("the other direction refused the early key before its peer upgraded")
	}
}

type fixedSize int

func (f fixedSize) TargetSize(_ Direction, _ Kind, minWire, maxWire int) int {
	return max(minWire, min(int(f), maxWire))
}

// Each copy of an upgraded codec seals with its own size policy (a relay session's copy carries the shaper's).
func TestHTTPS3EarlyCodecUpgradeKeepsCopyPolicy(t *testing.T) {
	key := earlyTestKey()
	early, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	shaped := early.WithSizePolicy(fixedSize(700))
	session, err := NewHTTPS3CodecSession(key, TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13,
		NegotiatedProtocol: "h3", ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) { return make([]byte, 32), nil }}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := early.Upgrade(session); err != nil { // upgraded through the original, as the relay does
		t.Fatal(err)
	}
	sealed, err := shaped.SealLimit(ServerToClient, Data, wireGuardData(1), 1200)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) != 700 {
		t.Fatalf("an upgraded copy sealed %d bytes, its policy says 700", len(sealed))
	}
	if _, _, err := session.Open(ServerToClient, sealed); err != nil {
		t.Fatal("not sealed with the session key")
	}
}

// The early key is refused once earlyKeyGrace has passed since the upgrade, even if the peer never sent under the
// session key.
func TestHTTPS3EarlyCodecGrace(t *testing.T) {
	key := earlyTestKey()
	early, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	peer, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	session, _ := NewHTTPS3CodecSession(key, TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13,
		NegotiatedProtocol: "h3", ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) { return make([]byte, 32), nil }}, 0)
	if err := early.Upgrade(session); err != nil {
		t.Fatal(err)
	}
	env, _ := peer.Seal(ClientToServer, Data, wireGuardData(1))
	if _, _, err := early.Open(ClientToServer, env); err != nil {
		t.Fatal("refused within the grace period")
	}
	early.upgrade.at.Add(-int64(earlyKeyGrace + time.Second)) // the upgrade was longer ago
	if _, _, err := early.Open(ClientToServer, env); err == nil {
		t.Fatal("the early key opened after the grace period")
	}
}

// The lazy upgrade: before the upgrading goroutine runs, an envelope under the session key opens as soon as the
// session codec can be made.
func TestHTTPS3EarlyCodecLazy(t *testing.T) {
	key := earlyTestKey()
	early, _ := NewHTTPS3EarlyCodec(key, [EarlyNonceSize]byte{1}, 0)
	session, _ := NewHTTPS3CodecSession(key, TLSSession{HandshakeComplete: true, Version: tls.VersionTLS13,
		NegotiatedProtocol: "h3", ExportKeyingMaterial: func(string, []byte, int) ([]byte, error) { return make([]byte, 32), nil }}, 0)
	ready := false
	early.upgrade.lazy = func() *Codec {
		if !ready {
			return nil
		}
		return session
	}
	env, _ := session.Seal(ClientToServer, Data, wireGuardData(1))
	if _, _, err := early.Open(ClientToServer, env); err == nil {
		t.Fatal("opened before the session codec could be made")
	}
	ready = true
	if _, _, err := early.Open(ClientToServer, env); err != nil || !early.Upgraded() {
		t.Fatalf("the lazy upgrade did not happen: %v", err)
	}
}
