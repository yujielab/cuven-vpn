package cuvenenroll

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/curve25519"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// vectors is testdata/vectors.json, the reference vector shared with the
// Swift tests.
type vectors map[string]string

func loadVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	var v vectors
	if err := decoder.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// bytes returns a value in padded standard base64.
func (v vectors) bytes(t testing.TB, name string) []byte {
	t.Helper()
	value, ok := v[name]
	if !ok {
		t.Fatalf("vectors.json has no %s", name)
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return decoded
}

func (v vectors) kid(t testing.TB) [8]byte {
	t.Helper()
	var kid [8]byte
	if n, err := hex.Decode(kid[:], []byte(v["kid"])); err != nil || n != 8 {
		t.Fatalf("kid: %v", err)
	}
	return kid
}

// session returns a TLS 1.3 session whose exporters give the vector's values.
func (v vectors) session(t testing.TB, protocol string) cuventransport.TLSSession {
	t.Helper()
	values := map[string][]byte{
		LabelAuthorization: v.bytes(t, "ekmAuthorization"),
		LabelHello:         v.bytes(t, "ekmHello"),
		LabelProof:         v.bytes(t, "ekmProof"),
	}
	return cuventransport.TLSSession{
		Version: tls.VersionTLS13, NegotiatedProtocol: protocol, HandshakeComplete: true,
		ExportKeyingMaterial: func(label string, context []byte, length int) ([]byte, error) {
			value, ok := values[label]
			if !ok || context != nil || length != 32 {
				return nil, errors.New("unexpected exporter request")
			}
			return bytes.Clone(value), nil
		},
	}
}

func TestDeriveVector(t *testing.T) {
	v := loadVectors(t)
	keys, err := DeriveCode(v.bytes(t, "codeSecret"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keys.RelayKey, v.bytes(t, "codeRelayKey")) || !bytes.Equal(keys.EnrollKey, v.bytes(t, "enrollKey")) {
		t.Fatal("code keys differ from the vector")
	}
	if keys.IdentityID != v["identityID"] || keys.KID != v.kid(t) || KID(keys.RelayKey) != keys.KID {
		t.Fatalf("identity %s, kid %x", keys.IdentityID, keys.KID)
	}
	if got := Path(keys.RelayKey); got != v["path"] {
		t.Fatalf("path %s", got)
	}
	for _, protocol := range []string{"h3", "h2"} {
		session := v.session(t, protocol)
		if got, err := Authorization(keys.RelayKey, session); err != nil || got != v["authorization"] {
			t.Fatalf("%s: authorization %q, %v", protocol, got, err)
		}
		if got, err := Hello(keys.RelayKey, session); err != nil || got != v["hello"] {
			t.Fatalf("%s: hello %q, %v", protocol, got, err)
		}
		if got, err := ProofExporter(session); err != nil || !bytes.Equal(got, v.bytes(t, "ekmProof")) {
			t.Fatalf("%s: proof exporter %v", protocol, err)
		}
	}

	serverPrivate, devicePrivate := v.bytes(t, "serverPrivateKey"), v.bytes(t, "devicePrivateKey")
	for name, private := range map[string][]byte{"serverPublicKey": serverPrivate, "devicePublicKey": devicePrivate} {
		public, err := curve25519.X25519(private, curve25519.Basepoint)
		if err != nil || !bytes.Equal(public, v.bytes(t, name)) {
			t.Fatalf("%s differs from the vector", name)
		}
	}
	dk := v.bytes(t, "devicePublicKey")
	shared, err := DH(devicePrivate, v.bytes(t, "serverPublicKey"))
	if err != nil || !bytes.Equal(shared, v.bytes(t, "dh")) {
		t.Fatalf("device DH: %v", err)
	}
	if server, err := DH(serverPrivate, dk); err != nil || !bytes.Equal(server, shared) {
		t.Fatalf("server DH: %v", err)
	}
	proofKey, sealKey, err := SessionKeys(shared, keys.EnrollKey)
	if err != nil || !bytes.Equal(proofKey, v.bytes(t, "proofKey")) || !bytes.Equal(sealKey, v.bytes(t, "sealKey")) {
		t.Fatalf("session keys: %v", err)
	}

	x, kid, model := v.bytes(t, "ekmProof"), v.kid(t), v["model"]
	proof := Proof(proofKey, kid, x, dk, model)
	if proof != v["proof"] || !VerifyProof(proofKey, kid, x, dk, model, proof) {
		t.Fatalf("proof %q", proof)
	}
	otherKID := kid
	otherKID[0] ^= 1
	changed := func(b []byte) []byte {
		c := bytes.Clone(b)
		c[5] ^= 1
		return c
	}
	for name, ok := range map[string]bool{
		"proof key": VerifyProof(changed(proofKey), kid, x, dk, model, proof),
		"kid":       VerifyProof(proofKey, otherKID, x, dk, model, proof),
		"x":         VerifyProof(proofKey, kid, changed(x), dk, model, proof),
		"dk":        VerifyProof(proofKey, kid, x, changed(dk), model, proof),
		"model":     VerifyProof(proofKey, kid, x, dk, "iPad", proof),
		"no model":  VerifyProof(proofKey, kid, x, dk, "", proof),
		"proof":     VerifyProof(proofKey, kid, x, dk, model, proof[:42]+"A"),
		"padded":    VerifyProof(proofKey, kid, x, dk, model, proof+"="),
		"empty":     VerifyProof(proofKey, kid, x, dk, model, ""),
		"short x":   VerifyProof(proofKey, kid, x[:31], dk, model, proof),
		"bad model": VerifyProof(proofKey, kid, x, dk, "Android", Proof(proofKey, kid, x, dk, "Android")),
	} {
		if ok {
			t.Errorf("%s: a changed input verified", name)
		}
	}
	// Without a model, the length byte is zero and no model bytes follow.
	if bare := Proof(proofKey, kid, x, dk, ""); bare == "" || bare == proof || !VerifyProof(proofKey, kid, x, dk, "", bare) {
		t.Fatal("proof without a model")
	}
	for _, bad := range []string{
		Proof(proofKey[:31], kid, x, dk, model), Proof(proofKey, kid, x, dk[:31], model), Proof(proofKey, kid, x, dk, "Android"),
	} {
		if bad != "" {
			t.Fatal("Proof accepted an invalid input")
		}
	}
}

func TestDeriveCodeRejectsInvalidSecrets(t *testing.T) {
	for _, secret := range [][]byte{nil, make([]byte, 32), bytes.Repeat([]byte{1}, 31), bytes.Repeat([]byte{1}, 33)} {
		if _, err := DeriveCode(secret); err == nil {
			t.Fatalf("accepted a %d-byte secret", len(secret))
		}
	}
}

func TestExportersRequireTLS13(t *testing.T) {
	v := loadVectors(t)
	key := v.bytes(t, "codeRelayKey")
	for name, mutate := range map[string]func(*cuventransport.TLSSession){
		"TLS 1.2":     func(s *cuventransport.TLSSession) { s.Version = tls.VersionTLS12 },
		"no ALPN":     func(s *cuventransport.TLSSession) { s.NegotiatedProtocol = "" },
		"http/1.1":    func(s *cuventransport.TLSSession) { s.NegotiatedProtocol = "http/1.1" },
		"incomplete":  func(s *cuventransport.TLSSession) { s.HandshakeComplete = false },
		"no exporter": func(s *cuventransport.TLSSession) { s.ExportKeyingMaterial = nil },
		"short export": func(s *cuventransport.TLSSession) {
			s.ExportKeyingMaterial = func(string, []byte, int) ([]byte, error) { return make([]byte, 16), nil }
		},
	} {
		session := v.session(t, "h3")
		mutate(&session)
		if _, err := Authorization(key, session); err == nil {
			t.Errorf("%s: authorization", name)
		}
		if _, err := Hello(key, session); err == nil {
			t.Errorf("%s: hello", name)
		}
		if _, err := ProofExporter(session); err == nil {
			t.Errorf("%s: proof exporter", name)
		}
	}
	if _, err := Authorization(key[:31], v.session(t, "h3")); err == nil {
		t.Error("authorization with a short key")
	}
}

// littleEndian returns u as a 32-byte little-endian X25519 public key.
func littleEndian(hexBigEndian string) []byte {
	b, err := hex.DecodeString(hexBigEndian)
	if err != nil || len(b) != 32 {
		panic("bad test value")
	}
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return b
}

func TestCanonicalPublicKeyAndDH(t *testing.T) {
	v := loadVectors(t)
	private := v.bytes(t, "devicePrivateKey")
	p := "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
	pMinus1 := "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"
	if !CanonicalPublicKey(littleEndian(pMinus1)) || !CanonicalPublicKey(v.bytes(t, "serverPublicKey")) {
		t.Fatal("rejected a canonical key")
	}
	topBit := v.bytes(t, "serverPublicKey")
	topBit[31] |= 0x80
	notP := littleEndian("7fffffffffffffffffffffffffffffffffffffffffffffffffffffff7fffffff")
	if !CanonicalPublicKey(notP) {
		t.Fatal("rejected a key below p")
	}
	for name, key := range map[string][]byte{
		"u = p":       littleEndian(p),
		"u = p+1":     littleEndian("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffee"),
		"u = 2^255-1": littleEndian("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),
		"top bit":     topBit,
		"short":       make([]byte, 31),
	} {
		if CanonicalPublicKey(key) {
			t.Errorf("%s: accepted", name)
		}
		if _, err := DH(private, key); err == nil {
			t.Errorf("%s: DH accepted", name)
		}
	}
	// Low-order points give an all-zero shared secret.
	for _, u := range []byte{0, 1} {
		point := make([]byte, 32)
		point[0] = u
		if !CanonicalPublicKey(point) {
			t.Fatalf("u = %d is canonical", u)
		}
		if shared, err := DH(private, point); err == nil {
			t.Fatalf("u = %d: DH returned %x", u, shared)
		}
	}
	if _, err := DH(private[:31], v.bytes(t, "serverPublicKey")); err == nil {
		t.Fatal("DH accepted a short private key")
	}
	if _, _, err := SessionKeys(make([]byte, 31), make([]byte, 32)); err == nil {
		t.Fatal("SessionKeys accepted a short secret")
	}
}
