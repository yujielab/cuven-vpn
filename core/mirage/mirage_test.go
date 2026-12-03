package mirage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net"
	"slices"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

// captureHello returns the records and the ClientHello message a client writes first.
func captureHello(t testing.TB, handshake func(net.Conn)) (raw, hello []byte) {
	t.Helper()
	client, server := net.Pipe()
	go func() {
		handshake(client)
		client.Close()
	}()
	raw, hello, err := ReadClientHello(server)
	server.Close()
	if err != nil {
		t.Fatalf("reading the ClientHello: %v", err)
	}
	return raw, hello
}

func goHello(t testing.TB) []byte {
	_, hello := captureHello(t, func(c net.Conn) {
		tls.Client(c, &tls.Config{ServerName: "relay.test", NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13}).Handshake()
	})
	return hello
}

func chromeHello(t testing.TB) []byte {
	_, hello := captureHello(t, func(c net.Conn) {
		utls.UClient(c, &utls.Config{ServerName: "relay.test"}, utls.HelloChrome_Auto).Handshake()
	})
	return hello
}

// withToken returns hello with its client_random replaced by k's token at now.
func withToken(t testing.TB, k *Key, hello []byte, now time.Time) []byte {
	t.Helper()
	_, digest, err := Digest(hello)
	if err != nil {
		t.Fatal(err)
	}
	random, err := k.Random(digest, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.Clone(hello)
	copy(out[randomOffset:], random[:])
	return out
}

func newKey(t testing.TB, seed byte) *Key {
	k, err := NewKey(bytes.Repeat([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTokenRoundTrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, hello := range map[string][]byte{"go": goHello(t), "chrome": chromeHello(t)} {
		var v Verifier
		keys := []*Key{newKey(t, 1), newKey(t, 2), newKey(t, 3)}
		v.SetKeys(keys)
		signed := withToken(t, keys[2], hello, now)
		if got := v.Verify(signed, now); !got.Valid || got.Key != 2 {
			t.Fatalf("%s: %+v", name, got)
		}
		for skew, valid := range map[time.Duration]bool{
			-2 * time.Minute: true, 2 * time.Minute: true, 2*time.Minute + 59*time.Second: true,
			-3 * time.Minute: false, 3*time.Minute + time.Second: false,
		} {
			if got := v.Verify(signed, now.Add(skew)); got.Valid != valid {
				t.Errorf("%s: skew %v valid %v", name, skew, got.Valid)
			}
		}
		if v.Verify(hello, now).Valid {
			t.Errorf("%s: a plain hello is valid", name)
		}
		var other Verifier
		other.SetKeys([]*Key{newKey(t, 9)})
		if other.Verify(signed, now).Valid {
			t.Errorf("%s: valid under another key", name)
		}
		// Flipping any byte of hello′ (everything outside client_random's token half... and the random itself)
		// invalidates the token: a valid token cannot be grafted onto a modified hello.
		for i := range signed {
			flipped := bytes.Clone(signed)
			flipped[i] ^= 0x01
			if v.Verify(flipped, now).Valid {
				t.Fatalf("%s: still valid with byte %d flipped", name, i)
			}
		}
	}
}

// pskHello builds a minimal ClientHello with a pre_shared_key extension (one identity, one 32-byte binder).
func pskHello(binder byte) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)   // random
	body = append(body, 0)                     // session id
	body = append(body, 0, 2, 0x13, 0x01)      // one suite
	body = append(body, 1, 0)                  // compression
	psk := []byte{0, 7, 0, 1, 'x', 0, 0, 0, 0} // identities: one, 1-byte identity, age
	psk = append(psk, 0, 33, 32)
	psk = append(psk, bytes.Repeat([]byte{binder}, 32)...)
	ext := []byte{0, 41, byte(len(psk) >> 8), byte(len(psk))}
	ext = append(ext, psk...)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	return append([]byte{1, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func TestTokenIgnoresBinders(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	k := newKey(t, 5)
	var v Verifier
	v.SetKeys([]*Key{k})
	signed := withToken(t, k, pskHello(0xaa), now)
	rebound := bytes.Clone(signed)
	copy(rebound[len(rebound)-32:], bytes.Repeat([]byte{0xbb}, 32)) // binders depend on the random
	if !v.Verify(signed, now).Valid || !v.Verify(rebound, now).Valid {
		t.Fatal("the binders changed the token")
	}
	for name, offset := range map[string]int{"identity": len(signed) - 40, "obfuscated_ticket_age": len(signed) - 38} {
		changed := bytes.Clone(signed)
		changed[offset] ^= 1
		if v.Verify(changed, now).Valid {
			t.Fatalf("the PSK %s is not covered", name)
		}
	}
}

// TestTokenUniform is oracle (1) of P3 in small: tokens look like uniformly random client_randoms, byte by byte and
// in n[0] (the prefilter byte), by χ² against uniform at α = 0.001.
func TestTokenUniform(t *testing.T) {
	k := newKey(t, 7)
	digest := sha256.Sum256([]byte("a fixed hello digest")) // fixed, with the source below: deterministic
	const n = 100_000
	var counts [RandomSize][256]int
	now := time.Unix(1_800_000_000, 0)
	// Deterministic: a fixed digest and a seeded source for n (the bytes under test, the prefilter byte and the tag,
	// are the key's outputs whatever the source). Over 40 seeds, 2 of 1280 byte tests passed the 0.999 quantile
	// (1.3 expected), so the outputs are uniform; the fixed seed only keeps CI from failing by chance.
	source := mathrand.NewChaCha8([32]byte{0, 1})
	for i := range n {
		random, err := k.Random(digest, now.Add(time.Duration(i)*time.Second), source)
		if err != nil {
			t.Fatal(err)
		}
		for j, b := range random {
			counts[j][b]++
		}
	}
	// χ² with 255 degrees of freedom, 32 bytes tested: the Bonferroni bound for a family-wise 0.001 is the
	// 1 − 0.001/32 quantile, about 355.6 (Wilson–Hilferty).
	const critical = 355.6
	expected := float64(n) / 256
	worst := 0.0
	for j := range RandomSize {
		chi := 0.0
		for _, c := range counts[j] {
			d := float64(c) - expected
			chi += d * d / expected
		}
		worst = math.Max(worst, chi)
		if chi > critical {
			t.Errorf("byte %d: χ² = %.1f > %.1f", j, chi, critical)
		}
	}
	t.Logf("largest χ² over the 32 bytes: %.1f (critical %.1f)", worst, critical)
}

func TestReadClientHelloRejects(t *testing.T) {
	record := func(kind byte, payload []byte) []byte {
		return append([]byte{kind, 3, 1, byte(len(payload) >> 8), byte(len(payload))}, payload...)
	}
	hello := goHello(t)
	for name, input := range map[string][]byte{
		"application data":  record(23, hello),
		"not a hello":       record(22, append([]byte{2}, hello[1:]...)),
		"empty record":      record(22, nil),
		"two messages":      record(22, append(bytes.Clone(hello), hello...)),
		"HTTP":              []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"oversized message": record(22, []byte{1, 0, 0x50, 0}),
	} {
		if _, _, err := ReadClientHello(bytes.NewReader(input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A hello split over several records is reassembled, and no byte after it is read.
	var split []byte
	for i := 0; i < len(hello); i += 100 {
		split = append(split, record(22, hello[i:min(i+100, len(hello))])...)
	}
	// A stream cut inside a record: every byte read is returned.
	cut := split[:len(split)-3]
	if raw, _, err := ReadClientHello(bytes.NewReader(cut)); err == nil || !bytes.Equal(raw, cut) {
		t.Fatalf("cut stream: %v, returned %d of %d bytes", err, len(raw), len(cut))
	}
	if raw, _, _ := ReadClientHello(bytes.NewReader(split[:3])); !bytes.Equal(raw, split[:3]) {
		t.Fatal("cut header: bytes lost")
	}
	reader := bytes.NewReader(append(bytes.Clone(split), 0xee))
	raw, got, err := ReadClientHello(reader)
	if err != nil || !bytes.Equal(got, hello) || !bytes.Equal(raw, split) || reader.Len() != 1 {
		t.Fatalf("split hello: %v, %d bytes left", err, reader.Len())
	}
}

func FuzzVerify(f *testing.F) {
	k, _ := NewKey([]byte("fuzz"))
	f.Add(goHello(f))
	f.Add(pskHello(1))
	f.Fuzz(func(t *testing.T, data []byte) {
		var v Verifier
		v.SetKeys([]*Key{k})
		v.Verify(data, time.Unix(1_800_000_000, 0))
		ReadClientHello(bytes.NewReader(data))
		ALPN(data)
		ServerName(data)
		if _, digest, err := Digest(data); err == nil && digest == ([sha256.Size]byte{}) {
			t.Fatal("zero digest")
		}
	})
}

// BenchmarkVerify256 is P3's cost line: a hello that matches no key, against 256 keys (≤ 10 µs).
func BenchmarkVerify256(b *testing.B) {
	keys := make([]*Key, 256)
	for i := range keys {
		keys[i], _ = NewKey([]byte{byte(i), byte(i >> 8), 1})
	}
	var v Verifier
	v.SetKeys(keys)
	hello := goHello(b)
	now := time.Unix(1_800_000_000, 0)
	for b.Loop() {
		v.Verify(hello, now)
	}
}

var _ = io.EOF

func TestALPN(t *testing.T) {
	if got := ALPN(goHello(t)); !slices.Equal(got, []string{"h2"}) {
		t.Errorf("Go hello: %q", got)
	}
	if got := ALPN(chromeHello(t)); !slices.Equal(got, []string{"h2", "http/1.1"}) {
		t.Errorf("Chrome hello: %q", got)
	}
	_, acme := captureHello(t, func(c net.Conn) {
		tls.Client(c, &tls.Config{ServerName: "relay.test", NextProtos: []string{"acme-tls/1"}}).Handshake()
	})
	if got := ALPN(acme); !slices.Equal(got, []string{"acme-tls/1"}) {
		t.Errorf("ACME hello: %q", got)
	}
	if ServerName(goHello(t)) != "relay.test" || ServerName(chromeHello(t)) != "relay.test" || ServerName(acme) != "relay.test" {
		t.Error("ServerName")
	}
	if ALPN(pskHello(1)) != nil || ALPN([]byte{1, 0, 0, 0}) != nil {
		t.Error("ALPN of a hello without one")
	}
}
