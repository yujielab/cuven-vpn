package bulletin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func testBulletin(seq uint64) Bulletin {
	return Bulletin{Seq: seq, Issued: testNow.Add(-time.Hour), Expires: testNow.Add(7 * 24 * time.Hour),
		Endpoints: []netip.AddrPort{netip.MustParseAddrPort("203.0.113.9:443"), netip.MustParseAddrPort("[2001:db8::9]:8443")}}
}

func testObject(t *testing.T, rk []byte, signer ed25519.PrivateKey, b Bulletin) []byte {
	t.Helper()
	sealed, err := Seal(rk, b)
	if err != nil {
		t.Fatal(err)
	}
	object, err := Sign(signer, Name(rk), sealed)
	if err != nil {
		t.Fatal(err)
	}
	if len(object) != ObjectSize {
		t.Fatalf("object of %d bytes", len(object))
	}
	return object
}

func testVerifier(rk []byte, trusted ...ed25519.PublicKey) *Verifier {
	v := NewVerifier(rk, trusted)
	v.now = func() time.Time { return testNow }
	return v
}

func TestBulletinRoundTripAndRejections(t *testing.T) {
	rk := bytes.Repeat([]byte{7}, 32)
	pub, signer, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherSigner, _ := ed25519.GenerateKey(rand.Reader)
	_ = otherPub
	v := testVerifier(rk, pub)
	got, err := v.Open(testObject(t, rk, signer, testBulletin(5)))
	if err != nil || got.Seq != 5 || len(got.Endpoints) != 2 || got.Endpoints[1] != testBulletin(5).Endpoints[1] {
		t.Fatalf("%+v, %v", got, err)
	}
	for name, c := range map[string]struct {
		object []byte
		want   error
	}{
		"replayed":     {testObject(t, rk, signer, testBulletin(5)), ErrRollback},
		"rolled back":  {testObject(t, rk, signer, testBulletin(4)), ErrRollback},
		"unsigned":     {testObject(t, rk, otherSigner, testBulletin(9)), ErrUnsigned},
		"other device": {testObject(t, bytes.Repeat([]byte{8}, 32), signer, testBulletin(9)), ErrUnsigned},
		"expired": {testObject(t, rk, signer, Bulletin{Seq: 9, Issued: testNow.Add(-40 * 24 * time.Hour),
			Expires: testNow.Add(-11 * 24 * time.Hour), Endpoints: testBulletin(1).Endpoints}), ErrExpired},
		"from the future": {testObject(t, rk, signer, Bulletin{Seq: 9, Issued: testNow.Add(time.Hour),
			Expires: testNow.Add(2 * time.Hour), Endpoints: testBulletin(1).Endpoints}), ErrExpired},
	} {
		if _, err := v.Open(c.object); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	// Tampering anywhere fails the signature.
	object := testObject(t, rk, signer, testBulletin(10))
	for _, i := range []int{0, 5, 40, 600, ObjectSize - 1} {
		tampered := bytes.Clone(object)
		tampered[i] ^= 1
		if _, err := v.Open(tampered); err == nil {
			t.Fatalf("byte %d tampered and accepted", i)
		}
	}
	// No trusted key: nothing is accepted.
	if _, err := testVerifier(rk).Open(object); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("no trusted key: %v", err)
	}
	// Sealing refuses lifetimes over 30 days, private-use oddities and empty lists.
	for _, b := range []Bulletin{
		{Seq: 1, Issued: testNow, Expires: testNow.Add(31 * 24 * time.Hour), Endpoints: testBulletin(1).Endpoints},
		{Seq: 1, Issued: testNow, Expires: testNow.Add(time.Hour)},
		{Seq: 1, Issued: testNow, Expires: testNow.Add(time.Hour), Endpoints: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:443")}},
		{Seq: 0, Issued: testNow, Expires: testNow.Add(time.Hour), Endpoints: testBulletin(1).Endpoints},
	} {
		if _, err := Seal(rk, b); err == nil {
			t.Fatalf("sealed %+v", b)
		}
	}
	if Name(rk) == Name(bytes.Repeat([]byte{8}, 32)) || len(Name(rk)) != 32 {
		t.Fatal("names")
	}
}

func TestBaseURL(t *testing.T) {
	for source, want := range map[string]string{
		"https://raw.githubusercontent.com/yujielab/cuven-vpn/main/modules/": "",
		"https://github.com/yujielab/cuven-vpn/":                             "",
		"https://modules.example.com/cuven/":                                 "https://modules.example.com/cuven/bulletins/",
		"https://modules.example.com/cuven":                                  "https://modules.example.com/cuven/bulletins/",
		"http://modules.example.com/":                                        "",
		"https://user@modules.example.com/":                                  "",
	} {
		if got := BaseURL(source); got != want {
			t.Fatalf("%s: %q, want %q", source, got, want)
		}
	}
}

// TestWatcherNoFetchWhileOff is the network-call audit: nothing is fetched while the switch is off, before every
// endpoint has failed for FailedFor, or more than once per Interval.
func TestWatcherNoFetchWhileOff(t *testing.T) {
	rk := bytes.Repeat([]byte{7}, 32)
	pub, signer, _ := ed25519.GenerateKey(rand.Reader)
	var calls atomic.Int32
	object := testObject(t, rk, signer, testBulletin(3))
	w := &Watcher{FailedFor: 5 * time.Minute, Interval: time.Hour, Base: "https://modules.example.com/bulletins/",
		Verifier: testVerifier(rk, pub),
		fetch: func(context.Context, string, []byte, Resolver) ([]byte, error) {
			calls.Add(1)
			return object, nil
		}}
	failed := testNow.Add(-10 * time.Minute)
	if got, _ := w.Endpoints(t.Context(), rk, failed, testNow); got != nil || calls.Load() != 0 {
		t.Fatal("fetched while off")
	}
	w.Enabled = true
	if got, _ := w.Endpoints(t.Context(), rk, time.Time{}, testNow); got != nil || calls.Load() != 0 {
		t.Fatal("fetched while the relay is reachable")
	}
	if got, _ := w.Endpoints(t.Context(), rk, testNow.Add(-time.Minute), testNow); got != nil || calls.Load() != 0 {
		t.Fatal("fetched before FailedFor")
	}
	got, err := w.Endpoints(t.Context(), rk, failed, testNow)
	if err != nil || len(got) != 2 || calls.Load() != 1 {
		t.Fatalf("%v, %v, %d calls", got, err, calls.Load())
	}
	if got, _ := w.Endpoints(t.Context(), rk, failed, testNow.Add(time.Minute)); got != nil || calls.Load() != 1 {
		t.Fatal("fetched twice within the interval")
	}
	w.Base = ""
	if got, _ := w.Endpoints(t.Context(), rk, failed, testNow.Add(2*time.Hour)); got != nil || calls.Load() != 1 {
		t.Fatal("fetched without a source")
	}
}

// TestFetch fetches from an HTTPS store by IP address; a name without a resolver is never looked up.
func TestFetch(t *testing.T) {
	rk := bytes.Repeat([]byte{7}, 32)
	_, signer, _ := ed25519.GenerateKey(rand.Reader)
	object := testObject(t, rk, signer, testBulletin(3))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bulletins/"+Name(rk) {
			_, _ = w.Write(object)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	testRoots = pool
	defer func() { testRoots = nil }()
	got, err := Fetch(t.Context(), server.URL+"/bulletins/", rk, nil)
	if err != nil || !bytes.Equal(got, object) {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := Fetch(t.Context(), server.URL+"/other/", rk, nil); err == nil {
		t.Fatal("fetched a missing bulletin")
	}
	if _, err := Fetch(t.Context(), "https://store.invalid/bulletins/", rk, nil); !errors.Is(err, ErrNoResolver) &&
		!strings.Contains(err.Error(), ErrNoResolver.Error()) {
		t.Fatalf("name without resolver: %v", err)
	}
}

func FuzzOpen(f *testing.F) {
	rk := bytes.Repeat([]byte{7}, 32)
	pub, signer, _ := ed25519.GenerateKey(rand.Reader)
	sealed, _ := Seal(rk, testBulletin(1))
	object, _ := Sign(signer, Name(rk), sealed)
	f.Add(object)
	f.Fuzz(func(t *testing.T, data []byte) {
		v := testVerifier(rk, pub)
		if b, err := v.Open(data); err == nil && (len(b.Endpoints) == 0 || !bytes.Equal(data, object)) {
			t.Fatal("accepted an object nobody signed")
		}
	})
}

func FuzzParseBody(f *testing.F) {
	f.Add(make([]byte, bodySize))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) != bodySize {
			return
		}
		if b, err := parseBody(body); err == nil && (b.Seq == 0 || len(b.Endpoints) == 0) {
			t.Fatal("accepted an invalid body")
		}
	})
}
