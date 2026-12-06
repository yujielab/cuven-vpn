package cuventransport

import (
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// An authorized witness request over HTTP/3 and HTTP/2 gets the fixed-size answer echoing its nonce; the test's
// clients connect from loopback, which is not outside the tunnel.
func TestLeakWitnessRoute(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: true})
	for _, c := range speedClients(t, f) {
		var nonce [WitnessNonceSize]byte
		rand.Read(nonce[:])
		response, body := c.speed(t, key, http.MethodGet, SpeedWitnessRoute+"?"+WitnessQuery(nonce), nil)
		checkSpeedAnswer(t, c, response, http.StatusOK, true)
		answer, err := ParseWitnessAnswer(body)
		if err != nil || answer.Nonce != nonce || answer.Status != WitnessInside || response.ContentLength != WitnessBodySize {
			t.Fatalf("over %s: %+v %v (%d bytes)", c.name, answer, err, len(body))
		}
		for _, bad := range []string{"", "?n=", "?n=" + strings.Repeat("A", 32), "?n=" + strings.Repeat("0", 30), "?n=" + strings.Repeat("0", 32) + "&x=1"} {
			response, _ := c.speed(t, key, http.MethodGet, SpeedWitnessRoute+bad, nil)
			checkSpeedAnswer(t, c, response, http.StatusBadRequest, true)
		}
	}
}

// The relay judges the source address only: public unicast is outside the tunnel; private, unique-local,
// carrier-grade NAT, loopback and link-local sources (the tunnel's inner addresses, a hairpin through the tunnel)
// are not.
func TestLeakWitnessSource(t *testing.T) {
	s := newSpeedService(nil, false)
	defer s.close()
	for remote, want := range map[string]byte{
		"203.0.113.7:4444":    WitnessOutside,
		"[2001:db8::1]:443":   WitnessOutside,
		"10.66.66.2:51820":    WitnessInside,
		"192.168.1.20:5000":   WitnessInside,
		"[fd66:66::2]:443":    WitnessInside,
		"100.64.1.1:1":        WitnessInside,
		"127.0.0.1:1":         WitnessInside,
		"[fe80::1]:1":         WitnessInside,
		"[::ffff:10.0.0.1]:1": WitnessInside,
		"not an address":      WitnessInside,
	} {
		var nonce [WitnessNonceSize]byte
		nonce[0] = 9
		r := httptest.NewRequest(http.MethodGet, "https://relay.test/x"+SpeedWitnessRoute+"?"+WitnessQuery(nonce), nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		s.witness(w, r, time.Now())
		answer, err := ParseWitnessAnswer(w.Body.Bytes())
		if err != nil || answer.Status != want || answer.Nonce != nonce {
			t.Errorf("%s: %+v %v, want %c", remote, answer, err, want)
		}
	}
}

// Without the bearer the witness route is the decoy's, exactly like any unknown path: no new oracle.
func TestLeakWitnessDecoyWithoutAuthorization(t *testing.T) {
	var mu sync.Mutex
	seen := 0
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen++
		mu.Unlock()
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>origin 404 page</html>")
	}))
	defer origin.Close()
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DecoyURL: origin.URL, SpeedTest: true})
	var nonce [WitnessNonceSize]byte
	witness := SpeedPathForKey(key) + SpeedWitnessRoute + "?" + WitnessQuery(nonce)
	for _, c := range speedClients(t, f) {
		answer := func(path string, header http.Header) (int, string, http.Header) {
			response := c.send(t, http.MethodGet, path, header, nil, 0)
			data, _ := io.ReadAll(response.Body)
			return response.StatusCode, string(data), response.Header
		}
		unknownStatus, unknownBody, _ := answer("/no/such/route", http.Header{})
		for name, header := range map[string]http.Header{
			"no authorization":   {},
			"other key's bearer": {"Authorization": {c.authorization(other)}},
			"garbage bearer":     {"Authorization": {"Bearer x"}},
		} {
			status, body, h := answer(witness, header)
			if status != unknownStatus || body != unknownBody {
				t.Fatalf("%s over %s: HTTP %d %q, an unknown route gets HTTP %d %q", name, c.name, status, body, unknownStatus, unknownBody)
			}
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), "cuven-") || k == "Server-Timing" {
					t.Fatalf("%s over %s: the decoy's answer has %s", name, c.name, k)
				}
			}
		}
		// POST to the witness is not a witness request either.
		response := c.send(t, http.MethodPost, witness, http.Header{"Authorization": {c.authorization(key)}}, strings.NewReader("x"), 1)
		if data, _ := io.ReadAll(response.Body); response.StatusCode != unknownStatus || string(data) != unknownBody {
			t.Fatalf("POST over %s: HTTP %d", c.name, response.StatusCode)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if seen == 0 {
		t.Fatal("the origin saw nothing")
	}
}

func FuzzParseWitnessAnswer(f *testing.F) {
	var nonce [WitnessNonceSize]byte
	f.Add(AppendWitnessAnswer(nil, WitnessAnswer{Status: WitnessOutside, Nonce: nonce}))
	f.Add(AppendWitnessAnswer(nil, WitnessAnswer{Status: WitnessInside, Nonce: nonce})[:100])
	f.Add([]byte("CUVENWIT"))
	f.Fuzz(func(t *testing.T, body []byte) {
		a, err := ParseWitnessAnswer(body)
		if err != nil {
			return
		}
		if again := AppendWitnessAnswer(nil, a); !bytes.Equal(again, body) {
			t.Fatalf("parse/append not inverse: %x", body)
		}
	})
}

// The witness is behind the speed routes' per-key quota: with the key's concurrent requests in use it gets 503,
// like any speed request, and answers again once one leaves.
func TestLeakWitnessQuota(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: true})
	quota := &f.relay.hub.ring.lookupSpeed(SpeedPathForKey(key)).speed
	for range SpeedConcurrentPerKey {
		if !quota.enter() {
			t.Fatal("quota")
		}
	}
	var nonce [WitnessNonceSize]byte
	c := tcpSpeedClient(t, f)
	response, _ := c.speed(t, key, http.MethodGet, SpeedWitnessRoute+"?"+WitnessQuery(nonce), nil)
	checkSpeedAnswer(t, c, response, http.StatusServiceUnavailable, true)
	quota.leave()
	response, body := c.speed(t, key, http.MethodGet, SpeedWitnessRoute+"?"+WitnessQuery(nonce), nil)
	checkSpeedAnswer(t, c, response, http.StatusOK, true)
	if _, err := ParseWitnessAnswer(body); err != nil {
		t.Fatal(err)
	}
	quota.leave()
}
