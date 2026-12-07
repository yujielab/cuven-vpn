package cuventransport

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// speedClient sends speed test requests over one connection to the relay.
type speedClient struct {
	name string
	rt   http.RoundTripper
	// authorization returns the carrier bearer of key on this connection.
	authorization func(key []byte) string
}

func h3SpeedClient(t *testing.T, f *https3Fixture) speedClient {
	t.Helper()
	client := newH3Client(t, f.mustDial(t))
	return speedClient{name: "HTTP/3", rt: client.http, authorization: func(key []byte) string {
		value, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}}
}

func tcpSpeedClient(t *testing.T, f *tcpRelayFixture) speedClient {
	t.Helper()
	client := f.dialTCP(t)
	return speedClient{name: "HTTP/2", rt: client.http, authorization: func(key []byte) string {
		value, err := HTTPS2Authorization(key, TLSSessionFromState(client.conn.ConnectionState()))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}}
}

// speedClients returns an HTTP/3 and an HTTP/2 client of f.
func speedClients(t *testing.T, f *tcpRelayFixture) []speedClient {
	return []speedClient{h3SpeedClient(t, f.h3()), tcpSpeedClient(t, f)}
}

// send sends one request and returns the response with its body unread.
func (c speedClient) send(t *testing.T, method, path string, header http.Header, body io.Reader, length int64) *http.Response {
	t.Helper()
	target, err := url.Parse("https://relay.test" + path)
	if err != nil {
		t.Fatal(err)
	}
	request := &http.Request{Method: method, URL: target, Host: "relay.test", Header: header, ContentLength: length}
	if body != nil {
		request.Body = io.NopCloser(body)
	}
	response, err := c.rt.RoundTrip(request.WithContext(t.Context()))
	if err != nil {
		t.Fatalf("%s %s over %s: %v", method, path, c.name, err)
	}
	t.Cleanup(func() { response.Body.Close() })
	return response
}

// speed sends an authorized speed test request for key and reads the answer.
func (c speedClient) speed(t *testing.T, key []byte, method, route string, body []byte) (*http.Response, []byte) {
	t.Helper()
	header := http.Header{"Authorization": {c.authorization(key)}}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	response := c.send(t, method, SpeedPathForKey(key)+route, header, reader, int64(len(body)))
	data, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("%s %s over %s: %v", method, route, c.name, err)
	}
	return response, data
}

var serverTimingPattern = regexp.MustCompile(`^cuven;dur=[0-9]+\.[0-9]{3}$`)

// checkSpeedAnswer checks the headers of every authorized answer.
func checkSpeedAnswer(t *testing.T, c speedClient, response *http.Response, status int, tcp bool) {
	t.Helper()
	if response.StatusCode != status {
		t.Fatalf("over %s: HTTP %d, want %d", c.name, response.StatusCode, status)
	}
	if timing := response.Header.Get("Server-Timing"); !serverTimingPattern.MatchString(timing) {
		t.Fatalf("over %s: Server-Timing %q", c.name, timing)
	}
	features := ParseRelayFeatures(response.Header.Get(RelayHeader))
	if want := (RelayFeatures{Present: true, TCP: tcp, Takeover: true, Speed: true}); features != want {
		t.Fatalf("over %s: Cuven-Relay %q parsed as %+v", c.name, response.Header.Get(RelayHeader), features)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("over %s: Cache-Control %q", c.name, response.Header.Get("Cache-Control"))
	}
}

func TestSpeedPathForKey(t *testing.T) {
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	path := SpeedPathForKey(key)
	if !regexp.MustCompile(`^/[0-9a-f]{24}$`).MatchString(path) || len(path) != speedPrefixLength {
		t.Fatalf("speed path %q", path)
	}
	if path == SpeedPathForKey(other) || path == StreamPathForKey(key) || strings.HasPrefix(ConnectUDPPathForKey(key), path) {
		t.Fatal("speed paths are not distinct")
	}
	if got := SpeedServerTiming(1500 * time.Microsecond); got != "cuven;dur=1.500" {
		t.Fatalf("Server-Timing %q", got)
	}
	if got := SpeedServerTiming(-time.Second); got != "cuven;dur=0.000" {
		t.Fatalf("negative Server-Timing %q", got)
	}
}

// The routes over both transports, for two keys.
func TestSpeedRoutes(t *testing.T) {
	key1, key2 := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{9}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key1, Keys: [][]byte{key2}}, HTTPS3Options{SpeedTest: true})
	upload := make([]byte, 250_000)
	if _, err := rand.Read(upload); err != nil {
		t.Fatal(err)
	}
	for _, c := range speedClients(t, f) {
		for _, key := range [][]byte{key1, key2} {
			response, body := c.speed(t, key, http.MethodGet, SpeedPingRoute, nil)
			checkSpeedAnswer(t, c, response, http.StatusNoContent, true)
			if len(body) != 0 {
				t.Fatalf("over %s: ping answered %d bytes", c.name, len(body))
			}
			response, body = c.speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=0", nil)
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			if len(body) != 0 {
				t.Fatalf("over %s: bytes=0 answered %d bytes", c.name, len(body))
			}
			const n = 300_001
			response, first := c.speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes="+strconv.Itoa(n), nil)
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			if len(first) != n || response.ContentLength != n || response.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatalf("over %s: download of %d bytes, Content-Length %d", c.name, len(first), response.ContentLength)
			}
			checkIncompressible(t, first)
			_, second := c.speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes="+strconv.Itoa(n), nil)
			if bytes.Equal(first, second) {
				t.Fatalf("over %s: two downloads sent the same bytes", c.name)
			}
			response, body = c.speed(t, key, http.MethodPost, SpeedUpRoute, upload)
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			if string(body) != "250000" {
				t.Fatalf("over %s: upload answered %q", c.name, body)
			}
			response, body = c.speed(t, key, http.MethodPost, SpeedUpRoute, []byte{})
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			if string(body) != "0" {
				t.Fatalf("over %s: empty upload answered %q", c.name, body)
			}
			// A body of unknown length is counted too.
			header := http.Header{"Authorization": {c.authorization(key)}}
			response = c.send(t, http.MethodPost, SpeedPathForKey(key)+SpeedUpRoute, header,
				io.MultiReader(bytes.NewReader(upload[:1000]), bytes.NewReader(upload[1000:70_000])), -1)
			body, _ = io.ReadAll(response.Body)
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			if string(body) != "70000" {
				t.Fatalf("over %s: upload of unknown length answered %q", c.name, body)
			}
		}
	}
	// An HTTP/3-only relay serves the routes and announces tcp=0.
	h3 := startHTTPS3Relay(t, RelayConfig{Key: key1}, HTTPS3Options{SpeedTest: true})
	c := h3SpeedClient(t, h3)
	response, _ := c.speed(t, key1, http.MethodGet, SpeedPingRoute, nil)
	checkSpeedAnswer(t, c, response, http.StatusNoContent, false)
}

// checkIncompressible checks that data looks random: about one byte in 256
// is zero, and DEFLATE cannot shrink it.
func checkIncompressible(t *testing.T, data []byte) {
	t.Helper()
	zeros := bytes.Count(data, []byte{0})
	if zeros > 2*len(data)/256+64 {
		t.Fatalf("%d of %d bytes are zero", zeros, len(data))
	}
	var compressed bytes.Buffer
	writer, _ := flate.NewWriter(&compressed, flate.BestCompression)
	writer.Write(data)
	writer.Close()
	if compressed.Len() < len(data)*99/100 {
		t.Fatalf("%d bytes compress to %d", len(data), compressed.Len())
	}
}

// Requests that are not authorized speed test requests get the decoy, exactly
// as before: the origin sees them (without Authorization), and the answer
// carries no Cuven header or Server-Timing.
func TestSpeedDecoyWithoutAuthorization(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>origin 404 page</html>")
	}))
	defer origin.Close()
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	for _, opts := range []HTTPS3Options{{DecoyURL: origin.URL, SpeedTest: true}, {DecoyURL: origin.URL}} {
		f := tcpStartRelay(t, RelayConfig{Key: key, Keys: [][]byte{other}}, opts)
		for _, c := range speedClients(t, f) {
			// A bearer from another connection.
			var foreign string
			if c.name == "HTTP/3" {
				foreign = h3SpeedClient(t, f.h3()).authorization(key)
			} else {
				foreign = tcpSpeedClient(t, f).authorization(key)
			}
			prefix := SpeedPathForKey(key)
			good := c.authorization(key)
			for test, probe := range map[string]struct {
				method, path string
				header       http.Header
			}{
				"no authorization":    {http.MethodGet, prefix + SpeedPingRoute, http.Header{}},
				"other key's bearer":  {http.MethodGet, prefix + SpeedPingRoute, http.Header{"Authorization": {c.authorization(other)}}},
				"unknown key's path":  {http.MethodGet, SpeedPathForKey(bytes.Repeat([]byte{5}, KeySize)) + SpeedPingRoute, http.Header{"Authorization": {good}}},
				"another connection":  {http.MethodGet, prefix + SpeedPingRoute, http.Header{"Authorization": {foreign}}},
				"POST to ping":        {http.MethodPost, prefix + SpeedPingRoute, http.Header{"Authorization": {good}}},
				"GET to up":           {http.MethodGet, prefix + SpeedUpRoute, http.Header{"Authorization": {good}}},
				"PUT to down":         {http.MethodPut, prefix + SpeedDownRoute + "?bytes=1", http.Header{"Authorization": {good}}},
				"query on ping":       {http.MethodGet, prefix + SpeedPingRoute + "?a=1", http.Header{"Authorization": {good}}},
				"longer route":        {http.MethodGet, prefix + SpeedPingRoute + "x", http.Header{"Authorization": {good}}},
				"prefix alone":        {http.MethodGet, prefix, http.Header{"Authorization": {good}}},
				"carrier-shaped up":   {http.MethodPost, prefix + SpeedUpRoute, http.Header{"Authorization": {good}, http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}}},
				"stream path + route": {http.MethodGet, StreamPathForKey(key) + SpeedPingRoute, http.Header{"Authorization": {good}}},
			} {
				mu.Lock()
				before := len(seen)
				mu.Unlock()
				var body io.Reader
				if probe.method != http.MethodGet {
					body = strings.NewReader("x")
				}
				length := int64(0)
				if body != nil {
					length = 1
				}
				response := c.send(t, probe.method, probe.path, probe.header, body, length)
				data, _ := io.ReadAll(response.Body)
				if response.StatusCode != http.StatusNotFound || string(data) != "<html>origin 404 page</html>" {
					t.Fatalf("%s over %s: HTTP %d %q", test, c.name, response.StatusCode, data)
				}
				for name := range response.Header {
					if strings.HasPrefix(strings.ToLower(name), "cuven-") || name == "Server-Timing" {
						t.Fatalf("%s over %s: the decoy's answer has %s", test, c.name, name)
					}
				}
				mu.Lock()
				after := len(seen)
				mu.Unlock()
				if after != before+1 {
					t.Fatalf("%s over %s: the origin saw %d requests", test, c.name, after-before)
				}
			}
			if !opts.SpeedTest {
				// Without the routes, an authorized request gets the decoy too.
				response := c.send(t, http.MethodGet, prefix+SpeedPingRoute, http.Header{"Authorization": {good}}, nil, 0)
				if response.StatusCode != http.StatusNotFound || response.Header.Get(RelayHeader) != "" {
					t.Fatalf("over %s: disabled routes answered HTTP %d", c.name, response.StatusCode)
				}
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for _, header := range seen {
		if header.Get("Authorization") != "" {
			t.Fatal("the origin received Authorization")
		}
	}
}

// The relay announces the routes on carrier responses with speed=1; without
// them its header is what it was before them.
func TestSpeedFeatureAnnounced(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	for speed, want := range map[bool]string{
		true:  "v=1, tcp=1, takeover=1, cover=0, speed=1",
		false: "v=1, tcp=1, takeover=1, cover=0",
	} {
		f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: speed})
		stream := f.dialTCP(t).open(t, key, "")
		_, response := tcpConnectUDP(t, newH3Client(t, f.h3().mustDial(t)), key, "")
		for _, header := range []http.Header{stream.response.Header, response.Header} {
			if got := header.Get(RelayHeader); got != want || ParseRelayFeatures(got).Speed != speed {
				t.Fatalf("speed test %v: Cuven-Relay %q, want %q", speed, got, want)
			}
		}
	}
}

func TestSpeedRequestLimits(t *testing.T) {
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, Keys: [][]byte{other}}, HTTPS3Options{SpeedTest: true})
	for _, c := range speedClients(t, f) {
		for query, status := range map[string]int{
			"":                                   http.StatusBadRequest,
			"?":                                  http.StatusBadRequest,
			"?bytes=":                            http.StatusBadRequest,
			"?bytes=abc":                         http.StatusBadRequest,
			"?bytes=01":                          http.StatusBadRequest,
			"?bytes=-1":                          http.StatusBadRequest,
			"?bytes=+1":                          http.StatusBadRequest,
			"?bytes=1&x=2":                       http.StatusBadRequest,
			"?x=1&bytes=1":                       http.StatusBadRequest,
			"?bytes=100000001":                   http.StatusRequestEntityTooLarge,
			"?bytes=1" + strings.Repeat("0", 18): http.StatusBadRequest,
		} {
			response, body := c.speed(t, key, http.MethodGet, SpeedDownRoute+query, nil)
			checkSpeedAnswer(t, c, response, status, true)
			if len(body) != 0 {
				t.Fatalf("over %s: %q answered a body", c.name, query)
			}
		}
		// An upload that announces more than SpeedMaxBytes is refused before
		// its body is read.
		header := http.Header{"Authorization": {c.authorization(key)}}
		response := c.send(t, http.MethodPost, SpeedPathForKey(key)+SpeedUpRoute, header,
			io.LimitReader(zeroReader{}, SpeedMaxBytes+1), SpeedMaxBytes+1)
		checkSpeedAnswer(t, c, response, http.StatusRequestEntityTooLarge, true)

		// Two requests of a key at a time: a third gets 503, another key is
		// not affected, and the key's room returns when one ends. The two held
		// downloads go on connections of their own: unread on c's connection,
		// they could fill its receive window and hold up the pings' answers
		// (seen once in 96 stressed runs: a ping answered after 60 s).
		var open []*http.Response
		for range SpeedConcurrentPerKey {
			holder := freshSpeedClient(t, f, c)
			response := holder.send(t, http.MethodGet, SpeedPathForKey(key)+SpeedDownRoute+"?bytes=50000000",
				http.Header{"Authorization": {holder.authorization(key)}}, nil, 0)
			checkSpeedAnswer(t, c, response, http.StatusOK, true)
			open = append(open, response)
		}
		response, _ = c.speed(t, key, http.MethodGet, SpeedPingRoute, nil)
		checkSpeedAnswer(t, c, response, http.StatusServiceUnavailable, true)
		if response.Header.Get("Retry-After") != "1" {
			t.Fatalf("over %s: busy answer has Retry-After %q", c.name, response.Header.Get("Retry-After"))
		}
		response, _ = c.speed(t, other, http.MethodGet, SpeedPingRoute, nil)
		checkSpeedAnswer(t, c, response, http.StatusNoContent, true)
		open[0].Body.Close()
		waitSpeedPing(t, c, key)
		open[1].Body.Close()
		waitSpeedIdle(t, f.relay.hub.ring, key)
	}
}

// freshSpeedClient returns a client of c's kind on a new connection.
func freshSpeedClient(t *testing.T, f *tcpRelayFixture, c speedClient) speedClient {
	t.Helper()
	if c.name == "HTTP/3" {
		return h3SpeedClient(t, f.h3())
	}
	return tcpSpeedClient(t, f)
}

// waitSpeedIdle waits until no speed test request of key is in progress.
func waitSpeedIdle(t *testing.T, ring *KeyRing, key []byte) {
	t.Helper()
	quota := &ring.lookupSpeed(SpeedPathForKey(key)).speed
	deadline := time.Now().Add(5 * time.Second)
	for {
		quota.mu.Lock()
		active := quota.active
		quota.mu.Unlock()
		if active == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d speed test requests still in progress", active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitSpeedPing waits until a ping of key is answered with 204.
func waitSpeedPing(t *testing.T, c speedClient, key []byte) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		response, _ := c.speed(t, key, http.MethodGet, SpeedPingRoute, nil)
		if response.StatusCode == http.StatusNoContent {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("over %s: ping still answered HTTP %d", c.name, response.StatusCode)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// setSpeedBudget shrinks the hourly budget and replaces its clock for one test.
func setSpeedBudget(t *testing.T, budget int64) *atomic.Int64 {
	oldBudget, oldClock := speedHourlyBudget, speedClock
	var offset atomic.Int64 // Since speedEpoch.
	speedHourlyBudget = budget
	speedClock = func() time.Time { return speedEpoch.Add(time.Duration(offset.Load())) }
	t.Cleanup(func() { speedHourlyBudget, speedClock = oldBudget, oldClock })
	return &offset
}

func TestSpeedHourlyBudget(t *testing.T) {
	offset := setSpeedBudget(t, 1_000_000)
	offset.Store(int64(30 * time.Second))
	key, other := bytes.Repeat([]byte{7}, KeySize), bytes.Repeat([]byte{8}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key, Keys: [][]byte{other}}, HTTPS3Options{SpeedTest: true})
	c := speedClients(t, f)
	response, body := c[0].speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=600000", nil)
	checkSpeedAnswer(t, c[0], response, http.StatusOK, true)
	if len(body) != 600_000 {
		t.Fatalf("downloaded %d bytes", len(body))
	}
	// Refused requests cost nothing.
	response, _ = c[1].speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=100000001", nil)
	checkSpeedAnswer(t, c[1], response, http.StatusRequestEntityTooLarge, true)
	// 600 kB + 500 kB is over the budget, on either transport and either
	// route; the whole hour's charge is in minute 0, so it frees up at 60:00.
	for _, c := range c {
		response, _ = c.speed(t, key, http.MethodPost, SpeedUpRoute, make([]byte, 500_000))
		checkSpeedAnswer(t, c, response, http.StatusTooManyRequests, true)
		if got := response.Header.Get("Retry-After"); got != "3570" {
			t.Fatalf("over %s: Retry-After %q", c.name, got)
		}
		response, _ = c.speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=400001", nil)
		checkSpeedAnswer(t, c, response, http.StatusTooManyRequests, true)
	}
	// Exactly the rest fits; the other key has its own budget; pings cost
	// nothing.
	response, body = c[1].speed(t, key, http.MethodPost, SpeedUpRoute, make([]byte, 400_000))
	checkSpeedAnswer(t, c[1], response, http.StatusOK, true)
	response, _ = c[0].speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=1", nil)
	checkSpeedAnswer(t, c[0], response, http.StatusTooManyRequests, true)
	response, _ = c[0].speed(t, key, http.MethodGet, SpeedPingRoute, nil)
	checkSpeedAnswer(t, c[0], response, http.StatusNoContent, true)
	response, _ = c[0].speed(t, other, http.MethodGet, SpeedDownRoute+"?bytes=1000000", nil)
	checkSpeedAnswer(t, c[0], response, http.StatusOK, true)
	// An hour later the budget is back.
	offset.Store(int64(time.Hour + 30*time.Second))
	response, _ = c[0].speed(t, key, http.MethodGet, SpeedDownRoute+"?bytes=1000000", nil)
	checkSpeedAnswer(t, c[0], response, http.StatusOK, true)
}

// The budget counts in one-minute slots over a sliding hour, and returns
// what a request did not use.
func TestSpeedQuota(t *testing.T) {
	setSpeedBudget(t, 1000)
	var q speedQuota
	at := func(d time.Duration) time.Time { return speedEpoch.Add(d) }
	minute, _, ok := q.reserve(at(10*time.Second), 600)
	if !ok || minute != 0 {
		t.Fatalf("first reservation: minute %d, %v", minute, ok)
	}
	q.refund(minute, 200) // 400 used in minute 0.
	if _, _, ok := q.reserve(at(20*time.Minute), 500); !ok {
		t.Fatal("reservation within the budget refused")
	}
	// 900 used: 100 more fit, 101 wait until minute 0 leaves the hour.
	if _, wait, ok := q.reserve(at(30*time.Minute), 101); ok || wait != 30*time.Minute {
		t.Fatalf("over the budget: wait %v, %v", wait, ok)
	}
	// 501 wait for minute 20 too.
	if _, wait, ok := q.reserve(at(30*time.Minute), 501); ok || wait != 50*time.Minute {
		t.Fatalf("over the budget: wait %v, %v", wait, ok)
	}
	if _, _, ok := q.reserve(at(30*time.Minute), 100); !ok {
		t.Fatal("the rest of the budget refused")
	}
	// At 60:00 minute 0 has left the hour.
	if _, _, ok := q.reserve(at(60*time.Minute), 400); !ok {
		t.Fatal("expired charge still counted")
	}
	// A refund for a slot that was reused for a later minute is dropped.
	q.refund(0, 1000)
	if _, _, ok := q.reserve(at(60*time.Minute+time.Second), 1); ok {
		t.Fatal("a stale refund freed budget")
	}
	// Never more than the budget in one request, and at least a second's wait.
	if _, wait, ok := (&speedQuota{}).reserve(at(0), 1001); ok || wait != time.Hour {
		t.Fatalf("request over the budget: wait %v, %v", wait, ok)
	}
	for range SpeedConcurrentPerKey {
		if !q.enter() {
			t.Fatal("enter refused below the limit")
		}
	}
	if q.enter() {
		t.Fatal("enter beyond the limit")
	}
	q.leave()
	if !q.enter() {
		t.Fatal("enter refused after leave")
	}
}

// Answers in progress stop when the key is removed and when the relay shuts
// down.
func TestSpeedAnswersStop(t *testing.T) {
	ring, err := NewKeyRing(ringKeys(1, 2))
	if err != nil {
		t.Fatal(err)
	}
	f := tcpStartRelay(t, RelayConfig{KeyRing: ring}, HTTPS3Options{SpeedTest: true})
	clients := speedClients(t, f)
	start := func(c speedClient, key []byte) *http.Response {
		response := c.send(t, http.MethodGet, SpeedPathForKey(key)+SpeedDownRoute+"?bytes=100000000",
			http.Header{"Authorization": {c.authorization(key)}}, nil, 0)
		checkSpeedAnswer(t, c, response, http.StatusOK, true)
		return response
	}
	ended := func(c speedClient, response *http.Response, what string) {
		t.Helper()
		done := make(chan int64, 1)
		go func() {
			n, _ := io.Copy(io.Discard, response.Body)
			done <- n
		}()
		select {
		case n := <-done:
			if n >= SpeedMaxBytes {
				t.Fatalf("over %s: the whole download arrived after %s", c.name, what)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("over %s: the download continues after %s", c.name, what)
		}
	}
	var removed, kept []*http.Response
	for _, c := range clients {
		removed = append(removed, start(c, ringKey(1)))
		kept = append(kept, start(c, ringKey(2)))
	}
	if _, _, err := ring.Replace(ringKeys(2)); err != nil {
		t.Fatal(err)
	}
	for i, c := range clients {
		ended(c, removed[i], "the key's removal")
	}
	// The kept key's downloads continue.
	for i := range clients {
		if _, err := io.ReadFull(kept[i].Body, make([]byte, 1<<20)); err != nil {
			t.Fatal(err)
		}
	}
	f.relay.hub.speed.close()
	for i, c := range clients {
		ended(c, kept[i], "shutdown")
	}
}

// The connection window stays at 512 KiB, and stream windows at 256 KiB, unless the connection carries an
// authorized session (to 5 MiB and 4 MiB) or speed test upload (to speedReceiveWindow); the initial windows, which a
// prober sees in the transport parameters, are unchanged.
func TestSpeedReceiveWindow(t *testing.T) {
	old := https3QUICConfig(RelayConfig{}, HTTPS3Options{})
	if old.InitialStreamReceiveWindow != 64<<10 || old.InitialConnectionReceiveWindow != 128<<10 ||
		old.MaxStreamReceiveWindow != carrierStreamWindow || old.MaxConnectionReceiveWindow != carrierConnectionWindow ||
		old.AllowConnectionWindowIncrease == nil || old.AllowStreamWindowIncrease == nil {
		t.Fatalf("windows without the speed test: %+v", old)
	}
	speed := https3QUICConfig(RelayConfig{}, HTTPS3Options{SpeedTest: true})
	if speed.MaxConnectionReceiveWindow != speedReceiveWindow || speed.InitialStreamReceiveWindow != 64<<10 {
		t.Fatalf("windows with the speed test: %+v", speed)
	}
	slot := &https3Slot{admission: newHTTPS3Admission(1, 1)}
	if !slot.growWindow(https3ConnectionWindow - https3InitialConnectionWindow - 1) {
		t.Fatal("growth within the window refused")
	}
	if !slot.growWindow(1) || slot.growWindow(1) {
		t.Fatal("the window grew past 512 KiB")
	}
	slot.carrier.Store(true)
	if !slot.growWindow(carrierConnectionWindow-https3ConnectionWindow) || slot.growWindow(1) {
		t.Fatal("a carrier connection's window is not bounded by carrierConnectionWindow")
	}
	slot.speedUpload.Store(true)
	if !slot.growWindow(speedReceiveWindow-carrierConnectionWindow) || slot.growWindow(1) {
		t.Fatal("a speed test connection's window is not bounded by speedReceiveWindow")
	}
}

// TestCarrierStreamWindowGrows: a connection's streams may grow past https3StreamWindow only once it carries an
// authorized CONNECT-UDP session, and then to carrierStreamWindow.
func TestCarrierStreamWindowGrows(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	client := newH3Client(t, f.h3().mustDial(t))
	// A request first (the decoy's), so the connection is promoted and visible in its slot.
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://relay.test/", nil)
	if response, err := client.http.RoundTrip(request); err == nil {
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	var slot *https3Slot
	f.relay.admission.mu.Lock()
	for s := range f.relay.admission.slots {
		slot = s
	}
	f.relay.admission.mu.Unlock()
	var conn *quic.Conn
	if slot != nil {
		conn = slot.connection() // outside the admission lock, which it takes
	}
	if conn == nil {
		t.Fatal("no served connection")
	}
	if !allowStreamWindowIncrease(conn, https3StreamWindow) || allowStreamWindowIncrease(conn, https3StreamWindow+1) {
		t.Fatal("an unauthorized connection's stream window is not bounded by https3StreamWindow")
	}
	authorize(t, client, key)
	if !slot.carrier.Load() {
		t.Fatal("authorization did not mark the connection a carrier")
	}
	if !allowStreamWindowIncrease(conn, carrierStreamWindow) || allowStreamWindowIncrease(conn, carrierStreamWindow+1) {
		t.Fatal("an authorized carrier's stream window is not bounded by carrierStreamWindow")
	}
}

func TestSpeedUploadWindowGrows(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{SpeedTest: true})
	proxy := newDelayProxy(t, f.udp, 20*time.Millisecond)
	h3 := &https3Fixture{cert: f.cert, addr: proxy, upstream: f.upstream}
	c := h3SpeedClient(t, h3)
	response, body := c.speed(t, key, http.MethodPost, SpeedUpRoute, make([]byte, 8<<20))
	checkSpeedAnswer(t, c, response, http.StatusOK, true)
	if string(body) != strconv.Itoa(8<<20) {
		t.Fatalf("upload answered %q", body)
	}
	var grown uint64
	f.relay.admission.mu.Lock()
	for slot := range f.relay.admission.slots {
		if slot.speedUpload.Load() {
			grown = max(grown, slot.window.Load())
		}
	}
	f.relay.admission.mu.Unlock()
	if grown+https3InitialConnectionWindow <= https3ConnectionWindow {
		t.Fatalf("the upload's connection window grew by %d bytes only", grown)
	}
}

// streamCreditTracer records, per stream, the largest MAX_STREAM_DATA a QUIC
// client receives from the relay.
type streamCreditTracer struct {
	mu     sync.Mutex
	credit map[quic.StreamID]uint64
}

func (s *streamCreditTracer) AddProducer() qlogwriter.Recorder { return s }
func (s *streamCreditTracer) Close() error                     { return nil }

func (s *streamCreditTracer) RecordEvent(event qlogwriter.Event) {
	received, ok := event.(qlog.PacketReceived)
	if !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, frame := range received.Frames {
		if f, ok := frame.Frame.(*qlog.MaxStreamDataFrame); ok {
			s.credit[f.StreamID] = max(s.credit[f.StreamID], uint64(f.MaximumStreamData))
		}
	}
}

func (s *streamCreditTracer) largest(id quic.StreamID) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credit[id]
}

// An unauthenticated upload to the decoy sees the same stream window with the
// speed test as without it: the relay grants stream credit past
// https3StreamWindow only on a connection that carries an authorized speed
// test upload, so the option adds nothing an active prober can measure. The
// upload is large and the path slow enough that quic-go's auto-tuning would
// otherwise grow the stream's window to well past 512 KiB.
func TestSpeedDecoyUploadStreamWindow(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer origin.Close()
	key := bytes.Repeat([]byte{7}, KeySize)
	const size = 1000 << 10
	for _, speed := range []bool{true, false} {
		f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DecoyURL: origin.URL, SpeedTest: speed})
		proxy := newDelayProxy(t, f.udp, 10*time.Millisecond)
		tracer := &streamCreditTracer{credit: make(map[quic.StreamID]uint64)}
		socket := localSocket(t)
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, proxy, f.cert.client(http3.NextProtoH3), &quic.Config{
			EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second,
			Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
				return tracer
			},
		})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.CloseWithError(0, "") })
		client := newH3Client(t, conn)
		c := speedClient{name: "HTTP/3", rt: client.http}
		response := c.send(t, http.MethodPost, "/upload/form", http.Header{}, bytes.NewReader(make([]byte, size)), size)
		io.Copy(io.Discard, response.Body)
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("speed test %v: the decoy answered HTTP %d", speed, response.StatusCode)
		}
		// The request is the client's first bidirectional stream. Its bytes
		// are the body plus the HEADERS frame and the DATA frame headers.
		const framing = 16 << 10
		if credit := tracer.largest(0); credit == 0 || credit > size+framing+https3StreamWindow {
			t.Fatalf("speed test %v: the relay granted stream credit up to %d bytes for a %d byte upload", speed, credit, size)
		}
		if speed {
			// The same relay lets a speed test upload's streams grow.
			f.relay.admission.mu.Lock()
			var slot *https3Slot
			for s := range f.relay.admission.slots {
				slot = s
			}
			f.relay.admission.mu.Unlock()
			var served *quic.Conn
			if slot != nil {
				served = slot.connection()
			}
			if served == nil {
				t.Fatal("no served connection")
			}
			if !allowStreamWindowIncrease(served, https3StreamWindow) ||
				allowStreamWindowIncrease(served, https3StreamWindow+1) {
				t.Fatal("an unauthorized connection's stream window is not bounded by https3StreamWindow")
			}
			slot.speedUpload.Store(true)
			if !allowStreamWindowIncrease(served, speedReceiveWindow) {
				t.Fatal("a speed test upload's stream window cannot grow")
			}
		}
	}
}

// newDelayProxy forwards UDP between one client and target, delaying every
// datagram by delay in each direction.
func newDelayProxy(t *testing.T, target *net.UDPAddr, delay time.Duration) *net.UDPAddr {
	t.Helper()
	front := localSocket(t)
	back := localSocket(t)
	var client atomic.Pointer[net.UDPAddr]
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() {
		cancel()
		front.Close()
		back.Close()
		wg.Wait()
	})
	forward := func(from, to *net.UDPConn, destination func() *net.UDPAddr, remember bool) {
		defer wg.Done()
		buffer := make([]byte, 2048)
		for {
			n, addr, err := from.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			if remember {
				client.Store(addr)
			}
			packet := bytes.Clone(buffer[:n])
			time.AfterFunc(delay, func() {
				if ctx.Err() == nil {
					if dst := destination(); dst != nil {
						to.WriteToUDP(packet, dst)
					}
				}
			})
		}
	}
	wg.Add(2)
	go forward(front, back, func() *net.UDPAddr { return target }, true)
	go forward(back, front, client.Load, false)
	return front.LocalAddr().(*net.UDPAddr)
}

// growUntilRefused grows s as quic-go would: the raise at authorization, then auto-tuning's doublings, then ever
// smaller steps, each until refused.
func growUntilRefused(s *https3Slot) {
	for _, delta := range []uint64{carrierRaiseConnection - https3InitialConnectionWindow, 128 << 10, 256 << 10,
		1 << 20, 2 << 20, 64 << 10, 4 << 10, 1} {
		for s.growWindow(delta) {
		}
	}
}

// TestCarrierWindowBudget pins the lead's bound on the carrier windows: N connections that stop being read hold at
// most budget + N × https3ConnectionWindow together (each keeps today's window outside the budget); a connection
// refused a growth keeps what it has, at least today's window, counts once in carrier_window_budget_full, and may
// still take a smaller growth that fits; a speed test upload draws on the same budget; a released connection
// returns what it held.
func TestCarrierWindowBudget(t *testing.T) {
	const n = 8
	counters := &RelayCounters{}
	a := newHTTPS3Admission(n+preAuthBudget, n)
	a.counters = counters
	// Room for two carriers' full growth and part of a third: not a whole multiple, so one ends part-raised.
	full := uint64(carrierConnectionWindow - https3ConnectionWindow)
	a.windowBudget = 2*full + full/3 + 12345
	slots := make([]*https3Slot, n)
	for i := range slots {
		slots[i] = &https3Slot{admission: a}
		slots[i].carrier.Store(true)
		growUntilRefused(slots[i])
	}
	var held, raised uint64
	partial := 0
	for i, s := range slots {
		window := s.window.Load() + https3InitialConnectionWindow
		held += window
		raised += s.raised.Load()
		if window < https3ConnectionWindow || window > carrierConnectionWindow {
			t.Fatalf("connection %d: window %d, outside [%d, %d]", i, window, https3ConnectionWindow, carrierConnectionWindow)
		}
		if s.raised.Load() != window-https3ConnectionWindow {
			t.Fatalf("connection %d: holds %d of the budget for a window of %d", i, s.raised.Load(), window)
		}
		if window > https3ConnectionWindow && window < carrierConnectionWindow {
			partial++
		}
	}
	if bound := a.windowBudget + n*https3ConnectionWindow; held > bound {
		t.Fatalf("%d connections hold %d bytes of window, over budget + n × %d = %d", n, held, https3ConnectionWindow, bound)
	}
	if got := a.windowRaised.Load(); got != raised || got != a.windowBudget {
		t.Fatalf("the budget records %d raised, the connections hold %d, budget %d (fill it exactly)", got, raised,
			a.windowBudget)
	}
	if partial != 1 || slots[0].window.Load()+https3InitialConnectionWindow != carrierConnectionWindow {
		t.Fatalf("%d part-raised connections, first at %d", partial, slots[0].window.Load()+https3InitialConnectionWindow)
	}
	if got := counters.CarrierWindowBudgetFull.Load(); got != n-2 {
		t.Fatalf("carrier_window_budget_full %d, want %d (every connection the budget refused, once)", got, n-2)
	}
	// Freed budget lets a refused connection grow again; a speed test upload draws on the budget too.
	a.mu.Lock()
	a.slots[slots[0]] = struct{}{}
	a.total++
	slots[0].releaseLocked()
	a.mu.Unlock()
	last := slots[n-1]
	if !last.growWindow(1 << 20) {
		t.Fatal("a connection refused once cannot grow after budget was freed")
	}
	speed := &https3Slot{admission: a}
	speed.speedUpload.Store(true)
	growUntilRefused(speed)
	if a.windowRaised.Load() != a.windowBudget || speed.raised.Load() != speed.window.Load()+https3InitialConnectionWindow-https3ConnectionWindow {
		t.Fatalf("speed upload: raised %d of budget %d, holds %d", a.windowRaised.Load(), a.windowBudget, speed.raised.Load())
	}
	// Releasing every connection returns the budget; a growth after release returns its own share.
	a.mu.Lock()
	for _, s := range append(slots[1:], speed) {
		a.slots[s] = struct{}{}
		a.total++
		s.releaseLocked()
	}
	a.mu.Unlock()
	if got := a.windowRaised.Load(); got != 0 {
		t.Fatalf("released connections still hold %d bytes of the budget", got)
	}
	late := &https3Slot{admission: a}
	late.carrier.Store(true)
	late.closed.Store(true)
	growUntilRefused(late)
	if got := a.windowRaised.Load(); got != 0 {
		t.Fatalf("a growth after release holds %d bytes of the budget", got)
	}
}

// TestCarrierWindowBudgetConcurrent: connections growing and releasing at once never take the budget past its
// bound, and leave nothing held once all are released (run with -race).
func TestCarrierWindowBudgetConcurrent(t *testing.T) {
	const n = 64
	a := newHTTPS3Admission(n+preAuthBudget, n)
	a.windowBudget = 7 * (carrierConnectionWindow - https3ConnectionWindow) / 2
	var over atomic.Bool
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			s := &https3Slot{admission: a}
			s.carrier.Store(true)
			s.speedUpload.Store(i%5 == 0)
			grow := func() {
				for range 4 {
					growUntilRefused(s)
					if a.windowRaised.Load() > a.windowBudget {
						over.Store(true)
					}
				}
			}
			var inner sync.WaitGroup
			inner.Go(grow)
			inner.Go(grow)
			if i%2 == 0 {
				inner.Go(func() {
					a.mu.Lock()
					a.slots[s] = struct{}{}
					a.total++
					s.releaseLocked()
					a.mu.Unlock()
				})
			}
			inner.Wait()
			if i%2 == 1 {
				a.mu.Lock()
				a.slots[s] = struct{}{}
				a.total++
				s.releaseLocked()
				a.mu.Unlock()
			}
		})
	}
	wg.Wait()
	if over.Load() {
		t.Fatal("the raised windows went past the budget")
	}
	if got := a.windowRaised.Load(); got != 0 {
		t.Fatalf("after every release the budget still holds %d bytes", got)
	}
}

func TestCarrierWindowBudgetFromMemoryLimit(t *testing.T) {
	previous := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
	debug.SetMemoryLimit(256 << 20)
	if got := carrierWindowBudget(); got != 64<<20 {
		t.Fatalf("GOMEMLIMIT 256 MiB: budget %d, want 64 MiB", got)
	}
	debug.SetMemoryLimit(math.MaxInt64)
	if got, want := carrierWindowBudget(), windowBudgetFor(math.MaxInt64, hostMemory(os.ReadFile)); got != want {
		t.Fatalf("no GOMEMLIMIT: budget %d, want the host rule's %d", got, want)
	}
}

// TestCarrierWindowBudgetFromHost (R2's minor): without GOMEMLIMIT the budget is an eighth of the host's memory, its
// cgroup limit when it has one (v2, else v1) and physical memory otherwise, at most 256 MiB.
func TestCarrierWindowBudgetFromHost(t *testing.T) {
	const meminfo = "MemTotal:        1015808 kB\nMemFree:          123456 kB\n" // 992 MiB
	files := func(m map[string]string) func(string) ([]byte, error) {
		return func(name string) ([]byte, error) {
			if v, ok := m[name]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		}
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		host  uint64
	}{
		{"physical only", map[string]string{"/proc/meminfo": meminfo}, 992 << 20},
		{"cgroup v2 below physical", map[string]string{"/proc/meminfo": meminfo, "/sys/fs/cgroup/memory.max": "536870912\n"}, 512 << 20},
		{"cgroup v2 unlimited", map[string]string{"/proc/meminfo": meminfo, "/sys/fs/cgroup/memory.max": "max\n"}, 992 << 20},
		{"cgroup v1", map[string]string{"/proc/meminfo": meminfo, "/sys/fs/cgroup/memory/memory.limit_in_bytes": "268435456"}, 256 << 20},
		{"cgroup v1 unlimited", map[string]string{"/proc/meminfo": meminfo, "/sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712"}, 992 << 20},
		{"cgroup above physical", map[string]string{"/proc/meminfo": meminfo, "/sys/fs/cgroup/memory.max": "4294967296"}, 992 << 20},
		{"unknown", nil, 0},
		// Under systemd without a private cgroup namespace (R2): the unit's MemoryMax= is only in its own directory.
		{"cgroup v2 unit", map[string]string{"/proc/meminfo": meminfo,
			"/proc/self/cgroup": "0::/system.slice/cuven-relay.service\n",
			"/sys/fs/cgroup/system.slice/cuven-relay.service/memory.max": "536870912\n",
			"/sys/fs/cgroup/system.slice/memory.max":                     "max\n"}, 512 << 20},
		{"cgroup v2 parent tighter", map[string]string{"/proc/meminfo": meminfo,
			"/proc/self/cgroup": "0::/system.slice/cuven-relay.service\n",
			"/sys/fs/cgroup/system.slice/cuven-relay.service/memory.max": "1073741824\n",
			"/sys/fs/cgroup/system.slice/memory.max":                     "268435456\n"}, 256 << 20},
		{"cgroup v1 unit", map[string]string{"/proc/meminfo": meminfo,
			"/proc/self/cgroup": "12:pids:/system.slice/x.service\n4:memory:/system.slice/x.service\n1:name=systemd:/system.slice/x.service\n",
			"/sys/fs/cgroup/memory/system.slice/x.service/memory.limit_in_bytes": "402653184\n",
			"/sys/fs/cgroup/memory/memory.limit_in_bytes":                        "9223372036854771712\n"}, 384 << 20},
		{"cgroup v2 unit unlimited", map[string]string{"/proc/meminfo": meminfo,
			"/proc/self/cgroup": "0::/user.slice\n", "/sys/fs/cgroup/user.slice/memory.max": "max"}, 992 << 20},
	} {
		if got := hostMemory(files(c.files)); got != c.host {
			t.Errorf("%s: host memory %d, want %d", c.name, got, c.host)
		}
	}
	for _, c := range []struct {
		limit int64
		host  uint64
		want  uint64
	}{
		{math.MaxInt64, 512 << 20, 64 << 20},             // a 512 MiB VPS
		{math.MaxInt64, 1 << 30, 128 << 20},              // 1 GiB
		{math.MaxInt64, 8 << 30, carrierWindowBudgetMax}, // capped
		{math.MaxInt64, 0, carrierWindowBudgetMax},       // unknown host
		{256 << 20, 8 << 30, 64 << 20},                   // GOMEMLIMIT wins when set
	} {
		if got := windowBudgetFor(c.limit, c.host); got != c.want {
			t.Errorf("GOMEMLIMIT %d, host %d: budget %d, want %d", c.limit, c.host, got, c.want)
		}
	}
}

// FuzzHostMemory: the cgroup and meminfo parsers never panic, and a limit is never read as more than its digits say.
func FuzzHostMemory(f *testing.F) {
	f.Add([]byte("max\n"), []byte("MemTotal: 1015808 kB\n"))
	f.Add([]byte("536870912"), []byte("MemTotal: 18446744073709551615 kB"))
	f.Fuzz(func(t *testing.T, cgroup, meminfo []byte) {
		if v := parseCgroupLimit(cgroup); v >= 1<<62 {
			t.Fatalf("cgroup limit %d", v)
		}
		parseMemTotal(meminfo)
		hostMemory(func(name string) ([]byte, error) {
			switch name {
			case "/proc/meminfo":
				return meminfo, nil
			case "/proc/self/cgroup":
				return append([]byte("0::"), cgroup...), nil // the fuzzed bytes as a cgroup path too
			}
			return cgroup, nil
		})
	})
}

// TestPatch22Wired: once quic-go patch 22 is listed in CUVEN.md, the relay's real request stream must have the two
// methods the relay reaches through interfaces (RaiseReceiveWindow for the raise at authorization, UnsentBytes for
// the capsule backlog bound); otherwise both would stay silently off.
func TestPatch22Wired(t *testing.T) {
	notes, err := os.ReadFile("../third_party/quic-go/CUVEN.md")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\| 22 \|`).Match(notes) {
		t.Skip("quic-go patch 22 is not in CUVEN.md yet")
	}
	if _, ok := any((*http3.Stream)(nil)).(windowRaiser); !ok {
		t.Error("patch 22 is listed, but *http3.Stream has no RaiseReceiveWindow(uint64, uint64): the raise at authorization is off")
	}
	if _, ok := any((*http3.Stream)(nil)).(unsentStream); !ok {
		t.Error("patch 22 is listed, but *http3.Stream has no UnsentBytes() int: the capsule backlog bound is off")
	}
}

// TestCarrierWindowAutoTune: with quic-go's own growth steps (the raise, then auto-tuning's doublings), a carrier the
// budget refuses still reaches today's 512 KiB, which needs no budget; one with budget reaches the carrier bound.
func TestCarrierWindowAutoTune(t *testing.T) {
	autoTune := func(s *https3Slot) {
		s.growWindow(carrierRaiseConnection - https3InitialConnectionWindow) // may be refused
		for {
			size := s.window.Load() + https3InitialConnectionWindow
			if !s.growWindow(min(size, carrierConnectionWindow-size)) || size >= carrierConnectionWindow {
				return
			}
		}
	}
	a := newHTTPS3Admission(2+preAuthBudget, 2)
	a.windowBudget = 0
	refused := &https3Slot{admission: a}
	refused.carrier.Store(true)
	autoTune(refused)
	if got := refused.window.Load() + https3InitialConnectionWindow; got != https3ConnectionWindow {
		t.Fatalf("a carrier with no budget auto-tuned to %d, want today's %d", got, https3ConnectionWindow)
	}
	a.windowBudget = carrierWindowBudgetMax
	granted := &https3Slot{admission: a}
	granted.carrier.Store(true)
	autoTune(granted)
	if got := granted.window.Load() + https3InitialConnectionWindow; got != carrierConnectionWindow {
		t.Fatalf("a carrier with budget auto-tuned to %d, want %d", got, carrierConnectionWindow)
	}
}

// TestCarrierRaisedAtAuthorization: an authorized CONNECT-UDP stream is granted carrierRaiseStream of credit by the
// time its 200 arrives, and its connection's raise past 512 KiB is taken from the window budget (lead's decision
// A, quic-go patch 22). Skipped on a quic-go without patch 22.
func TestCarrierRaisedAtAuthorization(t *testing.T) {
	if _, ok := any((*http3.Stream)(nil)).(windowRaiser); !ok {
		t.Skip("quic-go patch 22 (RaiseReceiveWindow) is not vendored yet")
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	tracer := &streamCreditTracer{credit: make(map[quic.StreamID]uint64)}
	transport := &quic.Transport{Conn: localSocket(t)}
	t.Cleanup(func() { transport.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	conn, err := transport.Dial(ctx, f.udp, f.cert.client(http3.NextProtoH3), &quic.Config{
		EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second,
		Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer },
	})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	stream, _ := authorize(t, newH3Client(t, conn), key)
	if credit := tracer.largest(stream.StreamID()); credit < carrierRaiseStream {
		t.Fatalf("the authorized stream had %d bytes of credit at its 200, want ≥ %d", credit, carrierRaiseStream)
	}
	// At least the raise (auto-tuning may have grown it since), at most the carrier bound.
	want := uint64(carrierRaiseConnection - https3ConnectionWindow)
	if raised := f.relay.admission.windowRaised.Load(); raised < want || raised > carrierConnectionWindow-https3ConnectionWindow {
		t.Fatalf("the window budget holds %d bytes for the raised connection, want ≥ %d", raised, want)
	}
}
