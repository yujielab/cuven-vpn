package cuventransport

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestRelayCounters: each operator counter moves on its event, over TCP and the twin address.
func TestRelayCounters(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	cert := newTestCertificate(t)
	origin := scriptedOrigin(t, cert, func(c net.Conn) { io.Copy(io.Discard, c); c.Close() })
	twin := twinOptions(t, cert, origin, cert.roots)
	counters := &RelayCounters{}
	f := tcpStartRelayWithCert(t, cert, RelayConfig{Key: key}, HTTPS3Options{Twin: twin, Counters: counters})

	// A carrier session over the TCP port that relays a WireGuard frame each way (twice: counted once), a second
	// carrier stream on the connection (refused, 409), then a decoy request on the same connection.
	client := f.dialTCP(t)
	stream := client.open(t, key, "")
	stream.exchangeProbe(t)
	for range 2 {
		stream.send(t, Data, wireGuardData(0x44))
		_, peer := read(t, f.upstream)
		write(t, f.upstream, peer, wireGuardData(0x55))
		if kind, _ := stream.receive(t); kind != Data {
			t.Fatalf("got %v, want data", kind)
		}
	}
	if response, _ := client.post(t, StreamPathForKey(key), client.carrierHeader(t, key, "")); response.StatusCode != http.StatusConflict {
		t.Fatalf("second carrier stream got HTTP %d", response.StatusCode)
	}
	request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://relay.test/missing", nil)
	response, err := client.http.RoundTrip(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	// On the twin address: a device (valid token, a carrier session), its hello replayed, and a plain visitor.
	addr := twin.Listener.Addr().String()
	device := mirageDial(t, addr, f.cert, key)
	// The device keeps its carrier stream open until the counters are read: cancelled right after the 200, the
	// stream can end before the relay's flush of the 200 returns, and then no session starts (nor is counted).
	session := mirageCarrierStream(t, device, key)
	defer session.Body.Close()
	if session.StatusCode != http.StatusOK {
		t.Fatalf("device: HTTP %d", session.StatusCode)
	}
	hello := device.HandshakeState.Hello.Raw
	replay, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer replay.Close()
	replay.Write(append([]byte{22, 3, 1, byte(len(hello) >> 8), byte(len(hello))}, hello...))
	visitor, err := net.Dial("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer visitor.Close()
	visitor.Write([]byte("GET / HTTP/1.1\r\nHost: relay.test\r\n\r\n"))

	want := map[string]uint64{"carrier_sessions": 2, "carrier_refused": 1, "carrier_relayed": 1, "decoy_requests": 1, "mirage_valid": 1, "mirage_replays": 1,
		"mirage_misses": 1, "twin_splices": 2, "twin_refused": 0}
	deadline := time.Now().Add(3 * time.Second)
	for {
		got := counters.Snapshot()
		for k := range got {
			if strings.HasPrefix(k, "fec_") { // process-wide (FECRelayCounters), not this relay's
				delete(got, k)
			}
		}
		equal := len(got) == len(want)
		for k, v := range want {
			equal = equal && got[k] == v
		}
		if equal {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("counters %v, want %v", got, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRelayCountersRefusals: carrier_refused counts a TCP 503 (relay busy) and an HTTP/3 409 (a second CONNECT-UDP
// stream on a connection).
func TestRelayCountersRefusals(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	counters := &RelayCounters{}
	f := tcpStartRelay(t, RelayConfig{Key: key, MaxPeers: 1}, HTTPS3Options{Counters: counters})
	first := f.dialTCP(t).open(t, key, "")
	client := f.dialTCP(t)
	if response, _ := client.post(t, StreamPathForKey(key), client.carrierHeader(t, key, "")); response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("carrier beyond MaxPeers got HTTP %d", response.StatusCode)
	}
	if got := counters.CarrierRefused.Load(); got != 1 {
		t.Fatalf("after a TCP 503: carrier_refused %d", got)
	}
	first.exchangeProbe(t)

	g := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{Counters: counters})
	h3 := newH3Client(t, g.h3().mustDial(t))
	authorize(t, h3, key)
	authorization, err := HTTPS3Authorization(key, h3.conn.ConnectionState().TLS)
	if err != nil {
		t.Fatal(err)
	}
	if _, status := connectUDP(t, h3, ConnectUDPPathForKey(key), authorization); status != http.StatusConflict {
		t.Fatalf("a second CONNECT-UDP got HTTP %d", status)
	}
	if got := counters.CarrierRefused.Load(); got != 2 {
		t.Fatalf("after an HTTP/3 409: carrier_refused %d", got)
	}
}
