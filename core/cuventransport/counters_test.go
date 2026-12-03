package cuventransport

import (
	"bytes"
	"io"
	"net"
	"net/http"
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
	if status := mirageCarrier(t, device, key); status != http.StatusOK {
		t.Fatalf("device: HTTP %d", status)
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
