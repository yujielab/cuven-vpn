package cuventransport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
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

	want := map[string]uint64{"carrier_sessions": 2, "carrier_refused": 1, "carrier_relayed": 1, "carrier_capsule_dropped": 0, "carrier_too_early": 0, "carrier_window_budget_full": 0,
		"carrier_capsules_sent": 0, "carrier_downlink_bbr1": 0, "carrier_downlink_bbr3": 0, "carrier_downlink_breaker": 0, "carrier_downlink_withdrawn": 0,
		"carrier_split_pieces_sent": 0, "carrier_split_pieces_received": 0, "carrier_split_incomplete": 0,
		"carrier_sendq_overflow": 0, "carrier_sendq_codel": 0, "carrier_tcp_streams": 0, "carrier_tcp_refused": 0, "carrier_tcp_session_peak": 0,
		"carrier_tcp_dial_failed": 0, "carrier_cc_bbr1": 0, "carrier_cc_bbr3": 0, "decoy_requests": 1, "mirage_valid": 1, "mirage_replays": 1,
		"mirage_misses": 1, "twin_splices": 2, "twin_refused": 0,
		// Real counters this run does not exercise: bb1 grants (downlink_cc.go), TCP-TERM losstol (trmController), Mirage on
		// the QUIC port (mirage_quic.go).
		"cc_trm_losstol": 0, "mirage_quic_splices": 0, "mirage_quic_refused": 0,
		// UDP-TERM (udp_term_egress.go), not served by this relay.
		"udp_term_flows": 0, "udp_term_refused": 0, "udp_term_flow_limited": 0, "udp_term_dial_failed": 0,
		"udp_term_dropped_up": 0, "udp_term_dropped_down": 0, "udp_term_idle_reaped": 0}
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

// fakeDatagramStream is a DatagramWriter that refuses datagrams over max and has no stream credit when full.
type fakeDatagramStream struct {
	max  int
	full bool
	sent [][]byte
}

// fakeUnsentStream is a fakeDatagramStream with patch 22's UnsentBytes.
type fakeUnsentStream struct {
	fakeDatagramStream
	unsent int
}

func (f *fakeUnsentStream) UnsentBytes() int { return f.unsent }

// TestCapsuleBacklog: a downstream capsule that would leave more than CapsuleBacklog unsent on the stream is dropped
// and counted though the window has room; the bound is max(64 KiB, 50 ms at cwnd/srtt).
func TestCapsuleBacklog(t *testing.T) {
	if got := CapsuleBacklog(1<<20, 100*time.Millisecond); got != 512<<10 {
		t.Fatalf("1 MiB per 100 ms: %d, want 512 KiB", got)
	}
	if got := CapsuleBacklog(32<<10, 100*time.Millisecond); got != minCapsuleBacklog {
		t.Fatalf("a small window: %d, want the 64 KiB floor", got)
	}
	if got := CapsuleBacklog(1<<20, 0); got != minCapsuleBacklog {
		t.Fatalf("no RTT sample: %d, want the floor", got)
	}
	stream := &fakeUnsentStream{fakeDatagramStream: fakeDatagramStream{max: 100}}
	counters := &RelayCounters{}
	w := &limitedDatagramWriter{stream: stream, prefix: 2, counters: counters,
		backlog: func() int { return CapsuleBacklog(32<<10, 100*time.Millisecond) }}
	stream.unsent = minCapsuleBacklog - 1200
	if err := w.TryWriteAll(make([]byte, 1200)); err != nil || counters.CarrierCapsuleDropped.Load() != 0 {
		t.Fatalf("a capsule at the bound: %v, dropped %d", err, counters.CarrierCapsuleDropped.Load())
	}
	stream.unsent++
	if err := w.TryWriteAll(make([]byte, 1200)); !errors.Is(err, quic.ErrWouldBlock) || counters.CarrierCapsuleDropped.Load() != 1 {
		t.Fatalf("a capsule one byte over the bound: %v, dropped %d", err, counters.CarrierCapsuleDropped.Load())
	}
	w.backlog = nil // unbounded
	if err := w.TryWriteAll(make([]byte, 1200)); err != nil {
		t.Fatalf("no bound: %v", err)
	}
}

func (f *fakeDatagramStream) SendDatagram(b []byte) error {
	if len(b) > f.max {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(f.max)}
	}
	f.sent = append(f.sent, bytes.Clone(b))
	return nil
}

func (f *fakeDatagramStream) TryWriteAll(b []byte) error {
	if f.full {
		return quic.ErrWouldBlock
	}
	return nil
}

// TestLimitedDatagramWriter: before any DatagramTooLargeError the envelope limit follows the connection's current
// DATAGRAM payload (patch 20), not MaxDatagramSize; a learned limit then takes over; a capsule dropped for want of
// stream credit is counted.
func TestLimitedDatagramWriter(t *testing.T) {
	payload := 1200
	stream := &fakeDatagramStream{max: 1100, full: true}
	counters := &RelayCounters{}
	w := &limitedDatagramWriter{stream: stream, prefix: 2, payload: func() int { return payload }, counters: counters}
	now := time.Now()
	if got := w.maxEnvelope(now); got != 1198 {
		t.Fatalf("before any error: %d, want the current payload less the prefix (1198)", got)
	}
	payload = 9000 // PMTUD grew past what an envelope can be
	if got := w.maxEnvelope(now); got != MaxDatagramSize {
		t.Fatalf("a large payload: %d, want MaxDatagramSize", got)
	}
	payload = 0 // unknown (the peer offers no DATAGRAM)
	if got := w.maxEnvelope(now); got != MaxDatagramSize {
		t.Fatalf("an unknown payload: %d", got)
	}
	// An envelope too large for a datagram goes as a capsule; with no stream credit it is dropped and counted.
	if err := SendConnectUDP(w, make([]byte, 1200)); err != nil {
		t.Fatal(err)
	}
	if got := w.maxEnvelope(now); got != 1098 {
		t.Fatalf("after DatagramTooLargeError: %d, want the learned 1098", got)
	}
	if counters.CarrierCapsuleDropped.Load() != 1 || counters.CarrierCapsulesSent.Load() != 0 {
		t.Fatalf("carrier_capsule_dropped %d, carrier_capsules_sent %d, want 1 and 0",
			counters.CarrierCapsuleDropped.Load(), counters.CarrierCapsulesSent.Load())
	}
	stream.full = false
	if err := SendConnectUDP(w, make([]byte, 1200)); err != nil || counters.CarrierCapsuleDropped.Load() != 1 ||
		counters.CarrierCapsulesSent.Load() != 1 {
		t.Fatalf("a capsule with credit: %v, dropped %d, sent %d", err, counters.CarrierCapsuleDropped.Load(),
			counters.CarrierCapsulesSent.Load())
	}
}
