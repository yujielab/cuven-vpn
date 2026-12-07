//go:build fieldlab && advlab

package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// initialRecorder is a client socket that records the client's first flight: the Initial datagrams it sends before
// it receives anything.
type initialRecorder struct {
	net.PacketConn
	mu       sync.Mutex
	flight   [][]byte
	received bool
}

func (r *initialRecorder) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	if !r.received && len(b) > 0 && b[0]&0xc0 == 0xc0 && (b[0]>>4)&0x3 == 0 { // long header, Initial
		r.flight = append(r.flight, bytes.Clone(b))
	}
	r.mu.Unlock()
	return r.PacketConn.WriteTo(b, addr)
}

func (r *initialRecorder) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := r.PacketConn.ReadFrom(b)
	if err == nil {
		r.mu.Lock()
		r.received = true
		r.mu.Unlock()
	}
	return n, addr, err
}

func (r *initialRecorder) first() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.flight
}

// replayFlight sends datagrams from a fresh socket (another source port, as a prober's) and describes what came
// back within wait: "silent", or each answer's packet type and size.
func replayFlight(t *testing.T, server netip.AddrPort, datagrams [][]byte, wait time.Duration) string {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(server))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for _, d := range datagrams {
		conn.Write(d)
	}
	var answers []string
	buf := make([]byte, 65536)
	deadline := time.Now().Add(wait)
	for {
		conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		answers = append(answers, fmt.Sprintf("%s %d B", quicPacketType(buf[:n]), n))
	}
	if len(answers) == 0 {
		return "silent"
	}
	return strings.Join(answers, ", ")
}

// quicPacketType names a datagram's first packet: a long header's type, or "short" (1-RTT or a stateless reset).
func quicPacketType(b []byte) string {
	if len(b) == 0 || b[0]&0x80 == 0 {
		return "short"
	}
	if len(b) >= 5 && b[1]|b[2]|b[3]|b[4] == 0 {
		return "version-negotiation"
	}
	return [...]string{"Initial", "0-RTT", "Handshake", "Retry"}[(b[0]>>4)&0x3]
}

// stockHTTP3 runs a stock quic-go HTTP/3 server with cert on loopback.
func stockHTTP3(t *testing.T, cert tls.Certificate) netip.AddrPort {
	t.Helper()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }),
	}
	go server.Serve(udp)
	t.Cleanup(func() { server.Close(); udp.Close() })
	return udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

// TestQUICReplayConditions (R3 minor 1) records how the relay and a stock quic-go HTTP/3 server answer a replay of a
// client's QUIC Initial flight in three conditions, each on fresh servers so no replay meets another's state:
// while the client's connection is open; after it closed and a pause; and on a server that never saw the flight.
// Each is replayed as the conformance prober does (the first datagram only) and whole (every Initial of the
// ClientHello, which the PQ key share spreads over several datagrams). The test asserts the relay answers as stock
// quic-go does in every row (what an active prober can compare) and logs the table, which prober.go's departure
// cites.
func TestQUICReplayConditions(t *testing.T) {
	cert := testServerCert(t)
	const wait, pause = time.Second, 3 * time.Second
	servers := []struct {
		name  string
		start func(*testing.T) netip.AddrPort
	}{
		{"relay", func(t *testing.T) netip.AddrPort { return startShape(t, cert, cuventransport.HTTPS3Options{}) }},
		{"stock quic-go", func(t *testing.T) netip.AddrPort { return stockHTTP3(t, cert) }},
	}
	conditions := []string{"client open", "client closed, 3 s later", "fresh server"}
	parts := []string{"first datagram", "whole flight"}
	answers := map[string]map[string][2]string{}
	var report strings.Builder
	for _, condition := range conditions {
		answers[condition] = map[string][2]string{}
		for _, server := range servers {
			var got [2]string
			var flights int
			for i := range parts {
				// A fresh server and client for every replay: two replays of one flight share its connection ID.
				flight := connectAndRecord(t, server.start(t), condition, server.start, pause, func(target netip.AddrPort, flight [][]byte) {
					if i == 0 {
						flight = flight[:1]
					}
					got[i] = replayFlight(t, target, flight, wait)
				})
				flights = len(flight)
				if flights < 2 {
					t.Fatalf("%s: a %d-datagram flight: the first datagram and the whole flight are the same", server.name, flights)
				}
			}
			answers[condition][server.name] = got
			fmt.Fprintf(&report, "%-26s %-14s flight %d datagrams | first datagram: %-28s | whole flight: %s\n",
				condition, server.name, flights, got[0], got[1])
		}
	}
	t.Logf("replayed QUIC Initial flights (each on fresh servers):\n%s", report.String())
	// What prober.go and edge.md state, per condition and part, for both servers.
	expected := map[string][2]string{
		"client open":              {"silent", "silent"},
		"client closed, 3 s later": {"initial-ack", "handshake"},
		"fresh server":             {"initial-ack", "handshake"},
	}
	for _, condition := range conditions {
		relay, stock := answers[condition]["relay"], answers[condition]["stock quic-go"]
		for i, part := range parts {
			if want := expected[condition][i]; replyKind(stock[i]) != want {
				t.Errorf("%s, %s: stock quic-go answers %q (%s), want %s", condition, part, stock[i], replyKind(stock[i]), want)
			}
			if replyKind(relay[i]) != replyKind(stock[i]) {
				t.Errorf("%s, %s: the relay answers %q, stock quic-go %q", condition, part, relay[i], stock[i])
			}
		}
	}
}

// connectAndRecord connects a quic-go client to addr, records its Initial flight, sets up condition (the client open;
// closed and paused; or a second, fresh server from start) and calls replay with the target and the flight.
func connectAndRecord(t *testing.T, addr netip.AddrPort, condition string, start func(*testing.T) netip.AddrPort,
	pause time.Duration, replay func(netip.AddrPort, [][]byte)) [][]byte {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	recorder := &initialRecorder{PacketConn: socket}
	transport := &quic.Transport{Conn: recorder}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(addr),
		&tls.Config{ServerName: "site.test", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{})
	cancel()
	if err != nil {
		t.Fatalf("%s: the client did not connect: %v", addr, err)
	}
	defer conn.CloseWithError(0, "")
	flight := recorder.first()
	if len(flight) == 0 {
		t.Fatal("no Initial recorded")
	}
	target := addr
	switch condition {
	case "client closed, 3 s later":
		conn.CloseWithError(0, "")
		transport.Close()
		time.Sleep(pause)
	case "fresh server":
		target = start(t)
	}
	replay(target, flight)
	return flight
}

// replyKind is what a prober compares between servers: silence, an Initial ACK only (the hello is not whole), or a
// handshake (a Handshake packet, or an answer as large as a datagram carrying the server's flight coalesced behind
// its Initial). Not the exact packets: whether 0.5-RTT data leaves in its own datagram, and how many Initial and
// Handshake retransmissions go out within the wait, vary from run to run on either server.
func replyKind(answer string) string {
	if answer == "silent" {
		return "silent"
	}
	small := true
	for _, a := range strings.Split(answer, ", ") {
		var kind string
		var size int
		fmt.Sscanf(a, "%s %d B", &kind, &size)
		if kind == "Handshake" || size >= 1200 {
			return "handshake"
		}
		small = small && kind == "Initial"
	}
	if small {
		return "initial-ack"
	}
	return answer
}
