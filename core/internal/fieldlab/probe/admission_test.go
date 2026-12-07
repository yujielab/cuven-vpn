//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// retryCounter is a client socket that counts the Retry packets it receives.
type retryCounter struct {
	net.PacketConn
	retries atomic.Int32
}

func (r *retryCounter) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := r.PacketConn.ReadFrom(b)
	if err == nil && n > 0 && b[0]&0xc0 == 0xc0 && (b[0]>>4)&0x3 == 3 {
		r.retries.Add(1)
	}
	return n, addr, err
}

// startDefaultShape runs the relay on loopback as the one-click installer runs it (-max-peers 512
// -max-peers-per-ip 16, which cmd/cuven-wg-relay also passes as MaxConnectionsPerIP).
func startDefaultShape(t *testing.T, cert tls.Certificate, opts cuventransport.HTTPS3Options) netip.AddrPort {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if l, err := net.Listen("tcp4", u.LocalAddr().String()); err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		opts.MaxConnectionsPerIP = 16
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(), MaxPeers: 512, MaxPeersPerIP: 16,
		}, opts)
	}()
	t.Cleanup(func() { cancel(); <-done; upstream.Close() })
	return netip.MustParseAddrPort(tcp.Addr().String())
}

// admissionRow is what a prober sees opening n QUIC connections from one address and holding them.
type admissionRow struct {
	firstRetry, firstRefused int // 1-based connection index, 0: none
	refused, retried         int
	aliveAtEnd               int // of the connections that were established
	established              int
	refusal                  string
	closes                   map[string]int // how the closed ones were closed, as the prober saw it
}

func (r admissionRow) String() string {
	return fmt.Sprintf("established %2d, alive at end %2d, Retry from #%-2d (%2d), refused from #%-2d (%2d) %s",
		r.established, r.aliveAtEnd, r.firstRetry, r.retried, r.firstRefused, r.refused, r.refusal)
}

// openAndHold opens n QUIC connections to addr one after another from 127.0.0.1, each from its own socket, holds
// them all, and records Retry, refusals and how many are still open after a pause.
func openAndHold(t *testing.T, addr netip.AddrPort, n int, pause time.Duration) admissionRow {
	t.Helper()
	var row admissionRow
	var conns []*quic.Conn
	for i := 1; i <= n; i++ {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		counter := &retryCounter{PacketConn: socket}
		transport := &quic.Transport{Conn: counter}
		t.Cleanup(func() { transport.Close() })
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(addr),
			&tls.Config{ServerName: "site.test", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
			&quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: time.Second})
		cancel()
		if counter.retries.Load() > 0 {
			row.retried++
			if row.firstRetry == 0 {
				row.firstRetry = i
			}
		}
		if err != nil {
			row.refused++
			if row.firstRefused == 0 {
				row.firstRefused = i
				var te *quic.TransportError
				var ae *quic.ApplicationError
				switch {
				case errors.As(err, &te):
					row.refusal = "transport " + te.ErrorCode.String()
				case errors.As(err, &ae):
					row.refusal = fmt.Sprintf("application 0x%x", uint64(ae.ErrorCode))
				default:
					row.refusal = err.Error()
				}
			}
			continue
		}
		row.established++
		conns = append(conns, conn)
	}
	time.Sleep(pause)
	row.closes = map[string]int{}
	for _, c := range conns {
		if c.Context().Err() == nil {
			row.aliveAtEnd++
		} else {
			row.closes[closeKind(context.Cause(c.Context()))]++
		}
		c.CloseWithError(0, "")
	}
	return row
}

// closeKind names how a QUIC connection was closed by its peer: the application error code and reason phrase.
func closeKind(err error) string {
	var ae *quic.ApplicationError
	if errors.As(err, &ae) && ae.Remote {
		return fmt.Sprintf("application 0x%x %q", uint64(ae.ErrorCode), ae.ErrorMessage)
	}
	return fmt.Sprint(err)
}

// tcpRow is what a prober sees opening n TLS connections from one address and holding them idle.
type tcpRow struct {
	established, failed, aliveAtEnd int
	firstFailed                     int
	failure                         string
	resets                          int // closed connections that ended in a reset rather than a FIN
}

func (r tcpRow) String() string {
	return fmt.Sprintf("handshakes %2d, failed %2d (from #%d: %s), alive at end %2d", r.established, r.failed,
		r.firstFailed, r.failure, r.aliveAtEnd)
}

// openAndHoldTCP opens n TLS connections to addr from 127.0.0.1, holds them idle, and records how many complete
// their handshake and how many are still open after pause (a read that times out is open).
func openAndHoldTCP(t *testing.T, addr netip.AddrPort, n int, pause time.Duration) tcpRow {
	return openAndHoldTCPFrom(t, netip.MustParseAddr("127.0.0.1"), addr, n, pause, nil)
}

// openAndHoldTCPFrom is openAndHoldTCP from the address from; during the pause it calls meanwhile, if set.
func openAndHoldTCPFrom(t *testing.T, from netip.Addr, addr netip.AddrPort, n int, pause time.Duration, meanwhile func()) tcpRow {
	t.Helper()
	var row tcpRow
	var conns []*tls.Conn
	dialer := &net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: from.AsSlice()}}
	for i := 1; i <= n; i++ {
		raw, err := dialer.Dial("tcp4", addr.String())
		if err == nil {
			c := tls.Client(raw, &tls.Config{ServerName: "site.test", InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if err = c.Handshake(); err == nil {
				row.established++
				conns = append(conns, c)
				continue
			}
			raw.Close()
		}
		row.failed++
		if row.firstFailed == 0 {
			row.firstFailed, row.failure = i, err.Error()
		}
	}
	if meanwhile != nil {
		meanwhile()
	}
	time.Sleep(pause)
	for _, c := range conns {
		// Open: reads time out (whatever the server sent first, such as HTTP/2 SETTINGS, is read past); closed: EOF
		// or a reset.
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		var err error
		for err == nil {
			_, err = c.Read(make([]byte, 4096))
		}
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			row.aliveAtEnd++
		case !errors.Is(err, io.EOF):
			row.resets++ // not a FIN: a reset (or a TLS alert)
		}
		c.Close()
	}
	return row
}

// openParallel opens n QUIC connections to addr from 127.0.0.1 at once, and records Retry and refusals.
func openParallel(t *testing.T, addr netip.AddrPort, n int) admissionRow {
	t.Helper()
	type result struct {
		retried bool
		err     error
		conn    *quic.Conn
	}
	results := make(chan result, n)
	for range n {
		go func() {
			socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				results <- result{err: err}
				return
			}
			counter := &retryCounter{PacketConn: socket}
			transport := &quic.Transport{Conn: counter}
			t.Cleanup(func() { transport.Close() })
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := transport.Dial(ctx, net.UDPAddrFromAddrPort(addr),
				&tls.Config{ServerName: "site.test", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
				&quic.Config{MaxIdleTimeout: time.Minute})
			results <- result{counter.retries.Load() > 0, err, conn}
		}()
	}
	var row admissionRow
	for range n {
		r := <-results
		if r.retried {
			row.retried++
		}
		if r.err != nil {
			row.refused++
			if row.refusal == "" {
				row.refusal = r.err.Error()
			}
			continue
		}
		row.established++
		defer r.conn.CloseWithError(0, "")
	}
	return row
}

// TestAdmissionParity (PROBE-D, measurement first) records what an unauthenticated prober sees when it opens and
// holds many QUIC connections from one address: the relay with the installer's defaults (persona on and off)
// against stock quic-go's HTTP/3 server. It logs the table; the parity work is judged against it.
func TestAdmissionParity(t *testing.T) {
	cert := testServerCert(t)
	const n = 40
	servers := []struct {
		name  string
		start func(*testing.T) netip.AddrPort
	}{
		{"relay (persona)", func(t *testing.T) netip.AddrPort {
			return startDefaultShape(t, cert, cuventransport.HTTPS3Options{})
		}},
		{"relay (no persona)", func(t *testing.T) netip.AddrPort {
			return startDefaultShape(t, cert, cuventransport.HTTPS3Options{NoServerPersona: true})
		}},
		{"stock quic-go", func(t *testing.T) netip.AddrPort { return stockHTTP3(t, cert) }},
	}
	// QUIC (PROBE-D gate): one address opening 40 connections one after another meets no Retry and no refusal; past
	// its share (16 at these settings), its own oldest connections are closed as idle ones are. A burst of
	// parallel handshakes beyond the share meets Retry (the stated residual), not refusal.
	const share = 16
	var report strings.Builder
	for i, s := range servers {
		addr := s.start(t)
		row := openAndHold(t, addr, n, 2*time.Second)
		burst := openParallel(t, addr, n)
		fmt.Fprintf(&report, "QUIC %-20s %d connections from one address: %s; %d at once: %s\n", s.name, n, row, n, burst)
		if row.retried != 0 || row.refused != 0 {
			t.Errorf("QUIC %s: a single-address prober met Retry or refusal: %s", s.name, row)
		}
		if relay := i < 2; relay && row.aliveAtEnd != share {
			t.Errorf("QUIC %s: one address keeps %d connections, want its share %d", s.name, row.aliveAtEnd, share)
		}
		if burst.refused != 0 {
			t.Errorf("QUIC %s: a burst from one address was refused: %s", s.name, burst)
		}
		// What the prober sees of an eviction: quic-go's HTTP/3 idle close, code H3_NO_ERROR and its reason phrase.
		fmt.Fprintf(&report, "     closes seen: %v\n", row.closes)
		for kind, n := range row.closes {
			if kind != `application 0x100 "idle timeout"` {
				t.Errorf("QUIC %s: %d evicted connections closed with %s, not as an idle close", s.name, n, kind)
			}
		}
	}
	// TCP (PROBE-D gate): 80 connections from one address, while 8 from another address are held. A prober sees no
	// refusal; past 64, its own oldest connections are closed as idle ones are; the other address's stay open.
	const nTCP, perAddress, others = 80, 64, 8
	for _, s := range []struct {
		name  string
		relay bool
		start func(*testing.T) netip.AddrPort
	}{
		{"relay (persona)", true, servers[0].start},
		{"relay (no persona)", true, servers[1].start},
		{"Go TLS server", false, func(t *testing.T) netip.AddrPort { return httptestTLS(t, cert) }},
	} {
		addr := s.start(t)
		var other tcpRow
		otherDone := make(chan struct{})
		row := openAndHoldTCPFrom(t, netip.MustParseAddr("127.0.0.1"), addr, nTCP, 2*time.Second, nil)
		go func() {
			defer close(otherDone)
			other = openAndHoldTCPFrom(t, netip.MustParseAddr("127.0.0.2"), addr, others, 3*time.Second, nil)
		}()
		row2 := openAndHoldTCPFrom(t, netip.MustParseAddr("127.0.0.1"), addr, nTCP, time.Second, nil)
		<-otherDone
		fmt.Fprintf(&report, "TCP  %-20s %d connections from one address: %s; again beside %d from another: %s; the other: %s\n",
			s.name, nTCP, row, others, row2, other)
		if row.failed != 0 || row2.failed != 0 {
			t.Errorf("TCP %s: a single-address prober was refused (%s / %s)", s.name, row, row2)
		}
		if row.resets != 0 || row2.resets != 0 {
			t.Errorf("TCP %s: %d / %d closed connections ended in a reset, not a FIN", s.name, row.resets, row2.resets)
		}
		if other.aliveAtEnd != others {
			t.Errorf("TCP %s: a prober from one address closed %d of another address's connections", s.name, others-other.aliveAtEnd)
		}
		if s.relay && (row.aliveAtEnd != perAddress || row2.aliveAtEnd > perAddress) {
			t.Errorf("TCP %s: one address holds %d / %d connections, want at most %d", s.name, row.aliveAtEnd, row2.aliveAtEnd, perAddress)
		}
	}
	t.Logf("admission, as a prober sees it:\n%s", report.String())
}

// TestHoldCell (PROBE-D, long: run with CUVEN_HOLD_CELL=75m) records how long the relay and stock quic-go keep an
// unauthenticated QUIC connection: one idle (client keep-alives only) and one busy (a decoy request every 10 s), up
// to the cell's duration. The relay closes an idle visitor at its HTTP idle timeout and a busy one at the pre-auth
// maximum age (1 h ± 10 %); stock quic-go's HTTP/3 server closes neither. Skipped unless CUVEN_HOLD_CELL is set.
func TestHoldCell(t *testing.T) {
	limit, err := time.ParseDuration(os.Getenv("CUVEN_HOLD_CELL"))
	if err != nil {
		t.Skip("set CUVEN_HOLD_CELL (e.g. 75m) to run the hold cell")
	}
	cert := testServerCert(t)
	servers := []struct {
		name  string
		start func(*testing.T) netip.AddrPort
	}{
		{"relay (persona)", func(t *testing.T) netip.AddrPort { return startDefaultShape(t, cert, cuventransport.HTTPS3Options{}) }},
		{"stock quic-go", func(t *testing.T) netip.AddrPort { return stockHTTP3(t, cert) }},
	}
	type held struct {
		name, kind string
		closed     time.Duration // 0: open at the end
		cause      string
	}
	results := make(chan held, 4)
	for _, s := range servers {
		addr := s.start(t)
		for _, busy := range []bool{false, true} {
			go func() {
				kind := "idle"
				if busy {
					kind = "busy"
				}
				transport := &quic.Transport{Conn: localUDP(t)}
				defer transport.Close()
				start := time.Now()
				conn, err := transport.Dial(t.Context(), net.UDPAddrFromAddrPort(addr),
					&tls.Config{ServerName: "site.test", InsecureSkipVerify: true, NextProtos: []string{http3.NextProtoH3}},
					&quic.Config{MaxIdleTimeout: 2 * time.Minute, KeepAlivePeriod: 10 * time.Second})
				if err != nil {
					results <- held{s.name, kind, -1, err.Error()}
					return
				}
				client := (&http3.Transport{}).NewClientConn(conn)
				ticker := time.NewTicker(10 * time.Second)
				defer ticker.Stop()
				end := time.After(limit)
				for {
					select {
					case <-conn.Context().Done():
						results <- held{s.name, kind, time.Since(start), fmt.Sprint(context.Cause(conn.Context()))}
						return
					case <-end:
						conn.CloseWithError(0, "")
						results <- held{s.name, kind, 0, ""}
						return
					case <-ticker.C:
						if busy {
							request, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://site.test/", nil)
							if response, err := client.RoundTrip(request); err == nil {
								io.Copy(io.Discard, response.Body)
								response.Body.Close()
							}
						}
					}
				}
			}()
		}
	}
	var report strings.Builder
	for range 4 {
		r := <-results
		closed := "open at the end"
		if r.closed > 0 {
			closed = fmt.Sprintf("closed after %v (%s)", r.closed.Round(time.Second), r.cause)
		} else if r.closed < 0 {
			closed = "did not connect: " + r.cause
		}
		fmt.Fprintf(&report, "%-16s %-4s %s\n", r.name, r.kind, closed)
	}
	t.Logf("unauthenticated QUIC connections held up to %v:\n%s", limit, report.String())
}

// localUDP is a UDP socket on 127.0.0.1.
func localUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return socket
}
