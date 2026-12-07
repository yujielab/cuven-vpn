//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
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

// startDefaultShape runs the relay on loopback with the installer's defaults (MaxPeers and MaxPeersPerIP unset).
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
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(),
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
	for _, c := range conns {
		if c.Context().Err() == nil {
			row.aliveAtEnd++
		}
		c.CloseWithError(0, "")
	}
	return row
}

// tcpRow is what a prober sees opening n TLS connections from one address and holding them idle.
type tcpRow struct {
	established, failed, aliveAtEnd int
	firstFailed                     int
	failure                         string
}

func (r tcpRow) String() string {
	return fmt.Sprintf("handshakes %2d, failed %2d (from #%d: %s), alive at end %2d", r.established, r.failed,
		r.firstFailed, r.failure, r.aliveAtEnd)
}

// openAndHoldTCP opens n TLS connections to addr from 127.0.0.1, holds them idle, and records how many complete
// their handshake and how many are still open after pause (a read that times out is open).
func openAndHoldTCP(t *testing.T, addr netip.AddrPort, n int, pause time.Duration) tcpRow {
	t.Helper()
	var row tcpRow
	var conns []*tls.Conn
	for i := 1; i <= n; i++ {
		raw, err := net.DialTimeout("tcp4", addr.String(), 3*time.Second)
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
		if errors.As(err, &ne) && ne.Timeout() {
			row.aliveAtEnd++
		}
		c.Close()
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
	var report strings.Builder
	for _, s := range servers {
		row := openAndHold(t, s.start(t), n, 2*time.Second)
		fmt.Fprintf(&report, "QUIC %-20s %d connections from one address: %s\n", s.name, n, row)
	}
	const nTCP = 48
	for _, s := range []struct {
		name  string
		start func(*testing.T) netip.AddrPort
	}{
		{"relay (persona)", servers[0].start},
		{"relay (no persona)", servers[1].start},
		{"Go TLS server", func(t *testing.T) netip.AddrPort { return httptestTLS(t, cert) }},
	} {
		row := openAndHoldTCP(t, s.start(t), nTCP, 2*time.Second)
		fmt.Fprintf(&report, "TCP  %-20s %d connections from one address: %s\n", s.name, nTCP, row)
	}
	t.Logf("admission, as a prober sees it:\n%s", report.String())
}
