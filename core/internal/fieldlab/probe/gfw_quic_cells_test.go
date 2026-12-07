//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// The censor's view of the lab: the relay at a public-looking address on 443, the client at another; UDP datagrams
// are judged with these addresses (the client's real source port kept), so Zohaib et al.'s port rule applies as on
// the Internet (an ephemeral source port above 443).
var (
	gfwLabServer = netip.MustParseAddrPort("203.0.113.10:443")
	gfwLabClient = netip.MustParseAddr("198.51.100.7")
)

// gfwProxy is the censor's vantage: one port for UDP and TCP in front of the relay. Every UDP datagram, each way,
// goes through the censor; TCP is relayed as is (the GFW profile's TCP rules are not part of these cells). It counts
// the bytes each protocol carried, so a cell can tell which carrier the client used.
type gfwProxy struct {
	addr     netip.AddrPort
	censor   *Censor
	udpBytes atomic.Int64
	tcpBytes atomic.Int64
	dropped  atomic.Int64
}

func startGFWProxy(t *testing.T, relay netip.AddrPort, censor *Censor) *gfwProxy {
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
	p := &gfwProxy{addr: netip.MustParseAddrPort(udp.LocalAddr().String()), censor: censor}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	var mu sync.Mutex
	upstreams := map[netip.AddrPort]*net.UDPConn{}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range upstreams {
			u.Close()
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			client := netip.AddrPortFrom(gfwLabClient, from.Port())
			if p.censor.Packet(ipv4(protoUDP, client, gfwLabServer, 0, 0, buf[:n]), true, time.Now()) != Pass {
				p.dropped.Add(1)
				continue
			}
			mu.Lock()
			up := upstreams[from]
			if up == nil {
				up, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
				if err != nil {
					mu.Unlock()
					continue
				}
				upstreams[from] = up
				go func(up *net.UDPConn, from netip.AddrPort, client netip.AddrPort) {
					b := make([]byte, 65535)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						if p.censor.Packet(ipv4(protoUDP, gfwLabServer, client, 0, 0, b[:n]), false, time.Now()) != Pass {
							p.dropped.Add(1)
							continue
						}
						p.udpBytes.Add(int64(n))
						_, _ = udp.WriteToUDPAddrPort(b[:n], from)
					}
				}(up, from, client)
			}
			mu.Unlock()
			p.udpBytes.Add(int64(n))
			_, _ = up.Write(buf[:n])
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, err := net.Dial("tcp4", relay.String())
				if err != nil {
					return
				}
				defer r.Close()
				go func() { io.Copy(countingWriter{r, &p.tcpBytes}, c); r.(*net.TCPConn).CloseWrite() }()
				io.Copy(countingWriter{c, &p.tcpBytes}, r)
			}()
		}
	}()
	return p
}

// countingWriter counts the bytes written through it as they pass.
type countingWriter struct {
	io.Writer
	n *atomic.Int64
}

func (w countingWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	w.n.Add(int64(n))
	return n, err
}

// spoof sends one Initial naming sni as if from the client's address (any source port above 443): what an attacker
// who can spoof the client's address sends to set off the residual block (Zohaib et al.).
func (p *gfwProxy) spoof(t *testing.T, sni string, port uint16) Verdict {
	t.Helper()
	return p.censor.Packet(ipv4(protoUDP, netip.AddrPortFrom(gfwLabClient, port), gfwLabServer, 0, 0,
		quicInitial(t, sni)), true, time.Now())
}

// TestGFWQUICCells (the lead's GFW QUIC item, lab only): Solomon's client core (core/wg.Open with the app's default
// carriers, Mirage token on) against a relay with Mirage compat on TCP and QUIC, behind the GFW profile with the
// relay's own name on the QUIC block list (Zohaib et al.: 60 s flows, first datagram only, port exemption, 180 s
// residual block of the triple's UDP). Cells:
//
//   - connect: a first open;
//   - reconnect: a second open on the same path;
//   - residual: an open while a spoofed Initial naming the relay has set off the 180 s residual block for the
//     client's address: QUIC is dropped from every source port, and the client must reach the relay over TCP.
//
// Each cell records the time from the start of Open to 1 KiB of inner data back, and the carrier the proxy saw carry
// it. The relay's name is listed, the worst case: the client's ClientHello spans several Initials (the post-quantum
// key share) and the GFW reads the first only, so it passes connect and reconnect unread.
//
//	cd core && go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestGFWQUICCells$' -count=1 -v
func TestGFWQUICCells(t *testing.T) {
	setup, err := fieldlab.NewWGSetup()
	if err != nil {
		t.Fatal(err)
	}
	setup.WGPort = freeUDPPort(t)
	ctx, cancel := context.WithCancel(t.Context())
	ready := make(chan struct{})
	served := make(chan error, 1)
	go func() { served <- fieldlab.ServeWireGuard(ctx, setup, false, func() { close(ready) }) }()
	t.Cleanup(func() { cancel(); <-served })
	select {
	case <-ready:
	case err := <-served:
		t.Fatalf("the WireGuard server did not start: %v", err)
	}
	cert, err := tls.X509KeyPair([]byte(setup.CertPEM), []byte(setup.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	key, _ := base64.StdEncoding.DecodeString(setup.RelayKey)
	relay := startShapeKeyed(t, cert, key, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), setup.WGPort),
		cuventransport.HTTPS3Options{DecoyDir: siteDir(t), Mirage: cuventransport.MirageCompat,
			MirageQUIC: cuventransport.MirageCompat})
	censor := NewCensor(GFW(nil, []string{setup.ServerName}, 1).Rules)
	t.Cleanup(censor.Close)
	proxy := startGFWProxy(t, relay, censor)
	s := *setup
	s.Endpoint = proxy.addr.String()

	open := func(name string) (time.Duration, string, error) {
		udp0, tcp0 := proxy.udpBytes.Load(), proxy.tcpBytes.Load()
		start := time.Now()
		octx, ocancel := context.WithTimeout(t.Context(), 200*time.Second)
		defer ocancel()
		stack, closeClient, err := fieldlab.SolomonClient(octx, &s, fieldlab.SolomonOptions{})
		if err != nil {
			return time.Since(start), "", fmt.Errorf("%s: the client did not open: %w", name, err)
		}
		defer closeClient()
		conn, err := stack.Dial(octx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
		if err != nil {
			return time.Since(start), "", fmt.Errorf("%s: no connection through the tunnel: %w", name, err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(200 * time.Second))
		conn.Write([]byte{0})
		if _, err := io.ReadAtLeast(conn, make([]byte, 1024), 1024); err != nil {
			return time.Since(start), "", fmt.Errorf("%s: the tunnel carried no data: %w", name, err)
		}
		took := time.Since(start)
		udp, tcp := proxy.udpBytes.Load()-udp0, proxy.tcpBytes.Load()-tcp0
		carrier := "QUIC"
		if tcp > udp {
			carrier = "TCP"
		}
		return took, fmt.Sprintf("%s (UDP %d B, TCP %d B)", carrier, udp, tcp), nil
	}

	var report strings.Builder
	report.WriteString("| cell | first KiB after | carrier | censor events |\n|---|---|---|---|\n")
	row := func(cell string, took time.Duration, carrier string, err error) {
		events := len(censor.Events())
		if err != nil {
			fmt.Fprintf(&report, "| %s | failed after %v: %v | | %d |\n", cell, took.Round(time.Millisecond), err, events)
			t.Errorf("%s: %v", cell, err)
			return
		}
		fmt.Fprintf(&report, "| %s | %v | %s | %d |\n", cell, took.Round(time.Millisecond), carrier, events)
	}
	took, carrier, err := open("connect")
	row("connect", took, carrier, err)
	if err == nil && !strings.HasPrefix(carrier, "QUIC") {
		t.Errorf("connect went over %s: the GFW model should not read the split ClientHello", carrier)
	}
	took, carrier, err = open("reconnect")
	row("reconnect", took, carrier, err)

	if v := proxy.spoof(t, setup.ServerName, 60000); v != Drop {
		t.Fatalf("the spoofed Initial naming the relay: %v, want drop (the residual block's trigger)", v)
	}
	took, carrier, err = open("residual (spoofed Initial)")
	row("reconnect during the 180 s residual block", took, carrier, err)
	if err == nil {
		if !strings.HasPrefix(carrier, "TCP") {
			t.Errorf("during the residual block the client used %s", carrier)
		}
		if took > 10*time.Second {
			t.Errorf("leaving the blocked QUIC path took %v; want a few seconds", took)
		}
	}
	fmt.Fprintf(&report, "\nUDP datagrams the censor dropped: %d\n", proxy.dropped.Load())
	for _, e := range censor.Events() {
		fmt.Fprintf(&report, "censor event: %s %s %q %s\n", e.Rule, e.Server, e.SNI, e.Reason)
	}
	t.Logf("GFW QUIC cells (Zohaib et al. model, relay name listed):\n%s", report.String())
}
