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
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// TestGFWQUICBroadBlock (R18 stealth, lab only): the realistic standing-block case, not the spoof-triggered
// residual of TestGFWQUICCells. The censor drops every QUIC Initial it reads (QUICInitialBlock(nil), Zohaib et al.'s
// decryption applied to all names), so Solomon's QUIC carrier cannot establish at all and the client must reach the
// relay over its TCP carrier at connect time, with no residual trigger and no reliance on the split-ClientHello
// evading a first-datagram SNI read.
//
// It is the Solomon side of the transport-diversity claim: the four UDP-only rivals (Hysteria 2, TUIC, WireGuard,
// plain HTTP/3) have no non-UDP transport, so under this same block they carry nothing; this cell measures only
// that Solomon does. CAVEAT (lead's re-check): QUICInitialBlock(nil) is a QUIC-Initial PARSER, not a UDP-wide
// block — non-Initial UDP (HY2+Salamander, WireGuard-shaped UDP) passes it, so this cell does not show the
// UDP-only rivals carrying 0 under a real UDP block. See TestRival*UnderBlocks for the rival runs (with their own
// caveats) and docs/research/R18-stealth.md §2 for the corrected, scoped claim.
//
//	cd core && go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestGFWQUICBroadBlock$' -count=1 -v
func TestGFWQUICBroadBlock(t *testing.T) {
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

	// Every QUIC Initial the censor reads is dropped (names nil), so the QUIC carrier never completes a handshake.
	censor := NewCensor(QUICInitialBlock(nil).Rules)
	t.Cleanup(censor.Close)
	proxy := startGFWProxy(t, relay, censor)
	s := *setup
	s.Endpoint = proxy.addr.String()

	udp0, tcp0 := proxy.udpBytes.Load(), proxy.tcpBytes.Load()
	start := time.Now()
	octx, ocancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer ocancel()
	stack, closeClient, err := fieldlab.SolomonClient(octx, &s, fieldlab.SolomonOptions{})
	if err != nil {
		t.Fatalf("the client did not open under an all-QUIC block: %v", err)
	}
	defer closeClient()
	conn, err := stack.Dial(octx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
	if err != nil {
		t.Fatalf("no connection through the tunnel under an all-QUIC block: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	conn.Write([]byte{0})
	if _, err := io.ReadAtLeast(conn, make([]byte, 1024), 1024); err != nil {
		t.Fatalf("the tunnel carried no data under an all-QUIC block: %v", err)
	}
	took := time.Since(start)
	udp, tcp := proxy.udpBytes.Load()-udp0, proxy.tcpBytes.Load()-tcp0
	carrier := "QUIC"
	if tcp > udp {
		carrier = "TCP"
	}
	var report strings.Builder
	fmt.Fprintf(&report, "all-QUIC block (every Initial dropped): first KiB after %v over %s (UDP %d B, TCP %d B); dropped %d datagrams",
		took.Round(time.Millisecond), carrier, udp, tcp, proxy.dropped.Load())
	t.Logf("GFW all-QUIC standing block (Zohaib et al. decryption, all names):\n%s", report.String())
	if !strings.HasPrefix(carrier, "TCP") {
		t.Errorf("under an all-QUIC block the client used %s, not TCP", carrier)
	}
	if took > 30*time.Second {
		t.Errorf("reaching the relay over TCP under an all-QUIC block took %v; want well under the block's lifetime", took)
	}
}

// tcpBlockedProxy passes UDP through unchanged (no censor) and refuses every TCP connection to the relay: the
// mirror of a UDP block. It models a censor that blocks the relay's TCP (an IP/port TCP reset or an SNI reset on
// the TCP carrier) while leaving UDP. A TCP-only tool (VLESS-Reality, NaiveProxy) loses its only transport here; a
// UDP-capable tool keeps working.
type tcpBlockedProxy struct {
	addr     netip.AddrPort
	udpBytes atomic.Int64
	tcpTries atomic.Int64
}

func startTCPBlockedProxy(t *testing.T, relay netip.AddrPort) *tcpBlockedProxy {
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
	p := &tcpBlockedProxy{addr: netip.MustParseAddrPort(udp.LocalAddr().String())}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	// TCP: accept and immediately close, as a censor's reset does.
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			p.tcpTries.Add(1)
			c.Close()
		}
	}()
	// UDP: clean pass-through to the relay, one upstream socket per client port.
	go func() {
		up, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
		if err != nil {
			return
		}
		var client netip.AddrPort
		var set atomic.Bool
		go func() {
			b := make([]byte, 65535)
			for {
				n, err := up.Read(b)
				if err != nil {
					return
				}
				if !set.Load() {
					continue
				}
				p.udpBytes.Add(int64(n))
				_, _ = udp.WriteToUDPAddrPort(b[:n], client)
			}
		}()
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			client = from
			set.Store(true)
			p.udpBytes.Add(int64(n))
			_, _ = up.Write(buf[:n])
		}
	}()
	return p
}

// TestGFWTCPBlockedQUICSurvives (R18 stealth, lab only): the mirror of the UDP-block cells. TCP to the relay is
// refused and UDP passes, so the client must reach the relay over its QUIC/HTTPS3 carrier. Together with
// TestGFWQUICBroadBlock this shows the dual-transport dominance: Solomon has a surviving carrier under a UDP block
// (it uses TCP) and under a TCP block (it uses QUIC), whereas each rival has one transport family only (HY2, TUIC,
// WireGuard, plain HTTP/3 are UDP-only; VLESS-Reality and NaiveProxy are TCP-only), so one single-vector block ends
// each of them.
//
//	cd core && go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestGFWTCPBlockedQUICSurvives$' -count=1 -v
func TestGFWTCPBlockedQUICSurvives(t *testing.T) {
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
	proxy := startTCPBlockedProxy(t, relay)
	s := *setup
	s.Endpoint = proxy.addr.String()

	start := time.Now()
	octx, ocancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer ocancel()
	stack, closeClient, err := fieldlab.SolomonClient(octx, &s, fieldlab.SolomonOptions{})
	if err != nil {
		t.Fatalf("the client did not open with TCP blocked: %v", err)
	}
	defer closeClient()
	conn, err := stack.Dial(octx, netip.AddrPortFrom(fieldlab.ServerInner, fieldlab.BulkPort))
	if err != nil {
		t.Fatalf("no connection through the tunnel with TCP blocked: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	conn.Write([]byte{0})
	if _, err := io.ReadAtLeast(conn, make([]byte, 1024), 1024); err != nil {
		t.Fatalf("the tunnel carried no data with TCP blocked: %v", err)
	}
	took := time.Since(start)
	t.Logf("TCP blocked, UDP open: first KiB after %v over QUIC (UDP %d B, refused TCP connects %d)",
		took.Round(time.Millisecond), proxy.udpBytes.Load(), proxy.tcpTries.Load())
	if proxy.udpBytes.Load() == 0 {
		t.Errorf("no UDP carried the tunnel; the QUIC carrier did not take over with TCP blocked")
	}
	if took > 30*time.Second {
		t.Errorf("reaching the relay over QUIC with TCP blocked took %v", took)
	}
}
