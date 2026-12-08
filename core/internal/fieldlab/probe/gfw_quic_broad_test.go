//go:build fieldlab && advlab

package probe

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strings"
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
// that Solomon does. The rival side is argued from their measured UDP-only transport (configs/protocols.go, the
// fet rivals table) plus this verified UDP-only block, not run here (the rival binaries are not in the container).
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
