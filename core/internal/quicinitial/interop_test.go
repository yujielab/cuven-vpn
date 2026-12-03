package quicinitial_test

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/internal/quicinitial"
	"github.com/yujielab/cuven-vpn/core/internal/tlshello"
)

// captureInitials lets a real quic-go client send its first flight to a socket nobody answers, and returns the
// datagrams it sent within the first moments (the client's Initials, before any retransmission matters).
func captureInitials(t *testing.T, version quic.Version, serverName string, postQuantum bool) [][]byte {
	t.Helper()
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	tlsConfig := &tls.Config{ServerName: serverName, NextProtos: []string{"h3"}}
	if !postQuantum {
		tlsConfig.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	go quic.DialAddr(ctx, listener.LocalAddr().String(), tlsConfig, &quic.Config{Versions: []quic.Version{version}})
	var datagrams [][]byte
	buf := make([]byte, 2048)
	listener.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	for len(datagrams) < 4 {
		n, err := listener.Read(buf)
		if err != nil {
			break
		}
		datagrams = append(datagrams, append([]byte(nil), buf[:n]...))
	}
	if len(datagrams) == 0 {
		t.Fatal("the client sent nothing")
	}
	return datagrams
}

// The oracle against an independent implementation: the SNI of a real QUIC client's ClientHello, read through the
// opener and tlshello, for both versions, with and without a post-quantum key share (two-datagram hellos).
func TestOpenRealClient(t *testing.T) {
	for _, tc := range []struct {
		name        string
		version     quic.Version
		postQuantum bool
	}{
		{"v1", quic.Version1, false},
		{"v1 post-quantum", quic.Version1, true},
		{"v2", quic.Version2, false},
		{"v2 post-quantum", quic.Version2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const host = "ads.tracker-interop.example"
			datagrams := captureInitials(t, tc.version, host, tc.postQuantum)
			o := quicinitial.NewOpener()
			var a quicinitial.Assembly
			result := quicinitial.NotInitial
			for _, d := range datagrams {
				if result = o.Open(d, &a); result == quicinitial.Done || result == quicinitial.Invalid {
					break
				}
			}
			if result != quicinitial.Done {
				t.Fatalf("result %v after %d datagrams", result, len(datagrams))
			}
			if a.Version() != uint32(tc.version) {
				t.Errorf("version %x", a.Version())
			}
			r, sni := tlshello.ParseHandshake(a.Hello())
			if r != tlshello.Done || sni != host {
				t.Fatalf("tlshello: %v %q", r, sni)
			}
			t.Logf("%d datagram(s), hello %d bytes", a.Datagrams(), len(a.Hello()))
		})
	}
}
