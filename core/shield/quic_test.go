package shield

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// quicFirstFlight returns the datagrams a real quic-go client sends first for serverName.
func quicFirstFlight(t *testing.T, serverName string, version quic.Version, postQuantum bool) [][]byte {
	t.Helper()
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	config := &tls.Config{ServerName: serverName, NextProtos: []string{"h3"}}
	if !postQuantum {
		config.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	go quic.DialAddr(ctx, listener.LocalAddr().String(), config, &quic.Config{Versions: []quic.Version{version}})
	var out [][]byte
	buf := make([]byte, 2048)
	listener.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	for len(out) < 2 {
		n, err := listener.Read(buf)
		if err != nil {
			break
		}
		out = append(out, append([]byte(nil), buf[:n]...))
	}
	if len(out) == 0 {
		t.Fatal("no datagram")
	}
	return out
}

func TestQUICGate(t *testing.T) {
	for _, tc := range []struct {
		name        string
		version     quic.Version
		postQuantum bool
	}{{"v1", quic.Version1, false}, {"v1 post-quantum", quic.Version1, true}, {"v2", quic.Version2, false}} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := testShield(t, Config{})
			flight := quicFirstFlight(t, "googleads.g.doubleclick.net", tc.version, tc.postQuantum)
			var last Verdict
			for i, d := range flight {
				last = s.Outbound(udpPacket(device6, server6, 61000, 443, d))
				if last == Drop {
					flight = flight[:i+1]
					break
				}
			}
			if last != Drop {
				t.Fatalf("listed QUIC hello passed (%d datagrams)", len(flight))
			}
			out := devicePackets(s)
			if len(out) != 1 || out[0][6] != protoICMPv6 || out[0][40] != 1 || out[0][41] != 4 || !checksumOK(out[0]) {
				t.Fatal("no valid ICMPv6 port unreachable")
			}
			if len(out[0]) > 40+8+48 {
				t.Fatal("the ICMP quote carries more than the IP and UDP headers")
			}
			// Later datagrams of the blocked flow are dropped.
			if s.Outbound(udpPacket(device6, server6, 61000, 443, flight[0])) != Drop {
				t.Fatal("retransmission passed")
			}
			if g := s.Stats().Gates["quic"]; g.Blocked != 1 || g.Checked != 1 {
				t.Fatalf("%+v", g)
			}

			pass := quicFirstFlight(t, "www.example.org", tc.version, tc.postQuantum)
			for _, d := range pass {
				if s.Outbound(udpPacket(device4, server4, 61001, 443, d)) != Forward {
					t.Fatal("unlisted QUIC dropped")
				}
			}
			if g := s.Stats().Gates["quic"]; g.Checked != 2 || s.quic.active.Load() != 0 {
				t.Fatalf("%+v active %d", g, s.quic.active.Load())
			}
			// The decided flow's later long-header datagrams are not opened again.
			if s.Outbound(udpPacket(device4, server4, 61001, 443, pass[0])) != Forward || s.quic.active.Load() != 0 {
				t.Fatal("decided flow reopened")
			}
		})
	}
}

func TestQUICGateBounds(t *testing.T) {
	s, now := testShield(t, Config{})
	flight := quicFirstFlight(t, "api.mixpanel.com", quic.Version1, true)
	if len(flight) < 2 {
		t.Skip("one-datagram hello")
	}
	// Only the first datagram: after 2 s the assembly is dropped and the flow counted unchecked.
	s.Outbound(udpPacket(device4, server4, 62000, 443, flight[0]))
	*now += quicMillis + 1
	s.Outbound(udpPacket(device4, server4, 62001, 443, flight[0]))
	if g := s.Stats().Gates["quic"]; g.Unchecked != 1 {
		t.Fatalf("%+v", g)
	}
	// A short datagram is never an Initial a server reads.
	small := make([]byte, 600)
	small[0] = 0xc0
	if s.Outbound(udpPacket(device4, server4, 62002, 443, small)) != Forward || s.quic.active.Load() != 1 {
		t.Fatal("a small long-header datagram opened an assembly")
	}
}

func BenchmarkQUICInitialGate(b *testing.B) {
	t := &testing.T{}
	flight := quicFirstFlight(t, "www.example.org", quic.Version1, false)
	s, _ := testShield(b, Config{})
	packets := make([][]byte, 64)
	for i := range packets {
		packets[i] = udpPacket(device4, server4, uint16(30000+i), 443, flight[0])
	}
	i := 0
	b.ReportAllocs()
	for b.Loop() {
		s.mu.Lock()
		s.quic.clear()
		s.mu.Unlock()
		s.Outbound(packets[i%len(packets)])
		i++
	}
}
