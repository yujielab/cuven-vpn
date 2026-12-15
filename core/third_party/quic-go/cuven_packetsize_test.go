package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/ackhandler"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 41. A fast search probes the ceiling as soon as it starts; acknowledged, the search is done at the
// ceiling after one probe.
func TestCuvenFastPMTUDCeilingFirst(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	f := newMTUDiscoverer(rtt, 1200, 1472, nil, true)
	now := monotime.Now()
	f.Start(now)
	if !f.ShouldSendProbe(now) {
		t.Fatal("no probe at the start")
	}
	ping, size := f.GetPing(now)
	if size != 1472 {
		t.Fatalf("first probe %d, want the ceiling 1472", size)
	}
	ping.Handler.OnAcked(ping.Frame)
	if f.CurrentSize() != 1472 || !f.done() {
		t.Fatalf("after the ceiling's ack: size %d, done %v", f.CurrentSize(), f.done())
	}
}

// Cuven: patch 41. A lost ceiling probe falls back to the binary search, with probes one smoothed RTT apart; the
// slow search (the default) waits five.
func TestCuvenFastPMTUDLostCeiling(t *testing.T) {
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	f := newMTUDiscoverer(rtt, 1200, 1472, nil, true)
	now := monotime.Now()
	f.Start(now)
	ping, _ := f.GetPing(now)
	ping.Handler.OnLost(ping.Frame)
	if f.ShouldSendProbe(now.Add(79 * time.Millisecond)) {
		t.Fatal("probed within one RTT")
	}
	now = now.Add(80 * time.Millisecond)
	if !f.ShouldSendProbe(now) {
		t.Fatal("no probe after one RTT")
	}
	ping, size := f.GetPing(now)
	if size != (1200+1472)/2 {
		t.Fatalf("second probe %d, want the midpoint", size)
	}
	ping.Handler.OnAcked(ping.Frame)
	if f.CurrentSize() != size {
		t.Fatalf("size %d", f.CurrentSize())
	}

	slow := newMTUDiscoverer(rtt, 1200, 1452, nil, false)
	start := monotime.Now()
	slow.Start(start)
	if slow.ShouldSendProbe(start.Add(4 * 80 * time.Millisecond)) {
		t.Fatal("the default search probed before five RTTs")
	}
	if _, size := slow.GetPing(start.Add(5 * 80 * time.Millisecond)); size != (1200+1452)/2 {
		t.Fatalf("the default search's first probe %d", size)
	}
	var _ ackhandler.Frame
}

func cuvenTestTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"t"}},
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}
}

// Cuven: patch 41's wiring, over loopback (whose MTU passes any size): with MaxPacketSize 1472 on both ends, the
// read size raised and FastPMTUD, both directions reach 1472 and send STREAM frames that large; the transport
// parameter carries the size. Without the read size raised, the 1472-byte probes are truncated and dropped, and
// the size stays at most 1452. Without the config, nothing changes (1452 announced).
func TestCuvenMaxPacketSizeLoopback(t *testing.T) {
	t.Cleanup(func() { SetMaxReceivePacketSize(0) })
	serverTLS, clientTLS := cuvenTestTLS(t)
	run := func(t *testing.T, cfg *Config) (client, server protocol.ByteCount, announced protocol.ByteCount) {
		ln, err := ListenAddr("127.0.0.1:0", serverTLS, cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		c, err := DialAddr(ctx, ln.Addr().(*net.UDPAddr).String(), clientTLS, cfg.Clone())
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		s, err := ln.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		// Bulk both ways for a while, so both searches run and STREAM frames fill the packets.
		go func() {
			st, err := s.AcceptStream(ctx)
			if err != nil {
				return
			}
			buf := make([]byte, 1<<16)
			for {
				if _, err := st.Read(buf); err != nil {
					return
				}
				if _, err := st.Write(buf); err != nil {
					return
				}
			}
		}()
		st, err := c.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 1<<16)
			for {
				if _, err := st.Read(buf); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 1<<16)
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if _, err := st.Write(buf); err != nil {
				t.Fatal(err)
			}
		}
		return c.maxPacketSize(), s.maxPacketSize(), s.peerParams.Load().MaxUDPPayloadSize
	}
	t.Run("on", func(t *testing.T) {
		SetMaxReceivePacketSize(1472)
		defer SetMaxReceivePacketSize(0)
		c, s, tp := run(t, &Config{MaxPacketSize: 1472, FastPMTUD: true})
		if c != 1472 || s != 1472 || tp != 1472 {
			t.Fatalf("client %d, server %d, announced %d; want 1472", c, s, tp)
		}
	})
	t.Run("no read size", func(t *testing.T) {
		c, s, tp := run(t, &Config{MaxPacketSize: 1472, FastPMTUD: true})
		if c > 1452 || s > 1452 || tp != 1472 {
			t.Fatalf("client %d, server %d, announced %d; want at most 1452", c, s, tp)
		}
	})
	t.Run("off", func(t *testing.T) {
		c, s, tp := run(t, &Config{})
		if c > 1452 || s > 1452 || tp != 1452 {
			t.Fatalf("client %d, server %d, announced %d", c, s, tp)
		}
	})
	if err := validateConfig(&Config{MaxPacketSize: 1500}); err == nil {
		t.Fatal("1500 accepted")
	}
}
