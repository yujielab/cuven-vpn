package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 option C end to end: over a path whose MTU keeps full-size envelopes out of QUIC datagrams, with a relay
// that grants spl, full-size packets in both directions go as Split envelope pairs, never as capsules, and all
// arrive. With SplitOff the client never asks and the capsule path carries them, as before.
func TestHTTPS3SplitEnvelopes(t *testing.T) {
	for _, c := range []struct {
		name  string
		shape cuventransport.SplitShape
	}{{"room", cuventransport.SplitRoom}, {"equal (lab)", cuventransport.SplitEqual}, {"off", cuventransport.SplitOff}} {
		t.Run(c.name, func(t *testing.T) {
			SetSplitShape(c.shape)
			t.Cleanup(func() { SetSplitShape(cuventransport.SplitRoom) })
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegSpl)}},
				cuventransport.HTTPS3Options{MaxCoverLevel: 2})
			env.quic.mtu.Store(1300)
			cfg := env.cfg
			cfg.Obfuscation = cover.Balanced
			cfg.Carriers = []Carrier{CarrierHTTPS3}
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
			env.quic.delay.Store(int64(20 * time.Millisecond))
			const burst = 60
			received := make(chan uint64, burst)
			go func() {
				for {
					packet, err := client.ReadPacket(ctx)
					if err != nil {
						return
					}
					if len(packet) == 1280 {
						received <- binary.BigEndian.Uint64(packet[len(packet)-8:])
					}
				}
			}()
			for i := range uint64(burst) {
				packet := makeTestPacket(itestServer, itestClient, 1280)
				binary.BigEndian.PutUint64(packet[len(packet)-8:], i+1)
				if err := env.server.tun.inject(packet); err != nil {
					t.Fatal(err)
				}
			}
			seen := map[uint64]bool{}
			for timeout := time.After(10 * time.Second); len(seen) < burst; {
				select {
				case n := <-received:
					seen[n] = true
				case <-timeout:
					t.Fatalf("%d of %d full-size downstream packets arrived", len(seen), burst)
				}
			}
			for range burst {
				if err := client.WritePacket(makeTestPacket(itestClient, itestServer, 1280)); err != nil {
					t.Fatal(err)
				}
			}
			if c.shape == cuventransport.SplitOff {
				// The capsule path, as before: the relay's receive window may drop some (edge's raise is not in this
				// tree), so only the counters are checked.
				time.Sleep(time.Second)
				n := client.Counters()
				if n.SplitPiecesSent != 0 || n.SplitPiecesReceived != 0 || n.CapsulesSent+n.CapsuleDrops < burst {
					t.Fatalf("SplitOff: %+v", n)
				}
				return
			}
			up := 0
			for timeout := time.After(10 * time.Second); up < burst; {
				select {
				case p := <-env.server.tun.egress:
					if len(p) == 1280 {
						up++
					}
				case <-timeout:
					t.Fatalf("%d of %d full-size upstream packets arrived", up, burst)
				}
			}
			n := client.Counters()
			t.Logf("counters %+v", n)
			// Upstream every full-size packet went as a pair, never a capsule. Downstream the relay splits too; its
			// first envelopes may still take the capsule path until it learns the room (edge's sizing).
			if n.CapsulesSent != 0 || n.SplitPiecesSent < 2*burst || n.SplitPiecesReceived < burst ||
				n.SplitPiecesReceived%2 != 0 || n.SplitIncomplete != 0 {
				t.Fatalf("split: %+v", n)
			}
		})
	}
}

// The client uses spl only on an HTTPS/3 carrier whose relay granted it without fec, and each carrier session gets
// its own sender and reassembler, created together (R3: ids sequential per carrier session).
func TestCarrierSplitGrant(t *testing.T) {
	granted := func(bits ...cuventransport.NegBit) cuventransport.RelayFeatures {
		return cuventransport.RelayFeatures{Present: true, X: cuventransport.RelayExtras{Present: true, Granted: cuventransport.NegSetOf(bits...)}}
	}
	for _, c := range []struct {
		name  string
		conn  carrierConn
		split bool
	}{
		{"spl", &https3Carrier{features: granted(cuventransport.NegSpl)}, true},
		{"spl and fec", &https3Carrier{features: granted(cuventransport.NegSpl, cuventransport.NegFEC)}, false},
		{"not granted", &https3Carrier{features: granted()}, false},
		{"TCP carrier", &tcpCarrier{}, false},
	} {
		ac := &activeCarrier{conn: c.conn}
		newCarrierSplit(ac)
		if (ac.splitOut != nil) != c.split || (ac.splitIn != nil) != c.split {
			t.Errorf("%s: sender %v, reassembler %v, want %v", c.name, ac.splitOut != nil, ac.splitIn != nil, c.split)
		}
	}
	SetSplitShape(cuventransport.SplitOff)
	off := &activeCarrier{conn: &https3Carrier{features: granted(cuventransport.NegSpl)}}
	newCarrierSplit(off)
	SetSplitShape(cuventransport.SplitRoom)
	if off.splitOut != nil || off.splitIn != nil {
		t.Fatal("split state under SplitOff")
	}
	a, b := &activeCarrier{conn: &https3Carrier{features: granted(cuventransport.NegSpl)}}, &activeCarrier{conn: &https3Carrier{features: granted(cuventransport.NegSpl)}}
	newCarrierSplit(a)
	newCarrierSplit(b)
	a.splitOut.NextID()
	if a.splitOut == b.splitOut || a.splitIn == b.splitIn || b.splitOut.NextID() != 0 {
		t.Fatal("carrier sessions share split state")
	}
}
