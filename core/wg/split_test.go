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
		level cover.Level
		fec   bool // the push's defaults: the relay grants spl beside fec (FECWithSplit) and the client asks for fec
	}{
		{"room", cuventransport.SplitRoom, cover.Balanced, false},
		{"room, 混淆 off", cuventransport.SplitRoom, cover.Off, false},
		{"equal (lab)", cuventransport.SplitEqual, cover.Balanced, false},
		{"off", cuventransport.SplitOff, cover.Balanced, false},
		{"room beside fec", cuventransport.SplitRoom, cover.Balanced, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			SetSplitShape(c.shape)
			t.Cleanup(func() { SetSplitShape(cuventransport.SplitRoom) })
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			offer := cuventransport.NegSetOf(cuventransport.NegSpl)
			if c.fec {
				offer = offer.With(cuventransport.NegFEC)
			}
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{Offer: offer}},
				cuventransport.HTTPS3Options{MaxCoverLevel: 2})
			env.quic.mtu.Store(1300)
			cfg := env.cfg
			cfg.Obfuscation = c.level
			cfg.LossRepair = c.fec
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
			// Every full-size packet went as a pair in both directions, never a capsule: the relay sizes from the
			// live DATAGRAM room too.
			if n.CapsulesSent != 0 || n.SplitPiecesSent < 2*burst || n.SplitPiecesReceived < 2*burst ||
				n.SplitPiecesReceived%2 != 0 || n.SplitIncomplete != 0 {
				t.Fatalf("split: %+v", n)
			}
		})
	}
}

// The client uses spl on an HTTPS/3 carrier whose relay granted it, beside fec too (FECWithSplit), and each carrier session gets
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
		{"spl and fec", &https3Carrier{features: granted(cuventransport.NegSpl, cuventransport.NegFEC)}, true},
		{"not granted", &https3Carrier{features: granted()}, false},
		{"TCP carrier", &tcpCarrier{}, false},
	} {
		ac := &activeCarrier{conn: c.conn}
		newCarrierSplit(ac)
		if (ac.splitOut != nil) != c.split || (ac.splitIn != nil) != c.split {
			t.Errorf("%s: sender %v, reassembler %v, want %v", c.name, ac.splitOut != nil, ac.splitIn != nil, c.split)
		}
	}
	t.Cleanup(func() { SetSplitShape(cuventransport.SplitRoom) })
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

type keepingCarrier struct {
	fixedLimitCarrier
	packets [][]byte
}

func (c *keepingCarrier) writePacket(packet []byte) error {
	c.packets = append(c.packets, append([]byte(nil), packet...))
	return c.fixedLimitCarrier.writePacket(packet)
}

// A Split pair's framing (two envelopes, two Split headers) is not padding: the counters hold only the padding, and
// the 混淆 layer is told every received byte.
func TestSplitPaddingAccounting(t *testing.T) {
	codec, err := cuventransport.NewCodecVersion(make32(3), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	codec = codec.WithSizePolicy(&maxPolicy{})
	carrier := &keepingCarrier{fixedLimitCarrier: fixedLimitCarrier{limit: 1000}}
	m := newTestManager()
	m.current.Store(&activeCarrier{conn: carrier, codec: codec, splitOut: new(cuventransport.SplitSender)})
	const size = 1200
	m.sendData(make([]byte, size))
	if len(carrier.sent) != 2 || carrier.sent[0] != 1000 {
		t.Fatalf("sent envelopes of %v bytes", carrier.sent)
	}
	if got, want := m.paddingSent.Load(), int64(carrier.sent[0]+carrier.sent[1]-size-cuventransport.SplitCount*(envelopeOverhead+cuventransport.SplitHeader)); got != want {
		t.Fatalf("padding sent %d bytes, want %d", got, want)
	}

	ids := new(cuventransport.SplitSender)
	first, second, ok, err := cuventransport.SealSplitPair(codec, cuventransport.ServerToClient, ids, make([]byte, size), 1000)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	from := &activeCarrier{conn: carrier, codec: codec, splitIn: cuventransport.NewSplitReassembler()}
	dst := make([]byte, cuventransport.SplitMaxMessage)
	for i, piece := range [][]byte{first, second} {
		buf := new([cuventransport.MaxDatagramSize]byte)
		n, ok := m.open(inboundItem{buf: buf, n: copy(buf[:], piece), from: from}, dst)
		if done := i == 1; ok != done || (done && n != size) {
			t.Fatalf("piece %d: %d, %v", i, n, ok)
		}
	}
	if got, want := m.paddingReceived.Load(), int64(len(first)+len(second)-size-cuventransport.SplitCount*(envelopeOverhead+cuventransport.SplitHeader)); got != want {
		t.Fatalf("padding received %d bytes, want %d", got, want)
	}
	if from.splitWire.Load() != 0 {
		t.Fatal("pair bytes left pending")
	}
}

// SplitIncomplete reaches the tunnel's counters: a pair whose second piece never comes counts once after expiry, and
// a joined message larger than the caller's buffer counts too (R3).
func TestSplitIncompleteCounted(t *testing.T) {
	codec, err := cuventransport.NewCodecVersion(make32(4), cuventransport.Version3)
	if err != nil {
		t.Fatal(err)
	}
	m := newTestManager()
	from := &activeCarrier{conn: &fixedLimitCarrier{limit: 1000}, codec: codec, splitIn: cuventransport.NewSplitReassembler()}
	ids := new(cuventransport.SplitSender)
	pair := func() (first, second []byte) {
		first, second, ok, err := cuventransport.SealSplitPair(codec, cuventransport.ServerToClient, ids, make([]byte, 1200), 1000)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return first, second
	}
	open := func(piece []byte, dst []byte) bool {
		buf := new([cuventransport.MaxDatagramSize]byte)
		_, ok := m.open(inboundItem{buf: buf, n: copy(buf[:], piece), from: from}, dst)
		return ok
	}
	dst := make([]byte, cuventransport.SplitMaxMessage)
	lost, _ := pair()
	open(lost, dst)
	time.Sleep(300 * time.Millisecond) // past the reassembler's expiry without an srtt (200 ms)
	first, second := pair()
	open(first, dst)
	if !open(second, dst) {
		t.Fatal("the next pair did not complete")
	}
	if got := m.splitIncomplete.Load(); got != 1 {
		t.Fatalf("SplitIncomplete %d after one lost piece, want 1", got)
	}
	first, second = pair()
	open(first, dst)
	if open(second, dst[:100]) {
		t.Fatal("a message larger than dst was delivered")
	}
	if got := m.splitIncomplete.Load(); got != 2 {
		t.Fatalf("SplitIncomplete %d after a message too large for dst, want 2", got)
	}
}
