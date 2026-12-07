package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// LOSSY-1 end to end on the HTTPS/3 carrier, against the in-process relay offering fec: a client with LossRepair
// sends and receives SeqData; under 3 % datagram loss both sides turn repairs on and downstream packets recover. A
// client without LossRepair (or a relay without fec) stays on plain Data. The rate stays inside what QUIC's own
// congestion control carries at 3 % loss (above it the relay's send queue drops, the outer window's business).
func TestHTTPS3LossRepair(t *testing.T) {
	testHTTPS3LossRepair(t, cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegFEC, cuventransport.NegSpl)}, false)
}

// The same over envelope v4 (NEG ev4, asked by default): SeqData and Repair are envelope kinds like any other, so
// fec and ev4 are granted together and repair works the same (shield, UDP cells: the relay used to drop fec beside
// ev4, which left the push's loss repair off on every HTTPS/3 connection).
func TestHTTPS3LossRepairOverEnvelopeV4(t *testing.T) {
	testHTTPS3LossRepair(t, cuventransport.Negotiation{
		Offer:      cuventransport.NegSetOf(cuventransport.NegFEC, cuventransport.NegSpl, cuventransport.NegEV4, cuventransport.NegE4C),
		EnvelopeV4: cuventransport.EnvelopeV4Kinds{H3: true}}, true)
}

func testHTTPS3LossRepair(t *testing.T, offer cuventransport.Negotiation, ev4 bool) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	before := cuventransport.FECRelayCounters.RepairsSent.Load()
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.LossRepair = true
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
	ac := client.mgr.current.Load()
	if ac == nil || ac.fec == nil {
		t.Fatal("fec not granted")
	}
	// The relay grants spl beside fec (FECWithSplit), and the client then splits what does not fit the room: a
	// client that refused spl beside fec dropped the relay's split downloads (R3's final audit).
	if spl := client.RelayGranted().Has(cuventransport.NegSpl); spl != cuventransport.FECWithSplit || (ac.splitOut != nil) != spl || (ac.splitIn != nil) != spl {
		t.Fatalf("spl granted %t (FECWithSplit %t), sender %t, reassembler %t", spl, cuventransport.FECWithSplit, ac.splitOut != nil, ac.splitIn != nil)
	}
	if got := client.RelayGranted().Has(cuventransport.NegEV4); got != ev4 {
		t.Fatalf("ev4 granted %t, want %t", got, ev4)
	}
	if want := map[bool]int{true: 21, false: 47}[ev4]; ac.codec.Overhead() != want {
		t.Fatalf("envelope overhead %d, want %d", ac.codec.Overhead(), want)
	}
	env.quic.delay.Store(int64(20 * time.Millisecond))
	env.quic.loss.Store(30_000) // 3 %
	const n = 800
	received := make(chan uint64, n)
	go func() {
		for {
			packet, err := client.ReadPacket(ctx)
			if err != nil {
				return
			}
			if len(packet) == 1000 {
				received <- binary.BigEndian.Uint64(packet[len(packet)-8:])
			}
		}
	}()
	for i := range uint64(n) {
		packet := makeTestPacket(itestServer, itestClient, 1000)
		binary.BigEndian.PutUint64(packet[len(packet)-8:], i+1)
		if err := env.server.tun.inject(packet); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond) // about 100 packets a second (0.8 Mbit/s): well inside a lossy QUIC window
	}
	seen := map[uint64]bool{}
	for timeout := time.After(5 * time.Second); len(seen) < n; {
		select {
		case v := <-received:
			seen[v] = true
		case <-timeout:
			goto done
		}
	}
done:
	missing := 0
	for i := uint64(n/2 + 1); i <= n; i++ {
		if !seen[i] {
			missing++
		}
	}
	repairs := cuventransport.FECRelayCounters.RepairsSent.Load() - before
	t.Logf("relay repairs %d, local drops %d, retransmits %d; client %+v; seen %d; %d of the last %d missing", repairs, cuventransport.FECRelayCounters.LocalDrops.Load(), cuventransport.FECRelayCounters.Retransmits.Load(), client.FEC(), len(seen), missing, n/2)
	if repairs == 0 || client.FEC().Recovered == 0 {
		t.Fatal("no repairs sent or recovered")
	}
	if missing > n/2/100 { // 3 % on the path, under 1 % left (the baseline without fec loses about 3 %)
		t.Fatalf("%d of the last %d downstream packets missing", missing, n/2)
	}
}
