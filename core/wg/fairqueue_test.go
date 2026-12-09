package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// FQ-TUNNEL U end to end over HTTPS/3: with Config.FairQueue the client's packets pass the fair queue (two flows
// seen), and a sparse flow's packet reaches the server through a bulk burst, nearly all of which arrives too.
func TestFairQueueTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.FairQueue = true
	client := itestOpen(t, ctx, cfg, itestHealth())
	if client.tun.fq == nil {
		t.Fatal("Config.FairQueue did not enable the fair queue")
	}
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
	const bulk = 300
	got := make(chan uint16, bulk+1)
	go func() {
		for {
			var p []byte
			select {
			case <-ctx.Done():
				return
			case p = <-env.server.tun.egress:
			}
			if len(p) >= 24 {
				got <- binary.BigEndian.Uint16(p[20:22])
			}
		}
	}()
	flow := func(port uint16, size int) []byte {
		p := makeTestPacket(itestClient, itestServer, size)
		binary.BigEndian.PutUint16(p[20:22], port)
		return p
	}
	for i := range bulk {
		if err := client.WritePacket(flow(1000, 1200)); err != nil {
			t.Fatal(err)
		}
		if i == bulk/2 {
			if err := client.WritePacket(flow(2000, 100)); err != nil {
				t.Fatal(err)
			}
		}
	}
	counts := map[uint16]int{}
	timeout := time.After(10 * time.Second)
	// Loopback UDP drops datagrams when a receiver stalls behind a full socket buffer (the kernel's RcvbufErrors;
	// seen under a loaded test run, 288 and 299 of 300 arrived). What this tests is the fair queue: both flows pass
	// it and the sparse packet is not starved by the burst. So a few bulk datagrams may be lost; nearly all must
	// arrive.
	for counts[1000] < bulk*95/100 || counts[2000] < 1 {
		select {
		case port := <-got:
			counts[port]++
		case <-timeout:
			t.Fatalf("arrived %v of %d bulk and 1 sparse", counts, bulk)
		}
	}
	if _, _, flows := client.tun.fq.Stats(); flows < 2 {
		t.Fatalf("fair queue saw %d flows", flows)
	}
}
