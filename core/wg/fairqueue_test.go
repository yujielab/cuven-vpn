package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// FQ-TUNNEL U end to end over HTTPS/3: with Config.FairQueue the client's packets pass the fair queue (two flows
// seen), a bulk burst and a sparse flow's packet all reach the server, and nothing is lost on a clean path.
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
	for counts[1000] < bulk || counts[2000] < 1 {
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
