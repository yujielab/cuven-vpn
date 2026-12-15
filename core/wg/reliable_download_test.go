package wg

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestReliableDownload pins 高安全's download under loss (DESIGN19 §3 #1; docs/research/solomon-loss2.md §1):
// Config.ReliableDownload asks the relay for rc, the relay's downlink rides the request stream, so a downstream that
// loses 3 % on the path arrives whole, while the client's own upload stays DATAGRAMs under the connection's
// controller (no capsule upload, no loss-tolerant uplink).
func TestReliableDownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	env := itestStart(t, cuventransport.RelayConfig{Negotiation: cuventransport.Negotiation{
		Offer: cuventransport.NegSetOf(cuventransport.NegRC)}}, cuventransport.HTTPS3Options{MaxCoverLevel: 2})
	cfg := env.cfg
	cfg.Carriers = []Carrier{CarrierHTTPS3}
	cfg.ReliableDownload = true
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
	if !client.RelayGranted().Has(cuventransport.NegRC) {
		t.Fatal("rc not granted")
	}
	ac := client.mgr.current.Load()
	carrier, ok := ac.conn.(*https3Carrier)
	if !ok {
		t.Fatalf("carrier %T, want HTTPS/3", ac.conn)
	}
	if carrier.reliable || carrier.lossHidden || carrier.trm != nil {
		t.Fatalf("upload changed: reliable %v, lossHidden %v, loss-tolerant uplink %v", carrier.reliable, carrier.lossHidden, carrier.trm != nil)
	}
	env.quic.delay.Store(int64(20 * time.Millisecond))
	env.quic.loss.Store(30_000) // 3 %
	const n = 400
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
		time.Sleep(10 * time.Millisecond)
	}
	seen := map[uint64]bool{}
	for timeout := time.After(10 * time.Second); len(seen) < n; {
		select {
		case v := <-received:
			seen[v] = true
		case <-timeout:
			t.Fatalf("%d of %d downstream packets arrived over a 3 %% lossy path; rc loses none", len(seen), n)
		}
	}
}

// TestReliableDownloadAsks: only Config.ReliableDownload asks rc (the process-wide lab switch aside).
func TestReliableDownloadAsks(t *testing.T) {
	if quicFeatures(Config{}, TunnelCCNewReno, cuventransport.ClientFeatures{}).Bits.Has(cuventransport.NegRC) {
		t.Error("rc asked without ReliableDownload")
	}
	if !quicFeatures(Config{ReliableDownload: true}, TunnelCCNewReno, cuventransport.ClientFeatures{}).Bits.Has(cuventransport.NegRC) {
		t.Error("ReliableDownload did not ask rc")
	}
}

// A 高安全 client rotates its key in the carrier before the handshake.
// A relay that offers rotation but predates rc must keep doing so.
func TestReliableDownloadWithKeyRotation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		offer cuventransport.NegSet
	}{
		{"with rc", pqBoth.With(cuventransport.NegRC)},
		{"older relay", pqBoth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := startPQEnvWith(t, tc.offer)
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierHTTPS3}
			cfg.PQEarlyIfGranted, cfg.PQInCarrierOnly, cfg.ReliableDownload = true, true, true
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			if !client.PostQuantumRotated() || client.RelayGranted().Has(cuventransport.NegRC) != tc.offer.Has(cuventransport.NegRC) {
				t.Fatalf("rotated %v, granted %v, offer %v", client.PostQuantumRotated(), client.RelayGranted(), tc.offer)
			}
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
		})
	}
}
