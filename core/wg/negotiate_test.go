package wg

import (
	"context"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestIntegrationNegotiation runs a WireGuard tunnel over each HTTPS carrier against a relay that offers hop and
// chain: a client asking for hop and pqr gets exactly hop, a client asking nothing gets nothing, and the tunnel
// works either way (WP-NEG, ROADMAP16 §1.3).
func TestIntegrationNegotiation(t *testing.T) {
	offer := cuventransport.Negotiation{Offer: cuventransport.NegSetOf(cuventransport.NegHop, cuventransport.NegCH)}
	for _, test := range []struct {
		name    string
		carrier Carrier
		ask     cuventransport.NegSet
		want    cuventransport.NegSet
	}{
		{"https3 asking", CarrierHTTPS3, cuventransport.NegSetOf(cuventransport.NegHop, cuventransport.NegPQR),
			cuventransport.NegSetOf(cuventransport.NegHop)},
		{"tcp asking", CarrierTCP, cuventransport.NegSetOf(cuventransport.NegHop, cuventransport.NegPQR),
			cuventransport.NegSetOf(cuventransport.NegHop)},
		{"https3 asking nothing", CarrierHTTPS3, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{test.carrier}
			cfg.Negotiate = test.ask
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			if got := client.RelayGranted(); got != test.want {
				t.Fatalf("granted %v, want %v", got, test.want)
			}
			itestOpenUntilEnd(t, client)
		})
	}
	// A relay that offers nothing grants nothing, whatever the client asks.
	env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
	cfg := env.cfg
	cfg.Negotiate = ^cuventransport.NegSet(0)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	client := itestOpen(t, ctx, cfg, itestHealth())
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if got := client.RelayGranted(); got != 0 {
		t.Fatalf("granted %v by a relay offering nothing", got)
	}
	itestOpenUntilEnd(t, client)
}

type itestFullShaper struct{}

func (itestFullShaper) NewSession() cuventransport.SizePolicy { return itestFullPolicy{} }

type itestFullPolicy struct{}

func (itestFullPolicy) TargetSize(_ cuventransport.Direction, _ cuventransport.Kind, _, maxWire int) int {
	return maxWire
}

// TestIntegrationDownstreamShaping: Config.DownstreamShaping asks for shp, which a relay grants only with a shaper
// (-shape); a client that does not ask, or a relay without one, gets no shp, and the tunnel works every way.
func TestIntegrationDownstreamShaping(t *testing.T) {
	shp := cuventransport.NegSetOf(cuventransport.NegShp)
	for _, test := range []struct {
		name         string
		shaper, asks bool
		want         cuventransport.NegSet
	}{
		{"asking, relay with a shaper", true, true, shp},
		{"not asking, relay with a shaper", true, false, 0},
		{"asking, relay without a shaper", false, true, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.shaper {
				cuventransport.SetRelayShaper(itestFullShaper{}, 0)
				defer cuventransport.SetRelayShaper(nil, 0)
			}
			env := itestStart(t, cuventransport.RelayConfig{}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{CarrierHTTPS3}
			cfg.DownstreamShaping = test.asks
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			if got := client.RelayGranted() & shp; got != test.want {
				t.Fatalf("granted %v, want %v", got, test.want)
			}
			itestOpenUntilEnd(t, client)
		})
	}
}
