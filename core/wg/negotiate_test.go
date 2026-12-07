package wg

import (
	"context"
	"github.com/quic-go/quic-go"
	"sync/atomic"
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
			// The relay grants a downlink controller only once it switched the session to it (DESIGN17 E4,
			// cuventransport/downlink_cc.go): a switch that always succeeds stands in for patch 19. Set before the
			// relay starts, cleared after it stopped.
			t.Cleanup(func() { cuventransport.DownlinkSwitch = nil })
			cuventransport.DownlinkSwitch = func(*quic.Conn, cuventransport.NegBit) error { return nil }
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
			relay := cuventransport.RelayConfig{}
			if test.shaper {
				// -shape installs the shaper and offers shp through the flag registry.
				relay.Negotiation.Offer = shp
			}
			env := itestStart(t, relay, cuventransport.HTTPS3Options{})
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

// TestIntegrationTunnelCC: Config.TunnelCC asks an HTTPS/3 relay for the downlink controller (E4); 自动 resolves
// through CCChooser at the carrier connection; the TCP carrier never gets one; NewReno asks for nothing.
func TestIntegrationTunnelCC(t *testing.T) {
	cc := cuventransport.NegSetOf(cuventransport.NegTCC, cuventransport.NegBB3, cuventransport.NegBB1)
	offer := cuventransport.Negotiation{Offer: cc}
	var chosen atomic.Int32
	for _, test := range []struct {
		name    string
		carrier Carrier
		tunnel  TunnelCC
		chooser func() TunnelCC
		want    cuventransport.NegSet
	}{
		{"breaker", CarrierHTTPS3, TunnelCCBreaker, nil, cuventransport.NegSetOf(cuventransport.NegTCC)},
		{"bbr3", CarrierHTTPS3, TunnelCCBBR3, nil, cuventransport.NegSetOf(cuventransport.NegBB3)},
		{"newreno", CarrierHTTPS3, TunnelCCNewReno, nil, 0},
		{"auto without chooser", CarrierHTTPS3, TunnelCCAuto, nil, 0},
		// 自动 uploads with its pick and downloads with its own download controller (BBRv1, bb1), whatever it picked.
		{"auto choosing bbr3", CarrierHTTPS3, TunnelCCAuto, func() TunnelCC { chosen.Add(1); return TunnelCCBBR3 },
			cuventransport.NegSetOf(cuventransport.NegBB1)},
		{"tcp carrier", CarrierTCP, TunnelCCBBR3, nil, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			// The relay grants a downlink controller only once it switched the session to it (DESIGN17 E4,
			// cuventransport/downlink_cc.go): a switch that always succeeds stands in for patch 19. Set before the
			// relay starts, cleared after it stopped.
			t.Cleanup(func() { cuventransport.DownlinkSwitch = nil })
			cuventransport.DownlinkSwitch = func(*quic.Conn, cuventransport.NegBit) error { return nil }
			env := itestStart(t, cuventransport.RelayConfig{Negotiation: offer}, cuventransport.HTTPS3Options{})
			cfg := env.cfg
			cfg.Carriers = []Carrier{test.carrier}
			cfg.TunnelCC, cfg.CCChooser = test.tunnel, test.chooser
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			client := itestOpen(t, ctx, cfg, itestHealth())
			assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
			if got := client.RelayGranted() & cc; got != test.want {
				t.Fatalf("granted %v, want %v", got, test.want)
			}
			itestOpenUntilEnd(t, client)
		})
	}
	if chosen.Load() == 0 {
		t.Fatal("自动 never asked its chooser")
	}
}

func TestResolveTunnelCC(t *testing.T) {
	for _, c := range []struct {
		cfg  Config
		want TunnelCC
	}{
		{Config{}, TunnelCCNewReno},
		{Config{TunnelCC: TunnelCCBreaker}, TunnelCCBreaker},
		{Config{TunnelCC: TunnelCCAuto, CCChooser: func() TunnelCC { return TunnelCCAuto }}, TunnelCCNewReno},
		{Config{TunnelCC: TunnelCCAuto, CCChooser: func() TunnelCC { return 9 }}, TunnelCCNewReno},
		{Config{TunnelCC: 9}, TunnelCCNewReno},
	} {
		if got := resolveTunnelCC(c.cfg); got != c.want {
			t.Fatalf("%+v: %d, want %d", c.cfg.TunnelCC, got, c.want)
		}
	}
}
