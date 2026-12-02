package speedtest

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestRelayQUICPersona reruns the HTTPS/3 speed test, pin and name checks
// with the QUIC persona on (DESIGN14 P2, ROADMAP16 decision 26).
func TestRelayQUICPersona(t *testing.T) {
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false) })
	t.Run("speed test", TestRelaySpeedTest)
	t.Run("authentication", TestRelayAuthentication)
}

// TestRelayQUICPersonaRefused: a persona the QUIC carrier cannot wear (an
// empty client connection ID) fails the HTTPS/3 test with ErrTLS instead of
// running it on a stock QUIC handshake; the TCP carrier still runs.
func TestRelayQUICPersonaRefused(t *testing.T) {
	p, err := persona.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	p.Initial.SCIDLength = 0
	chrometls.UsePersona(p)
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() {
		chrometls.SetQUICPersona(false)
		chrometls.UsePersona(nil)
	})
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	s, _ := runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierHTTPS3}, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrTLS {
		t.Fatalf("HTTPS/3 with a refused persona: phase %s, error %q", s.Phase, s.Error)
	}
	s, _ = runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierTCP}, quickPlan())
	if s.Phase != PhaseFinished {
		t.Fatalf("TCP: phase %s, error %q", s.Phase, s.Error)
	}
}
