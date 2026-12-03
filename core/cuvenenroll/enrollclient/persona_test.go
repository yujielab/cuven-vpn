package enrollclient

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
)

// TestEnrollQUICPersona reruns enrollment over QUIC with the QUIC persona on
// (DESIGN14 P2): registration, name checks and the pin error code.
func TestEnrollQUICPersona(t *testing.T) {
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false) })
	t.Run("against relay", TestEnrollAgainstRelay)
	t.Run("pin mismatch", TestEnrollPinMismatch)
}

// TestEnrollQUICPersonaRefusedFallsBackToTCP: a persona the QUIC carrier
// cannot wear (an empty client connection ID) fails the QUIC dial instead
// of falling back to a stock QUIC handshake; under auto, enrollment then
// goes over TCP.
func TestEnrollQUICPersonaRefusedFallsBackToTCP(t *testing.T) {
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
	f := startRelay(t)
	if _, err := Enroll(t.Context(), f.params(t, TransportQUIC)); errorCode(err) != cuvenenroll.ErrNetwork {
		t.Fatalf("QUIC with a refused persona: %v", err)
	}
	tcpBefore := f.routes.tcpConns.Load()
	if _, err := Enroll(t.Context(), f.params(t, TransportAuto)); err != nil {
		t.Fatalf("auto: %v", err)
	}
	if f.routes.tcpConns.Load() == tcpBefore {
		t.Fatal("auto did not fall back to TCP")
	}
}
