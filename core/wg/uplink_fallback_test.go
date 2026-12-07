package wg

import (
	"testing"

	"github.com/quic-go/quic-go/congestion"
)

// R3 P2: a BBRv1 or losstol upload that patch 19 replaced with NewReno (a broken invariant) is reported as NewReno,
// what is actually sending, not as the controller once installed.
func TestTunnelUplinkBBR1AndLossTolAfterFallback(t *testing.T) {
	bad := func() congestion.Controller { return &zeroWindow{Controller: congestion.BBRv1()} }
	for _, c := range []struct {
		name string
		cc   TunnelCC
		set  *func() congestion.Controller
	}{{"bbr1", TunnelCCBBR1, &newUplinkBBR1}, {"losstol", TunnelCCLossTol, &newUplinkLossTol}} {
		t.Run(c.name, func(t *testing.T) {
			saved := *c.set
			*c.set = bad
			t.Cleanup(func() { *c.set = saved })
			tunnel, _ := openCCTunnel(t, c.cc, nil, nil)
			st := waitFallbacks(t, tunnel, 1)
			if st.CCFallbacks != 1 || st.InEffect != TunnelCCNewReno || st.Requested != c.cc {
				t.Fatalf("%+v", st)
			}
		})
	}
}
