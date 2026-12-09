package mobile

import "testing"

// 后量子前向安全 reaches the engine's wg.Config: nothing while off; the rotation on HTTPS carriers, the envelope key
// exchange on raw UDP, and the rotation kept on the carrier connection in 高安全模式 and 智能模式.
func TestPQForwardConfig(t *testing.T) {
	was := postQuantumForward.Load()
	t.Cleanup(func() { postQuantumForward.Store(was) })
	if setPostQuantumForward == nil {
		t.Fatal("后量子前向安全 is not wired")
	}
	setPostQuantumForward(false)
	for _, https3 := range []bool{false, true} {
		for _, high := range []bool{false, true} {
			if got := pqForwardConfig(https3, high); got != (pqForward{}) {
				t.Errorf("off, https3 %v high %v: %+v", https3, high, got)
			}
		}
	}
	setPostQuantumForward(true)
	cases := []struct {
		https3, high bool
		want         pqForward
	}{
		{true, false, pqForward{rotation: true}},
		{true, true, pqForward{rotation: true, inCarrierOnly: true}},
		{false, false, pqForward{rawUDP: true}},
		{false, true, pqForward{rawUDP: true}},
	}
	for _, c := range cases {
		if got := pqForwardConfig(c.https3, c.high); got != c.want {
			t.Errorf("on, https3 %v high %v: %+v, want %+v", c.https3, c.high, got, c.want)
		}
	}
}
