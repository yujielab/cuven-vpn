package mobile

import "testing"

// 后量子前向安全 reaches the engine's wg.Config. Built in on HTTPS/3: alongside the first handshake in 标准 and 智能
// (in the carrier only in 智能), before it in 高安全 when granted; nothing on raw UDP. The legacy switch asks for the
// fail-closed rotation in every mode, and the envelope key exchange on raw UDP.
func TestPQForwardConfig(t *testing.T) {
	was := postQuantumForward.Load()
	t.Cleanup(func() { postQuantumForward.Store(was) })
	if setPostQuantumForward == nil {
		t.Fatal("后量子前向安全 is not wired")
	}
	standard, smart := solomonEffective{}, solomonEffective{smart: true, strictPolicy: true, pqInCarrier: true}
	high := solomonEffective{high: true, strictPolicy: true, pqInCarrier: true}
	setPostQuantumForward(false)
	cases := []struct {
		name   string
		https3 bool
		mode   solomonEffective
		want   pqForward
	}{
		{"标准", true, standard, pqForward{alongside: true}},
		{"智能", true, smart, pqForward{alongside: true, inCarrierOnly: true}},
		{"高安全", true, high, pqForward{earlyIfGranted: true, inCarrierOnly: true}},
		{"标准 raw UDP", false, standard, pqForward{}},
		{"高安全 raw UDP", false, high, pqForward{}},
	}
	for _, c := range cases {
		if got := pqForwardConfig(c.https3, c.mode); got != c.want {
			t.Errorf("built in, %s: %+v, want %+v", c.name, got, c.want)
		}
	}
	t.Setenv("CUVEN_LAB_OFF", "pq")
	if got := pqForwardConfig(true, standard); got != (pqForward{}) {
		t.Errorf("CUVEN_LAB_OFF=pq: %+v", got)
	}
	t.Setenv("CUVEN_LAB_OFF", "")
	setPostQuantumForward(true)
	for _, c := range []struct {
		https3 bool
		mode   solomonEffective
		want   pqForward
	}{
		{true, standard, pqForward{rotation: true}},
		{true, high, pqForward{rotation: true, inCarrierOnly: true}},
		{false, standard, pqForward{rawUDP: true}},
		{false, high, pqForward{rawUDP: true}},
	} {
		if got := pqForwardConfig(c.https3, c.mode); got != c.want {
			t.Errorf("switch on, https3 %v high %v: %+v, want %+v", c.https3, c.mode.high, got, c.want)
		}
	}
}
