package resolver

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestProbe: a valid probe is answered on the device with the MAC only this key gives; a wrong tag, another key's
// probe or another type goes upstream like any name, so the zone looks like a standard resolver's.
func TestProbe(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p, err := NewProbe(key, "Probe.Example.")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := NewProbe([]byte("another key of the right size!!!"), "probe.example")
	up := &fakeUpstream{}
	r := newTest(t, up, func(c *Config) { c.Probe = p })
	nonce := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	name := p.Name(nonce)
	if len(name) != 32+1+10+1+len("probe.example") {
		t.Fatalf("probe name %q", name)
	}
	a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 5, name: name + ".", qtype: dnsmessage.TypeTXT}.build(t), wait))
	if len(a.Answers) != 1 {
		t.Fatalf("probe answer %+v", a)
	}
	txt := a.Answers[0].Body.(*dnsmessage.TXTResource).TXT
	if len(txt) != 1 || txt[0] != p.Expected(nonce) || a.Answers[0].Header.TTL != 0 {
		t.Fatalf("probe TXT %v, want %s", txt, p.Expected(nonce))
	}
	if other.Expected(nonce) == p.Expected(nonce) {
		t.Fatal("two keys give the same answer")
	}
	if up.calls.Load() != 0 {
		t.Fatal("a valid probe reached the upstream")
	}
	// Not probes: another key's name, a flipped tag, the right name as A.
	flipped := []byte(name)
	flipped[31] ^= 1
	for _, q := range []clientQuery{
		{id: 6, name: other.Name(nonce) + ".", qtype: dnsmessage.TypeTXT},
		{id: 7, name: string(flipped) + ".", qtype: dnsmessage.TypeTXT},
		{id: 8, name: name + ".", qtype: dnsmessage.TypeA},
	} {
		before := up.calls.Load()
		ask(t, r, client, r4, q.build(t), wait)
		if up.calls.Load() != before+1 {
			t.Errorf("id %d: not sent upstream like any name", q.id)
		}
	}
	if s := r.Stats(); s.Probes != 1 {
		t.Errorf("probes %d", s.Probes)
	}
	if _, err := NewProbe(key[:8], "x"); err == nil {
		t.Error("a short key accepted")
	}
}

// The vector, computed independently from the specification in probe.go (Python hmac/hashlib).
const (
	probeVectorName   = "deadbeef000102034ff9755318444614.df963615b7.probe.example"
	probeVectorAnswer = "e8345be5a4dbc278"
)

// TestProbeVector pins the derivation for the app's implementation (Swift CryptoKit must give the same strings).
func TestProbeVector(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	p, err := NewProbe(key, "probe.example")
	if err != nil {
		t.Fatal(err)
	}
	nonce := [8]byte{0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3}
	t.Logf("name %s answer %s", p.Name(nonce), p.Expected(nonce))
	if p.Name(nonce) != probeVectorName || p.Expected(nonce) != probeVectorAnswer {
		t.Fatalf("vector changed: %s %s", p.Name(nonce), p.Expected(nonce))
	}
}
