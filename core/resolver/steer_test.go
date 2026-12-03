package resolver

import (
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestSteering(t *testing.T) {
	listed := func(n []byte) bool {
		return string(n) == "dns.google" || string(n) == "mask.icloud.com" || string(n) == "doh.session.example"
	}
	now := time.Unix(1000, 0)
	s := NewSteering(true, "doh.session.example")
	// Not proven yet: nothing refused.
	if s.State() != SteerUnproven || s.RefusePort(853) || s.RefuseName([]byte("dns.google"), listed) {
		t.Fatal("refused before the probe passed")
	}
	s.ProbePassed(now)
	if s.State() != SteerArmed || !s.RefusePort(853) || s.RefusePort(443) || !s.RefuseName([]byte("dns.google"), listed) {
		t.Fatal("armed steering does not refuse")
	}
	// Never refused: Private Relay, the session's own DoH host, unlisted names.
	for _, n := range []string{"mask.icloud.com", "doh.session.example", "example.com"} {
		if s.RefuseName([]byte(n), listed) {
			t.Errorf("%s refused", n)
		}
	}
	// A network change disarms until the probe passes again.
	s.NetworkChanged()
	if s.RefusePort(853) || s.State() != SteerUnproven {
		t.Fatal("still armed after a network change")
	}
	s.ProbePassed(now)
	// Flows while queries keep coming do not trip the valve.
	for i := range 20 {
		s.SystemQuery(now.Add(time.Duration(i) * time.Second))
		s.FlowStarted(now.Add(time.Duration(i) * time.Second))
	}
	if s.State() != SteerArmed {
		t.Fatal("valve tripped with queries arriving")
	}
	// No query for 30 s and five new flows: the valve trips and stays tripped for the session.
	quiet := now.Add(20*time.Second + valveQuiet)
	for i := range valveFlows {
		s.FlowStarted(quiet.Add(time.Duration(i) * time.Millisecond))
	}
	if s.State() != SteerValve || s.RefusePort(853) {
		t.Fatal("valve did not trip")
	}
	s.ProbePassed(quiet)
	s.SystemQuery(quiet)
	if s.State() != SteerValve {
		t.Fatal("the valve reset within the session")
	}
	if st := s.Stats(); st.Valve != 1 || st.RefusedPort != 1 || st.RefusedName != 1 {
		t.Errorf("stats %+v", st)
	}
	if off := NewSteering(false); off.State() != SteerOff || off.RefusePort(853) {
		t.Error("disabled steering refuses")
	}
}

// TestSteeringFeed: the resolver feeds steering. A system query refreshes it; a valid probe the resolver answers
// arms it; a resolver fault or Close turns it off.
func TestSteeringFeed(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	p, _ := NewProbe(key, "probe.example")
	st := NewSteering(true)
	r := newTest(t, &fakeUpstream{}, func(c *Config) { c.Probe = p; c.Steering = st })
	if st.State() != SteerUnproven {
		t.Fatal("armed before any probe")
	}
	before := time.Now()
	ask(t, r, client, r4, clientQuery{id: 1, name: "www.example.com.", qtype: dnsmessage.TypeA}.build(t), wait)
	st.mu.Lock()
	refreshed := !st.lastQuery.Before(before)
	st.mu.Unlock()
	if !refreshed {
		t.Fatal("a system query did not reach SystemQuery")
	}
	ask(t, r, client, r4, clientQuery{id: 2, name: p.Name([8]byte{9}) + ".", qtype: dnsmessage.TypeTXT}.build(t), wait)
	if st.State() != SteerArmed {
		t.Fatalf("a valid probe did not arm steering: %d", st.State())
	}
	r.SetFilter(panicFilter{})
	r.Intercept(udpPacket(client, netip.AddrPortFrom(r4, 53), clientQuery{id: 3, name: "x.example.", qtype: dnsmessage.TypeA}.build(t)))
	if !r.Faulted() || st.State() != SteerOff {
		t.Fatalf("after a fault: faulted %v, state %d", r.Faulted(), st.State())
	}
	st2 := NewSteering(true)
	r2 := newTest(t, &fakeUpstream{}, func(c *Config) { c.Probe = p; c.Steering = st2 })
	ask(t, r2, client, r4, clientQuery{id: 4, name: p.Name([8]byte{8}) + ".", qtype: dnsmessage.TypeTXT}.build(t), wait)
	r2.Close()
	if st2.State() != SteerOff {
		t.Fatal("steering still on after Close")
	}
}
