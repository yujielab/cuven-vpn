package resolver

import (
	"testing"
	"time"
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
