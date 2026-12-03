package startprior

import (
	"strings"
	"testing"
)

func TestPresumeTCP(t *testing.T) {
	var c Counts
	if c.PresumeTCP() {
		t.Fatal("no evidence presumes TCP")
	}
	c = c.Observe(OutcomeTCPBetter)
	if c.PresumeTCP() {
		t.Fatal("one verdict presumes TCP")
	}
	c = c.Observe(OutcomeTCPBetter)
	if !c.PresumeTCP() {
		t.Fatalf("two TCP-better sessions in a row do not presume TCP: %+v", c)
	}
	// Healthy QUIC sessions win it back.
	for range 3 {
		c = c.Observe(OutcomeQUICHealthy)
	}
	if c.PresumeTCP() {
		t.Fatalf("three healthy QUIC sessions still presume TCP: %+v", c)
	}
	// Suspicions alone never presume TCP.
	var s Counts
	for range 50 {
		s = s.Observe(OutcomeSuspect)
	}
	if s.PresumeTCP() || s.Sessions > maxCount+1e-9 {
		t.Fatalf("suspicions: %+v", s)
	}
	// Old evidence fades: a network that policed long ago and is clean now starts on QUIC.
	for range 10 {
		c = c.Observe(OutcomeQUICFailed)
	}
	for range 10 {
		c = c.Observe(OutcomeQUICHealthy)
	}
	if c.PresumeTCP() {
		t.Fatalf("faded evidence presumes TCP: %+v", c)
	}
	if c.Observe(OutcomeNone) != c {
		t.Fatal("OutcomeNone changed the counts")
	}
}

func TestState(t *testing.T) {
	st, err := Parse("")
	if err != nil || len(st) != 0 {
		t.Fatal(st, err)
	}
	st[ClassCellular] = Counts{}.Observe(OutcomeTCPBetter)
	again, err := Parse(st.String())
	if err != nil || again[ClassCellular] != st[ClassCellular] {
		t.Fatal(again, err)
	}
	for _, bad := range []string{"x", "null", `{"ssid":{}}`, `{"wifi":{"tcpBetter":-1}}`, `{"wifi":{"sessions":6}}`,
		`{"wifi":{"tcpBetter":1,"extra":1}}` + strings.Repeat(" ", maxState)} {
		if _, err := Parse(bad); err != ErrState {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
	if ClassOf(2) != ClassCellular || ClassOf(9) != ClassOther {
		t.Fatal("classes")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`{"wifi":{"tcpBetter":1.5,"quicHealthy":0.2}}`)
	f.Fuzz(func(t *testing.T, s string) {
		st, err := Parse(s)
		if err != nil {
			return
		}
		for _, c := range st {
			if !c.valid() {
				t.Fatalf("accepted %+v", c)
			}
			_ = c.PresumeTCP()
		}
		if _, err := Parse(st.String()); err != nil {
			t.Fatalf("round trip: %v", err)
		}
	})
}
