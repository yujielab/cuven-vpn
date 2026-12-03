package resolver

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func answerWith(t *testing.T, addrs ...string) ([]byte, *message) {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.EnableCompression()
	_ = b.StartQuestions()
	name := dnsmessage.MustNewName("evil.example.")
	_ = b.Question(dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	_ = b.StartAnswers()
	_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET}, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("x.example.")})
	for _, s := range addrs {
		a := netip.MustParseAddr(s)
		h := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("x.example."), Class: dnsmessage.ClassINET}
		if a.Is4() {
			_ = b.AResource(h, dnsmessage.AResource{A: a.As4()})
		} else {
			_ = b.AAAAResource(h, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
	}
	msg, _ := b.Finish()
	var m message
	if err := parse(msg, &m); err != nil {
		t.Fatal(err)
	}
	return msg, &m
}

func TestPrivateOnly(t *testing.T) {
	for _, c := range []struct {
		addrs []string
		want  bool
	}{
		{[]string{"192.168.1.1"}, true},
		{[]string{"10.0.0.1", "fd00::1"}, true},
		{[]string{"169.254.1.1"}, true},
		{[]string{"100.64.0.1"}, true},
		{[]string{"0.0.0.0"}, false},                      // a filtering resolver's block, not rebinding
		{[]string{"64:ff9b::c0a8:101"}, true},             // DNS64 of 192.168.1.1
		{[]string{"64:ff9b::5db8:d822"}, false},           // DNS64 of a public address
		{[]string{"192.168.1.1", "93.184.216.34"}, false}, // a public address too
		{[]string{"127.0.0.1"}, false},                    // loopback is not counted
		{nil, false},                                      // no address at all
		{[]string{"2001:db8::1"}, false},
	} {
		msg, m := answerWith(t, c.addrs...)
		if got := privateOnly(msg, m); got != c.want {
			t.Errorf("%v: %v, want %v", c.addrs, got, c.want)
		}
	}
	for name, want := range map[string]bool{
		"routerlogin.net": true, "www.routerlogin.net": true, "abc.plex.direct": true, "printer.local": true,
		"evil.example": false, "plex.direct.evil.example": false, "notrouterlogin.net": false,
	} {
		if got := rebindAllowed([]byte(name)); got != want {
			t.Errorf("%s allowed %v", name, got)
		}
	}
}

// privateAnswer answers with one record whose address is set by addr (A or AAAA by the question).
func privateAnswer(addr string) func(q []byte) ([]byte, error) {
	return func(q []byte) ([]byte, error) {
		var p dnsmessage.Parser
		h, err := p.Start(q)
		if err != nil {
			return nil, err
		}
		question, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(question)
		_ = b.StartAnswers()
		a := netip.MustParseAddr(addr)
		rh := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 60}
		if a.Is4() {
			_ = b.AResource(rh, dnsmessage.AResource{A: a.As4()})
		} else {
			_ = b.AAAAResource(rh, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
		return b.Finish()
	}
}

// TestRebindGuard: a private-only answer for a public name passes and is counted (RebindCount), or gets the blocked
// answer (RebindBlock); an allow-listed name and a filtering resolver's 0.0.0.0 are neither blocked nor counted.
func TestRebindGuard(t *testing.T) {
	for _, mode := range []RebindMode{RebindCount, RebindBlock} {
		up := &fakeUpstream{answer: privateAnswer("192.168.1.1")}
		r := newTest(t, up, func(c *Config) { c.Rebind = mode })
		a := parseMsg(t, ask(t, r, client, r4, clientQuery{id: 1, name: "evil.example.", qtype: dnsmessage.TypeA}.build(t), wait))
		switch mode {
		case RebindCount:
			if a.Header.RCode != dnsmessage.RCodeSuccess || len(a.Answers) != 1 {
				t.Errorf("count mode changed the answer: %+v", a)
			}
		case RebindBlock:
			if a.Header.RCode != dnsmessage.RCodeSuccess || len(a.Answers) != 0 || len(a.Authorities) != 1 {
				t.Errorf("block mode: %+v", a)
			}
		}
		if got := r.Stats().Rebind; got != 1 {
			t.Errorf("mode %d: rebind count %d", mode, got)
		}
		a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 2, name: "www.routerlogin.net.", qtype: dnsmessage.TypeA}.build(t), wait))
		if len(a.Answers) != 1 || r.Stats().Rebind != 1 {
			t.Errorf("mode %d: an allow-listed name was blocked or counted", mode)
		}
		up.answer = privateAnswer("0.0.0.0")
		a = parseMsg(t, ask(t, r, client, r4, clientQuery{id: 3, name: "blocked-upstream.example.", qtype: dnsmessage.TypeA}.build(t), wait))
		if len(a.Answers) != 1 || r.Stats().Rebind != 1 {
			t.Errorf("mode %d: 0.0.0.0 was counted as rebinding", mode)
		}
		up.answer = privateAnswer("fd00::5")
		ask(t, r, client, r4, clientQuery{id: 4, name: "evil6.example.", qtype: dnsmessage.TypeAAAA}.build(t), wait)
		if r.Stats().Rebind != 2 {
			t.Errorf("mode %d: a ULA-only answer was not counted", mode)
		}
	}
	// Off: nothing counted.
	r := newTest(t, &fakeUpstream{answer: privateAnswer("10.0.0.1")}, func(c *Config) { c.Rebind = RebindOff })
	ask(t, r, client, r4, clientQuery{id: 5, name: "evil.example.", qtype: dnsmessage.TypeA}.build(t), wait)
	if r.Stats().Rebind != 0 {
		t.Error("RebindOff counted")
	}
}
