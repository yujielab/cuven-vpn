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
