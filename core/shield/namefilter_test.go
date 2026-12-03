package shield

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNameFilter(t *testing.T) {
	s, _ := testShield(t, Config{SessionHosts: []string{"doh.relay.example"}})
	var f NameFilter = s
	if block, service := f.Verdict([]byte("ULOGS.umeng.com.")); !block || service == 0 {
		t.Fatal("listed query name not blocked")
	}
	for _, name := range []string{"www.example.org", "cloudflare-dns.com", "doh.relay.example", "", "not a name"} {
		if block, _ := f.Verdict([]byte(name)); block {
			t.Errorf("%q blocked", name)
		}
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, Response: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("m.shop.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	b.CNAMEResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("m.shop.example."), Class: dnsmessage.ClassINET},
		dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("x.omtrdc.net.")})
	msg, _ := b.Finish()
	if block, _ := f.AnswerVerdict(msg); !block {
		t.Fatal("cloaked answer not blocked")
	}
	if block, _ := f.AnswerVerdict(msg[:20]); block {
		t.Fatal("a truncated message blocked")
	}
	s.Apply(Control{Rev: 1, Pause: 60})
	if block, _ := f.Verdict([]byte("ulogs.umeng.com")); block {
		t.Fatal("blocked during a pause")
	}
	st := s.Stats()
	if st.Gates["dns"].Blocked != 1 || st.Gates["dns"].Allowed != 1 || st.Gates["cname"].Blocked != 1 {
		t.Fatalf("%+v", st.Gates)
	}
}
