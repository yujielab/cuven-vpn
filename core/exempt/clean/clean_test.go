package clean

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"testing"

	"github.com/yujielab/cuven-vpn/core/exempt/capture"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

func obs(name string, count, first, last, seconds uint16, sources, baseline uint8) capture.Observation {
	return capture.Observation{Name: name, Count: count, First: first, Last: last, Seconds: seconds, Sources: sources, Baseline: baseline}
}

func find(t *testing.T, out Output, domain string) Candidate {
	t.Helper()
	for _, c := range out.Candidates {
		if c.Domain == domain {
			return c
		}
	}
	t.Fatalf("no candidate %q in %+v", domain, out.Candidates)
	return Candidate{}
}

func TestBankAppIsSuggestedAndPrechecked(t *testing.T) {
	out := Run(Input{Observations: []capture.Observation{
		obs("api.mybank-online.com", 12, 3, 45, 30, capture.SourceDNS|capture.SourceTLS, capture.BaselineRecent),
		obs("img.mybank-online.com", 4, 5, 40, 10, capture.SourceDNS, capture.BaselineNone),
	}})
	c := find(t, out, "mybank-online.com")
	if c.Section != SectionSuggested || !c.Checked || c.Exact || len(c.Members) != 2 || c.Events != 16 {
		t.Fatalf("bank candidate %+v", c)
	}
}

func TestJunkAndAlreadyExempt(t *testing.T) {
	out := Run(Input{
		Observations: []capture.Observation{
			obs("printer.local", 1, 0, 0, 1, capture.SourceDNS, 0),
			obs("1.0.168.192.in-addr.arpa", 1, 0, 0, 1, capture.SourceDNS, 0),
			obs("thing.notarealtld", 1, 0, 0, 1, capture.SourceDNS, 0),
			obs("www.already-exempt.com", 3, 0, 30, 3, capture.SourceDNS, 0),
		},
		Rules: []names.Rule{{Domain: "already-exempt.com"}},
	})
	if out.Ignored != 3 || out.AlreadyExempt != 1 || len(out.Candidates) != 0 || out.Capacity != names.MaxRules-1 {
		t.Fatalf("output %+v", out)
	}
}

func TestHardBlocks(t *testing.T) {
	out := Run(Input{
		Observations: []capture.Observation{
			obs("dns.google", 2, 0, 30, 2, capture.SourceDNS, 0),
			obs("bucket1.oss-cn-hangzhou.aliyuncs.com", 2, 0, 30, 2, capture.SourceDNS, 0),
			obs("vpn.myserver.net", 2, 0, 30, 2, capture.SourceDNS, 0),
			obs("10.0.0.1.nip.io", 1, 0, 30, 1, capture.SourceDNS, 0),
		},
		ServerHosts: []string{"vpn.myserver.net"},
	})
	if c := find(t, out, "dns.google"); c.Hard == "" || c.Section != SectionBlocked {
		t.Fatalf("resolver %+v", c)
	}
	if c := find(t, out, "myserver.net"); c.Hard != "serverHost" {
		t.Fatalf("server %+v", c)
	}
	if c := find(t, out, "nip.io"); c.Hard == "" {
		t.Fatalf("wildcard-IP %+v", c)
	}
	bucket := find(t, out, "bucket1.oss-cn-hangzhou.aliyuncs.com")
	if !bucket.Exact || bucket.Hard != "" {
		t.Fatalf("tenant bucket %+v", bucket)
	}
}

func TestCarveOutMembersAreLeftOut(t *testing.T) {
	out := Run(Input{Observations: []capture.Observation{
		obs("www.google.com", 5, 0, 40, 20, capture.SourceDNS, 0),
		obs("dns.google.com", 3, 0, 40, 3, capture.SourceDNS, 0),
	}})
	c := find(t, out, "google.com")
	if c.CarvedOut != 1 || len(c.Members) != 1 || c.Members[0].Name != "www.google.com" {
		t.Fatalf("candidate %+v", c)
	}
}

func TestRiskFlags(t *testing.T) {
	out := Run(Input{Observations: []capture.Observation{
		obs("xk7qz9vbw2mtp4rj.com", 3, 0, 40, 10, capture.SourceDNS, 0),
		obs("api.doubleclick.net", 3, 0, 40, 10, capture.SourceDNS, 0),
		obs("home.duckdns.org", 3, 0, 40, 10, capture.SourceDNS, 0),
		obs("www.gooogle.com", 3, 0, 40, 10, capture.SourceDNS, 0),
		obs("www.xn--ggle-55da.com", 3, 0, 40, 10, capture.SourceDNS, 0), // "gооgle" with Cyrillic o
	}})
	want := map[string]string{
		"xk7qz9vbw2mtp4rj.com": "dga",
		"doubleclick.net":      "tracker",
		"home.duckdns.org":     "dynamic",
		"gooogle.com":          "typo",
		"xn--ggle-55da.com":    "lookalike",
	}
	for domain, code := range want {
		c := find(t, out, domain)
		found := false
		for _, flag := range c.Risks {
			if flag.Code == code {
				found = true
			}
		}
		if !found || c.Checked || c.Section != SectionOther {
			t.Errorf("%s: want %s flag, unchecked, other; got %+v", domain, code, c)
		}
	}
	if c := find(t, out, "gooogle.com"); c.Risks[len(c.Risks)-1].Detail != "google.com" {
		t.Errorf("typo target %+v", c.Risks)
	}
}

func TestCautionFlags(t *testing.T) {
	out := Run(Input{Observations: []capture.Observation{
		obs("burst.example-shop.com", 2, 30, 31, 2, capture.SourceDNS, 0),
		obs("poll.steady-service.com", 4, 0, 50, 4, capture.SourceDNS, capture.BaselineBackground),
		obs("gateway.icloud.com", 6, 0, 50, 6, capture.SourceDNS, 0),
		obs("api.httpdns-app.com", 6, 0, 50, 6, capture.SourceTLS, capture.BaselineNone),
	}})
	for domain, code := range map[string]string{
		"example-shop.com":   "oneOff",
		"steady-service.com": "background",
		"icloud.com":         "system",
		"httpdns-app.com":    "noEffect",
	} {
		c := find(t, out, domain)
		if !has(c.Cautions, code) || c.Checked {
			t.Errorf("%s: want caution %s and unchecked; got %+v", domain, code, c)
		}
	}
	if c := find(t, out, "icloud.com"); c.Section != SectionSystem {
		t.Errorf("system section %+v", c)
	}
}

func TestDeterministicUnderShuffle(t *testing.T) {
	base := []capture.Observation{
		obs("a.alpha-site.com", 5, 1, 50, 20, capture.SourceDNS, 0),
		obs("b.alpha-site.com", 2, 2, 50, 5, capture.SourceDNS, 0),
		obs("beta-site.org", 5, 1, 50, 20, capture.SourceDNS, 0),
		obs("gamma-site.net", 9, 0, 70, 40, capture.SourceDNS, 0),
		obs("xk7qz9vbw2mtp4rj.com", 3, 0, 40, 10, capture.SourceDNS, 0),
	}
	want, _ := json.Marshal(Run(Input{Observations: base}))
	r := rand.New(rand.NewPCG(1, 2))
	for range 20 {
		shuffled := append([]capture.Observation(nil), base...)
		r.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		got, _ := json.Marshal(Run(Input{Observations: shuffled}))
		if string(got) != string(want) {
			t.Fatalf("output depends on input order:\n%s\n%s", got, want)
		}
	}
	out := Run(Input{Observations: base})
	order := []string{}
	for _, c := range out.Candidates {
		order = append(order, c.Domain)
	}
	if !reflect.DeepEqual(order[:3], []string{"gamma-site.net", "alpha-site.com", "beta-site.org"}) {
		t.Fatalf("rank order %v", order)
	}
}

func TestPrecheckRespectsCapacity(t *testing.T) {
	var observations []capture.Observation
	for i := range 30 {
		observations = append(observations, obs("www.site"+string(rune('a'+i%26))+string(rune('a'+i/26))+"-shop.com", 5, 0, 40, 20, capture.SourceDNS, 0))
	}
	out := Run(Input{Observations: observations})
	checked := 0
	for _, c := range out.Candidates {
		if c.Checked {
			checked++
		}
	}
	if checked != maxPrechecked {
		t.Fatalf("pre-checked %d", checked)
	}
	var rules []names.Rule
	for i := range names.MaxRules - 2 {
		rules = append(rules, names.Rule{Domain: "rule" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676)) + ".com"})
	}
	out = Run(Input{Observations: observations, Rules: rules})
	checked = 0
	for _, c := range out.Candidates {
		if c.Checked {
			checked++
		}
	}
	if out.Capacity != 2 || checked != 2 {
		t.Fatalf("capacity %d, pre-checked %d", out.Capacity, checked)
	}
}

func TestModelLoads(t *testing.T) {
	l := load()
	if l.model == nil || len(l.wellKnown) < 4000 || !l.wellKnown["google.com"] {
		t.Fatalf("data not loaded: model %v, well-known %d", l.model != nil, len(l.wellKnown))
	}
	for _, label := range []string{"wikipedia", "cloudflare", "microsoft", "alipay", "taobao", "weixin"} {
		if flagged, _ := l.model.Flag(label); flagged {
			t.Errorf("benign label %q flagged as random", label)
		}
	}
}

// TestModelUnavailable: with no random-name model the cleaner and RuleRisks
// say so instead of silently scoring nothing.
func TestModelUnavailable(t *testing.T) {
	defer UseReference(nil)
	UseReference(&Reference{l: buildLists(nil, func(string) []string { return nil })})
	if out := Run(Input{}); !out.ModelUnavailable {
		t.Fatal("Run does not report the missing model")
	}
	if _, available := RuleRisks("example.com", false); available {
		t.Fatal("RuleRisks reports a model")
	}
	UseReference(nil)
	if out := Run(Input{}); out.ModelUnavailable {
		t.Fatal("the built-in model is reported missing")
	}
}
