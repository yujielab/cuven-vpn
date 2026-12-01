package names

import (
	"reflect"
	"testing"
)

func TestNormalize(t *testing.T) {
	for _, tc := range []struct {
		in       string
		want     string
		wildcard bool
		code     Code
	}{
		{"Example.COM", "example.com", false, OK},
		{"  www.example.com.  ", "www.example.com", false, OK},
		{"https://Bank.Example:8443/login?x=1", "bank.example", false, OK},
		{"bank.example/path", "bank.example", false, OK},
		{"bank.example:443", "bank.example", false, OK},
		{"*.cdn.example.net", "cdn.example.net", true, OK},
		{"银行.中国", "xn--jn2a72x.xn--fiqs8s", false, OK},
		{"ＥＸＡＭＰＬＥ．ｃｏｍ", "example.com", false, OK},
		{"1.2.3.4", "", false, IPLiteral},
		{"[2001:db8::1]", "", false, IPLiteral},
		{"http://[2001:db8::1]:80/", "", false, IPLiteral},
		{"1.2.3", "", false, IPLiteral},
		{"host.0x7f", "", false, IPLiteral},
		{"localhost", "", false, Invalid},
		{"com", "com", false, PublicSuffix},
		{"", "", false, Invalid},
		{"bad_name.example.com", "", false, Invalid},
		{"-bad.example.com", "", false, Invalid},
		{"a..b.com", "", false, Invalid},
		{"a.b.c.d.e.f.g.h.i.j.k.com", "", false, TooDeep},
	} {
		got, wildcard, code := Normalize(tc.in)
		if got != tc.want || wildcard != tc.wildcard || code != tc.code {
			t.Errorf("Normalize(%q) = %q, %v, %s; want %q, %v, %s", tc.in, got, wildcard, code, tc.want, tc.wildcard, tc.code)
		}
	}
}

func TestCheck(t *testing.T) {
	servers := []string{"vpn.myserver.net"}
	for _, tc := range []struct {
		name  string
		exact bool
		code  Code
	}{
		{"bank.example.com", false, OK},
		{"example.com", false, OK},
		{"com", false, PublicSuffix},
		{"co.uk", false, PublicSuffix},
		{"github.io", false, PublicSuffix},
		{"someone.github.io", false, OK},
		{"pages.dev", false, PublicSuffix},
		{"printer.local", false, SpecialUse},
		{"router.home.arpa", true, SpecialUse},
		{"x.onion", false, SpecialUse},
		{"corp.internal", false, SpecialUse},
		{"thing.notarealtld", false, UnknownTLD},
		{"aliyuncs.com", false, MultiTenant},
		{"aliyuncs.com", true, MultiTenant},
		{"oss-cn-hangzhou.aliyuncs.com", false, MultiTenant},
		{"mybucket.oss-cn-hangzhou.aliyuncs.com", true, OK},
		{"oss-cn-hangzhou.aliyuncs.com", true, PathTenant},
		{"qcloud.la", false, MultiTenant},
		{"qcloud.la", true, OK},
		{"storage.googleapis.com", true, PathTenant},
		{"googleapis.com", false, PublicSuffix},
		{"fonts.googleapis.com", false, OK},
		{"nip.io", false, WildcardIP},
		{"10.0.0.1.nip.io", true, WildcardIP},
		{"dns.google", true, ResolverHost},
		{"doh.pub", false, ResolverHost},
		{"stun.l.google.com", true, STUNHost},
		{"icanhazip.com", false, IPEcho},
		{"google.com", false, OK},
		{"myserver.net", false, ServerHost},
		{"vpn.myserver.net", true, ServerHost},
		{"other.myserver.net", true, OK},
	} {
		if code := Check(tc.name, tc.exact, servers); code != tc.code {
			t.Errorf("Check(%q, exact=%v) = %s, want %s", tc.name, tc.exact, code, tc.code)
		}
	}
}

func TestCheckInputWildcardMeansSuffix(t *testing.T) {
	name, exact, code := CheckInput("*.bank.example.com", true, nil)
	if name != "bank.example.com" || exact || code != OK {
		t.Fatalf("CheckInput = %q, %v, %s", name, exact, code)
	}
}

func TestMain(t *testing.T) {
	for in, want := range map[string]string{
		"api.bank.example.com":                  "example.com",
		"www.bbc.co.uk":                         "bbc.co.uk",
		"user.github.io":                        "user.github.io",
		"mybucket.oss-cn-hangzhou.aliyuncs.com": "oss-cn-hangzhou.aliyuncs.com",
		"x.gitee.io":                            "x.gitee.io",
	} {
		if got := Main(in); got != want {
			t.Errorf("Main(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRuleSetMatch(t *testing.T) {
	set := NewRuleSet([]Rule{
		{Domain: "bank.example", Exact: false},
		{Domain: "only.example.net", Exact: true},
		{Domain: "google.com", Exact: false},
	})
	for name, want := range map[string]bool{
		"bank.example":         true,
		"api.bank.example":     true,
		"evilbank.example":     false,
		"only.example.net":     true,
		"sub.only.example.net": false,
		"example.net":          false,
		"www.google.com":       true,
		"dns.google.com":       false, // carve-out under a suffix rule
		"x.dns.google.com":     false,
		"":                     false,
	} {
		if got := set.Match(name); got != want {
			t.Errorf("Match(%q) = %v, want %v", name, got, want)
		}
	}
	var empty *RuleSet
	if empty.Match("bank.example") || empty.Len() != 0 {
		t.Fatal("nil set matched")
	}
}

func TestCanonicalAndMerge(t *testing.T) {
	got := Canonical([]Rule{
		{Domain: "api.bank.example", Exact: true},
		{Domain: "bank.example"},
		{Domain: "img.bank.example"},
		{Domain: "bank.example"},
		{Domain: "z.example", Exact: true},
		{Domain: "z.example"},
	})
	want := []Rule{{Domain: "bank.example"}, {Domain: "z.example"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Canonical = %+v, want %+v", got, want)
	}
	merged, added := Merge(want, []Rule{{Domain: "cdn.bank.example", Exact: true}, {Domain: "new.example"}})
	if added != 1 || len(merged) != 3 {
		t.Fatalf("Merge = %+v, %d", merged, added)
	}
}
