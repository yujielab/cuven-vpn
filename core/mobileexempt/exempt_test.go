package mobileexempt

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		input string
		exact bool
		want  string
	}{
		{"https://Bank.Example.com/login", false, `{"domain":"bank.example.com","exact":false,"code":"ok"}`},
		{"*.cdn.example.net", true, `{"domain":"cdn.example.net","exact":false,"code":"ok"}`},
		{"com", false, `{"domain":"","exact":false,"code":"publicSuffix"}`},
		{"1.2.3.4", false, `{"domain":"","exact":false,"code":"ipLiteral"}`},
		{"vpn.myserver.net", true, `{"domain":"vpn.myserver.net","exact":true,"code":"serverHost"}`},
	} {
		if got := Check(tc.input, tc.exact, `["vpn.myserver.net"]`); got != tc.want {
			t.Errorf("Check(%q) = %s, want %s", tc.input, got, tc.want)
		}
	}
}

func TestCanonical(t *testing.T) {
	got := Canonical(`[{"domain":"API.bank-example.com","exact":true},{"domain":"bank-example.com","exact":false},{"domain":"com","exact":false},{"domain":"x.example.org","exact":true}]`, `[]`)
	want := `[{"domain":"bank-example.com","exact":false},{"domain":"x.example.org","exact":true}]`
	if got != want {
		t.Fatalf("Canonical = %s, want %s", got, want)
	}
	if Canonical(`not json`, `[]`) != "[]" {
		t.Fatal("malformed input not rejected")
	}
}

func TestMain(t *testing.T) {
	if got := Main("api.bank.example.com"); got != "example.com" {
		t.Fatalf("Main = %q", got)
	}
}

func TestClean(t *testing.T) {
	out := Clean(`{"obs":[{"n":"api.mybank-online.com","c":5,"f":1,"l":40,"a":20,"s":1,"q":1,"b":0,"x":0}],"rules":[],"serverHosts":[]}`)
	if !strings.Contains(out, `"domain":"mybank-online.com"`) || !strings.Contains(out, `"checked":true`) {
		t.Fatalf("Clean = %s", out)
	}
	if got := Clean(`not json`); !strings.Contains(got, `"candidates":[]`) {
		t.Fatalf("malformed input: %s", got)
	}
}

func TestRisk(t *testing.T) {
	for _, tc := range []struct {
		input string
		exact bool
		want  string
	}{
		{"adjust.com", false, `{"flags":[{"code":"tracker"}]}`},
		{"*.home.3322.org", true, `{"flags":[{"code":"dynamic"}]}`},
		{"example.com", false, `{"flags":[]}`},
		{"com", false, `{"flags":[]}`},
		{"not a name", false, `{"flags":[]}`},
	} {
		if got := Risk(tc.input, tc.exact); got != tc.want {
			t.Errorf("Risk(%q) = %s, want %s", tc.input, got, tc.want)
		}
	}
	if got := Risk("xk7qz9vbw2mtp4rj.com", false); !strings.Contains(got, `"code":"dga"`) {
		t.Errorf("random-looking label not flagged: %s", got)
	}
}
