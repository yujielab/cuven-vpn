package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/net/publicsuffix"
)

var brandPattern = regexp.MustCompile(`^[a-z0-9]{4,32}$`)

// brandowned.txt: well-formed rows, unique brands, known categories, owners that are registrable domains (not public
// suffixes or hosts below one), at most 1,024 rows.
func TestBrandOwned(t *testing.T) {
	data, err := os.ReadFile("../../exempt/clean/data/brandowned.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	rows := 0
	for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		rows++
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			t.Errorf("line %d: %d fields", i+1, len(fields))
			continue
		}
		brand, category, owners := fields[0], fields[1], strings.Fields(fields[2])
		if !brandPattern.MatchString(brand) || seen[brand] {
			t.Errorf("line %d: brand %q invalid or repeated", i+1, brand)
		}
		seen[brand] = true
		switch category {
		case "bank", "pay", "gov", "service":
		default:
			t.Errorf("line %d: category %q", i+1, category)
		}
		if len(owners) == 0 {
			t.Errorf("line %d: no owner", i+1)
		}
		for _, owner := range owners {
			if registrable, err := publicsuffix.EffectiveTLDPlusOne(owner); err != nil || registrable != owner {
				t.Errorf("line %d: owner %q is not a registrable domain (%q, %v)", i+1, owner, registrable, err)
			}
		}
	}
	if rows < 50 || rows > 1024 {
		t.Fatalf("%d rows", rows)
	}
}

func dataLines(t *testing.T, file string) []string {
	t.Helper()
	data, err := os.ReadFile("../../exempt/clean/data/" + file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

var tokenPattern = regexp.MustCompile(`^[a-z0-9]{4,24}$`)

// trackertokens.txt and trackerhosts.txt: well-formed, sorted, unique; a tracker host lies under a registrable
// domain that trackers.txt does not already cover (else the row is redundant) and is never a brand's sign-in host.
func TestTrackerTokensAndHosts(t *testing.T) {
	tokens := dataLines(t, "trackertokens.txt")
	if len(tokens) < 30 || len(tokens) > 64 {
		t.Fatalf("%d tokens", len(tokens))
	}
	for i, token := range tokens {
		if !tokenPattern.MatchString(token) || (i > 0 && tokens[i-1] >= token) {
			t.Errorf("token %q: invalid or out of order", token)
		}
	}
	trackers := map[string]bool{}
	for _, d := range dataLines(t, "trackers.txt") {
		trackers[d] = true
	}
	hosts := dataLines(t, "trackerhosts.txt")
	for i, host := range hosts {
		registrable, err := publicsuffix.EffectiveTLDPlusOne(host)
		switch {
		case err != nil || registrable == host:
			t.Errorf("%q: not a host below a registrable domain", host)
		case trackers[registrable]:
			t.Errorf("%q: trackers.txt already lists %s", host, registrable)
		case i > 0 && hosts[i-1] >= host:
			t.Errorf("%q: out of order", host)
		}
		for _, signIn := range []string{"graph.facebook.com", "accounts.google.com", "open.weixin.qq.com", "login."} {
			if strings.HasPrefix(host, signIn) || host == signIn {
				t.Errorf("%q: a sign-in host", host)
			}
		}
	}
}
