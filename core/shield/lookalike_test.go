package shield

import (
	"strings"
	"testing"

	"golang.org/x/net/idna"
)

// testBrands is a stand-in for DESIGN12 N4's brand list (tlab track): fictional brands under reserved names only.
const testBrands = `# label owners
zvorkel zvorkel.example zvorkel.test
qantrix qantrix.example
`

// ace converts a fixed Unicode name to its ASCII form.
func ace(t testing.TB, name string) string {
	t.Helper()
	a, err := idna.Lookup.ToASCII(name)
	if err != nil {
		t.Fatalf("%q: %v", name, err)
	}
	return a
}

// Fixed end-to-end cases (DESIGN13 §3.9) on the fictional brands: a label whose skeleton is a brand's, on a name the
// brand does not own, is blocked; the brands' own names, other IDNs and ASCII names pass.
func TestLookalike(t *testing.T) {
	brands, err := ParseBrands([]byte(testBrands))
	if err != nil || brands.Len() != 2 {
		t.Fatal(brands, err)
	}
	s, _ := testShield(t, Config{Brands: brands})
	for _, name := range []string{
		"zvоrkel.invalid",         // U+043E
		"login.qαntrix.test",      // U+03B1
		"zvоrkel.qantrix.example", // another brand's domain does not own it
	} {
		if d, _, c := s.Decide([]byte(ace(t, name))); d != Blocked || c.Code() != "lookalike" {
			t.Errorf("%s: %v %s", name, d, c.Code())
		}
	}
	for _, name := range []string{
		"zvorkel.example", "www.zvorkel.test", "zvоrkel.zvorkel.example", "zvörkel.invalid", "zvorkel-shop.invalid",
		"bücher.example", "例子.test",
	} {
		if d, _, _ := s.Decide([]byte(ace(t, name))); d != Passed {
			t.Errorf("%s: %v", name, d)
		}
	}
	// The look-alike passes while paused (not in 高安全模式), and nothing is checked when the list is off.
	spoof := []byte(ace(t, "zvоrkel.invalid"))
	s.Apply(Control{Rev: 1, Pause: 60})
	if d, _, _ := s.Decide(spoof); d != Allowed {
		t.Fatal("paused look-alike not allowed")
	}
	off, _ := testShield(t, Config{})
	if d, _, _ := off.Decide(spoof); d != Passed {
		t.Fatal("look-alike blocked with the feature off")
	}
}

func TestLookalikeAtTheGate(t *testing.T) {
	brands, _ := ParseBrands([]byte(testBrands))
	s, _ := testShield(t, Config{Brands: brands})
	seg := tcpPacket(device4, server4, 53100, 443, 1, 1, tcpACK, realHello(t, ace(t, "login.qαntrix.test"), false))
	s.Outbound(seg)
	if seg[20+13]&tcpRST == 0 || s.Stats().Categories["lookalike"] != 1 {
		t.Fatal("look-alike hello passed")
	}
	if strings.Contains(s.RecentJSON(), "qantrix") || strings.Contains(s.StatsJSON(), "qantrix") {
		t.Fatal("the brand left the shield")
	}
}

func TestParseBrandsRefuses(t *testing.T) {
	for _, bad := range []string{"zvorkel", "Zv!orkel zvorkel.example", "zvorkel not_a..domain"} {
		if _, err := ParseBrands([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func BenchmarkLookalike(b *testing.B) {
	brands, _ := ParseBrands([]byte(testBrands))
	s, _ := testShield(b, Config{Brands: brands})
	name := []byte(ace(b, "secure.zvоrkel.invalid")) // fictional brand, U+043E
	b.ReportAllocs()
	for b.Loop() {
		s.Decide(name)
	}
}
