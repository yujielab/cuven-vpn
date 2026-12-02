package shield

import (
	"strings"
	"testing"

	"golang.org/x/net/idna"

	"github.com/yujielab/cuven-vpn/core/shield/skeleton"
)

// testBrands is a stand-in for DESIGN12 N4's brandowned.txt (the one brand source, tlab track).
const testBrands = `# label owners
paypal paypal.com paypal.cn
apple apple.com icloud.com
alipay alipay.com
icbc icbc.com.cn
google google.com google.cn
taobao taobao.com
`

// The synthetic spoof oracle (DESIGN13 §3.9): every one-letter confusable substitution of a brand label, as an IDN
// under another domain, is blocked; the brands' own domains, ASCII names and benign IDNs pass.
func TestLookalikeSpoofs(t *testing.T) {
	brands, err := ParseBrands([]byte(testBrands))
	if err != nil || brands.Len() != 6 {
		t.Fatal(brands, err)
	}
	// Letters' confusables: code points whose skeleton is one ASCII letter or digit.
	look := map[byte][]rune{}
	skeleton.Each(func(r rune, sk []byte) {
		if len(sk) == 1 && r >= 0x80 {
			look[sk[0]] = append(look[sk[0]], r)
		}
	})
	s, _ := testShield(t, Config{Brands: brands})
	spoofs, caught := 0, 0
	for _, line := range strings.Split(testBrands, "\n") {
		label, _, _ := strings.Cut(line, " ")
		if label == "" || label[0] == '#' {
			continue
		}
		for i := range len(label) {
			for _, r := range look[label[i]] {
				spoof := label[:i] + string(r) + label[i+1:]
				ascii, err := idna.Lookup.ToASCII(spoof + ".com")
				if err != nil || !strings.HasPrefix(ascii, "xn--") {
					continue // not a valid IDN (IDNA refuses most symbols): it never reaches a resolver
				}
				if back, err := idna.Lookup.ToUnicode(ascii); err != nil || back != spoof+".com" {
					continue // IDNA maps it to something else (capitals to lower case): that is what users see
				}
				spoofs++
				if d, _, c := s.Decide([]byte(ascii)); d == Blocked && c.Code() == "lookalike" {
					caught++
				} else if testing.Verbose() {
					t.Logf("missed %q (%s)", spoof, ascii)
				}
			}
		}
	}
	if spoofs < 100 || caught != spoofs {
		t.Fatalf("caught %d of %d synthetic spoofs", caught, spoofs)
	}
	t.Logf("caught %d of %d synthetic spoofs", caught, spoofs)

	for _, name := range []string{"paypal.com", "www.paypal.cn", "apple.com", "paypal-community.example", "xn--mnchen-3ya.de",
		"xn--fiqs8s.cn", "xn--bcher-kva.example", "xn--pple-43d.apple.com"} {
		if d, _, _ := s.Decide([]byte(name)); d != Passed {
			t.Errorf("%s: %v", name, d)
		}
	}
	// The look-alike passes while paused (not in 高安全模式), and nothing is checked when the list is off.
	s.Apply(Control{Rev: 1, Pause: 60})
	if d, _, _ := s.Decide([]byte("xn--pple-43d.com")); d != Allowed {
		t.Fatal("paused look-alike not allowed")
	}
	off, _ := testShield(t, Config{})
	if d, _, _ := off.Decide([]byte("xn--pple-43d.com")); d != Passed {
		t.Fatal("look-alike blocked with the feature off")
	}
}

func TestLookalikeAtTheGate(t *testing.T) {
	brands, _ := ParseBrands([]byte(testBrands))
	s, _ := testShield(t, Config{Brands: brands})
	seg := tcpPacket(device4, server4, 53100, 443, 1, 1, tcpACK, realHello(t, "login.xn--pple-43d.com", false))
	s.Outbound(seg)
	if seg[20+13]&tcpRST == 0 || s.Stats().Categories["lookalike"] != 1 {
		t.Fatal("look-alike hello passed")
	}
	if strings.Contains(s.RecentJSON(), "apple") || strings.Contains(s.StatsJSON(), "apple") {
		t.Fatal("the brand left the shield")
	}
}

func TestParseBrandsRefuses(t *testing.T) {
	for _, bad := range []string{"paypal", "Pay!pal paypal.com", "paypal not_a..domain"} {
		if _, err := ParseBrands([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func BenchmarkLookalike(b *testing.B) {
	brands, _ := ParseBrands([]byte(testBrands))
	s, _ := testShield(b, Config{Brands: brands})
	name := []byte("secure.xn--80ak6aa92e.com")
	b.ReportAllocs()
	for b.Loop() {
		s.Decide(name)
	}
}
