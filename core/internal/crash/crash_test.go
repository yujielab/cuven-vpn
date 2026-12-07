package crash

import (
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestGuardReportsAndSanitizes(t *testing.T) {
	var got Report
	var wg sync.WaitGroup
	SetHandler(func(r Report) { got = r; wg.Done() })
	t.Cleanup(func() { SetHandler(nil) })
	wg.Add(1)
	Go("test.entry", func() { panic("dial 203.0.113.7:443 via [2001:db8::1]:443 at 0xc000123456") })
	wg.Wait()
	if got.Where != "test.entry" {
		t.Fatalf("where %q", got.Where)
	}
	for _, leak := range []string{"203.0.113.7", "2001:db8", "0xc000123456"} {
		if strings.Contains(got.String(), leak) {
			t.Errorf("report leaks %q: %s", leak, got)
		}
	}
	if !strings.Contains(got.Stack, "TestGuardReportsAndSanitizes") || strings.Contains(got.Stack, "runtime/debug") ||
		strings.Contains(got.Stack, "+0x") {
		t.Errorf("stack:\n%s", got.Stack)
	}
	if len(got.String()) > maxValue+maxStack+64 {
		t.Errorf("report %d bytes", len(got.String()))
	}
}

func TestGuardWithoutHandlerPanicsAgain(t *testing.T) {
	SetHandler(nil)
	defer func() {
		if r := recover(); r != "boom" {
			t.Fatalf("recovered %v, want the original panic", r)
		}
	}()
	func() {
		defer Guard("x")
		panic("boom")
	}()
}

// Batch 16 review: every address form netip parses, and host names, are masked in the value; a function name or a
// file:line in the stack is not a host name.
func TestSanitizeAddressesAndHosts(t *testing.T) {
	for _, in := range []string{
		"dial udp a:b:: failed", "route 2001:db8::/48 gone", "via [2001:db8::1]:443: timeout",
		"peer fe80::1%en0 down", "dial tcp 198.51.100.7:8443: refused", "net 10.0.0.0/8,",
		"lookup relay.example.com: no such host", "dial tcp relay.example.com:443 failed",
		"host=vpn.example.org;", "server \"cuven-interop.test\" refused", "addr=[::ffff:192.0.2.1]:53",
	} {
		out := sanitize(in, maxValue, true)
		for _, leak := range []string{"a:b::", "2001:db8", "fe80", "198.51.100.7", "10.0.0.0", "example", "cuven-interop", "192.0.2.1", "::ffff"} {
			if strings.Contains(out, leak) {
				t.Errorf("%q → %q leaks %q", in, out, leak)
			}
		}
	}
	kept := "github.com/yujielab/cuven-vpn/core/wg.(*https3Carrier).writeLoop wg/https3.go:508\ntesting.tRunner testing.go:2036"
	if got := sanitize(kept, maxStack, false); got != kept {
		t.Errorf("stack changed:\n%s", got)
	}
	if got := sanitize("index out of range [5] with length 3", maxValue, true); got != "index out of range [5] with length 3" {
		t.Errorf("plain message changed: %q", got)
	}
}

// Batch 16 review: a cut never splits a rune, so the report stays valid UTF-8 (gomobile would hand Swift nil).
func TestTruncateOnRuneBoundary(t *testing.T) {
	s := strings.Repeat("连", 100) // 3 bytes each
	for limit := range 20 {
		if got := truncate(s, limit); !utf8.ValidString(got) {
			t.Fatalf("limit %d: invalid UTF-8 %q", limit, got)
		}
	}
	if got := sanitize(strings.Repeat("异", 300), maxValue, true); !utf8.ValidString(got) || len(got) > maxValue+len("…") {
		t.Fatalf("value %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}
