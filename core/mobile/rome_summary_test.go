package mobile

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestRomeLinkSummary: the summary has exactly the documented fields, and none of the link's secrets, key ID,
// pin value or addresses.
func TestRomeLinkSummary(t *testing.T) {
	l := rome.Link{Name: "home", Hosts: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		Port: 443, SNI: "cdn.example.com", Pin: bytes.Repeat([]byte{0xab}, 32), Carriers: rome.CarrierTCP}
	for i := range l.Seed {
		l.Seed[i] = byte(0x40 + i)
	}
	l.KeyID[0] = 0xcd
	text, err := l.Encode()
	if err != nil {
		t.Fatal(err)
	}
	out, err := RomeLinkSummary(text)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"name": "home", "hosts": 2.0, "port": 443.0, "sni": "cdn.example.com", "pinned": true,
		"carriers": "t"}
	if len(got) != len(want) {
		t.Fatalf("summary %s", out)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("summary %s: %s = %v, want %v", out, k, got[k], v)
		}
	}
	for _, secret := range []string{base64.RawURLEncoding.EncodeToString(l.Seed[:]), hex.EncodeToString(l.Seed[:]),
		hex.EncodeToString(l.KeyID[:]), base64.RawURLEncoding.EncodeToString(l.KeyID[:]), hex.EncodeToString(l.Pin),
		base64.RawURLEncoding.EncodeToString(l.Pin), "192.0.2.1", "2001:db8::1"} {
		if strings.Contains(strings.ToLower(out), strings.ToLower(secret)) {
			t.Fatalf("summary %s holds %q", out, secret)
		}
	}

	l.Carriers, l.SNI = 0, "" // a pin without SNI
	if text, err = l.Encode(); err != nil {
		t.Fatal(err)
	}
	out, err = RomeLinkSummary(text)
	if err != nil || !strings.Contains(out, `"carriers":"qt"`) || !strings.Contains(out, `"sni":""`) ||
		!strings.Contains(out, `"pinned":true`) {
		t.Fatalf("summary %s, %v", out, err)
	}
	// Errors are one fixed message: ParseLink's can quote a key name from the link.
	unknownKey := rome.LinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"secret-looking-key":1}`))
	for _, bad := range []string{"", "ROME1:", "ROME1:!!!", "hy2://x", text + "x", unknownKey} {
		if _, err := RomeLinkSummary(bad); err == nil || err.Error() != "not a valid ROME1: link" {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}
