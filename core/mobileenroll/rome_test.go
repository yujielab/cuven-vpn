package mobileenroll

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"github.com/yujielab/cuven-vpn/core/rome"
)

func TestRomeLink(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("..", "cuvenpayload", "testdata", "enroll-golden.txt"))
	if err != nil {
		t.Fatal(err)
	}
	code := strings.TrimSuffix(string(golden), "\n")
	if link, err := RomeLink(code); err != nil || link != "" {
		t.Fatalf("Solomon-only code: %q, %v", link, err)
	}
	p, err := cuvenpayload.DecodeEnroll(code)
	if err != nil {
		t.Fatal(err)
	}
	l := rome.Link{Name: "home", Hosts: []netip.Addr{netip.MustParseAddr("203.0.113.10")}, Port: 443, SNI: "relay.example.com"}
	l.Seed[0] = 1
	if p.RomeLink, err = l.Encode(); err != nil {
		t.Fatal(err)
	}
	both, err := cuvenpayload.EncodeEnroll(p)
	if err != nil {
		t.Fatal(err)
	}
	if link, err := RomeLink(both); err != nil || link != p.RomeLink {
		t.Fatalf("2-in-1 code: %v", err)
	}
	for _, bad := range []string{"", both + " ", both[:len(both)-2], p.RomeLink} {
		if link, err := RomeLink(bad); err == nil || link != "" || strings.Contains(err.Error(), "eyJ") {
			t.Fatalf("accepted or leaked: %q %v", link, err)
		}
	}
}
