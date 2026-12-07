//go:build fieldlab && advlab

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestRowTokens(t *testing.T) {
	got := rowTokens("solomon:mtu=1340,cover=2,wireguard,solomon-off,wireguard:mtu=1320")
	want := []string{"solomon:mtu=1340,cover=2", "wireguard", "solomon-off", "wireguard:mtu=1320"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

func TestRowFor(t *testing.T) {
	b := build{commit: "c", deps: map[string]string{}}
	r, err := rowFor(b, "solomon:mtu=1340,cover=2,ref=1")
	if err != nil || r.mtu != 1340 || !r.reference || !strings.Contains(r.mode, "cover 强, inner MTU 1340") ||
		!slices.Contains(r.clientArgs, "2") || !r.relay {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := rowFor(b, "wireguard:mtu=1320"); err != nil || r.mtu != 1320 || r.relay || r.mode != "userspace, MTU 1320" {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := rowFor(b, "solomon"); err != nil || !r.reference {
		t.Fatalf("plain key: %+v %v", r, err)
	}
	if r, err := rowFor(b, "solomon:clamp=1200"); err != nil || r.clamp != 1200 || r.mtu != 1280 ||
		!strings.HasSuffix(r.mode, ", inner TCP MTU 1200 (MSS clamp)") || !strings.Contains(r.config, "MSS clamp") {
		t.Fatalf("clamp: %+v %v", r, err)
	}
	if r, err := rowFor(b, "wireguard:mtu=1420,clamp=1300"); err != nil || r.clamp != 1300 {
		t.Fatalf("wireguard clamp: %+v %v", r, err)
	}
	for _, bad := range []string{"solomon:carrier=tcp", "solomon:bogus=1", "solomon:mtu=100", "solomon:mtu=1373", "solomon:mtu=1240",
		"solomon:clamp=1280", "nothing", "wireguard:cover=1", "hysteria-bbr:mtu=1"} {
		if _, err := rowFor(b, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func FuzzRowFor(f *testing.F) {
	f.Add("solomon:mtu=1340,cover=2,wireguard")
	f.Add("wireguard:mtu=1420,clamp=1300")
	b := build{commit: "c", deps: map[string]string{}}
	f.Fuzz(func(t *testing.T, list string) {
		for _, tok := range rowTokens(list) {
			r, err := rowFor(b, tok)
			if err == nil && r.clamp != 0 && r.clamp >= r.mtu {
				t.Fatalf("%q: clamp %d >= mtu %d", tok, r.clamp, r.mtu)
			}
		}
	})
}
