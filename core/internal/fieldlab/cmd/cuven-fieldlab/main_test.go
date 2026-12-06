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
	for _, bad := range []string{"solomon:carrier=tcp", "solomon:bogus=1", "solomon:mtu=100", "nothing", "wireguard:cover=1", "hysteria-bbr:mtu=1"} {
		if _, err := rowFor(b, bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}
