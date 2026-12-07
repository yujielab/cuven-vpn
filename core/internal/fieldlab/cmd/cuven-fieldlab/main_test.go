//go:build fieldlab && advlab

package main

import (
	"os"
	"path/filepath"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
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
	if r, err := rowFor(b, "solomon:split=1"); err != nil || !r.split || !strings.Contains(r.mode, "split envelopes on (relay -split-envelopes)") {
		t.Fatalf("split: %+v %v", r, err)
	}
	if r, err := rowFor(b, "solomon:split=0,ref=1"); err != nil || r.split || !strings.Contains(r.mode, "split envelopes off") {
		t.Fatalf("split off: %+v %v", r, err)
	}
	if r, err := rowFor(b, "solomon:fec=1"); err != nil || !r.fec || !slices.Contains(r.clientArgs, "-lossrepair") ||
		!strings.Contains(r.mode, "loss repair on") {
		t.Fatalf("fec: %+v %v", r, err)
	}
	if r, err := rowFor(b, "solomon:trm=1"); err != nil || !r.trm || !slices.Contains(r.clientArgs, "-trm") ||
		!strings.Contains(r.mode, "TCP termination on") {
		t.Fatalf("trm: %+v %v", r, err)
	}
	for _, bad := range []string{"wireguard:trm=1", "wireguard:fec=1", "solomon:fec=2", "wireguard:split=1", "solomon:split=2", "solomon:carrier=tcp", "solomon:bogus=1", "solomon:mtu=100", "solomon:mtu=1373", "solomon:mtu=1240",
		"solomon:clamp=1280", "nothing", "wireguard:cover=1", "hysteria-bbr:mtu=1", "solomon:mtu=1300,mtu=1340"} {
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

func TestOneReference(t *testing.T) {
	b := build{commit: "c", deps: map[string]string{}}
	var specs []rowSpec
	for _, tok := range rowTokens("solomon,solomon:mtu=1340,ref=1") {
		r, err := rowFor(b, tok)
		if err != nil {
			t.Fatal(err)
		}
		specs = append(specs, r)
	}
	if err := oneReference(specs); err == nil {
		t.Fatal("two reference rows accepted")
	}
	if err := oneReference(specs[1:]); err != nil {
		t.Fatal(err)
	}
}

func TestBlackHoleName(t *testing.T) {
	for in, want := range map[string]string{
		"cellular-like: 20 Mbit/s, path MTU 1400":                                              "cellular-like: 20 Mbit/s, path MTU 1400 (PMTU black hole both ways, no ICMP)",
		"clean: 20 Mbit/s, path MTU 1500":                                                      "clean: 20 Mbit/s, path MTU 1500",
		"1400 B path, fragmenting: path MTU 1400, oversize packets sent as two IPv4 fragments": "1400 B path, fragmenting: path MTU 1400, oversize packets sent as two IPv4 fragments",
		"cellular-like, PMTU black hole (no ICMP): path MTU 1400":                              "cellular-like, PMTU black hole (no ICMP): path MTU 1400",
	} {
		if got := blackHoleName(in); got != want {
			t.Fatalf("%q -> %q", in, got)
		}
	}
}

// TestUploadFallback: a missing in-band upload result is replaced by the
// server's out-of-band copy, marked as such; with neither it is "no data".
func TestUploadFallback(t *testing.T) {
	dir := t.TempDir()
	missing := fieldlab.Transfer{Failure: "no upload result: fieldlab: no upload result: i/o timeout"}
	if got := uploadFallback(missing, dir); !strings.HasPrefix(got.Failure, "no data: no upload result in band or out of band") || got.Bytes != 0 {
		t.Fatalf("neither: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, fieldlab.UploadResultFile), []byte(`{"bytes":1000,"seconds":10,"mbps":0.0008,"longestGapNs":2000000000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := uploadFallback(missing, dir)
	if got.Source != "out-of-band" || got.Bytes != 1000 || got.Failure != "" ||
		!strings.HasPrefix(fieldlab.Flag(got, 20, false), "stall") {
		t.Fatalf("out of band: %+v", got)
	}
	inBand := fieldlab.Transfer{Bytes: 5, Source: "in-band"}
	if got := uploadFallback(inBand, dir); got.Source != "in-band" || got.Bytes != 5 {
		t.Fatalf("in band replaced: %+v", got)
	}
}
