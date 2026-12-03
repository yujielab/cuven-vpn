package main

import (
	"bufio"
	"bytes"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestInstallerHopPrefix runs the installer's hop_prefix_routable (scripts/vps/cuven-install.sh) against
// parseHopPrefix. The relay does not start with a prefix it refuses, so the installer must never accept one: inside
// 2000::/3 the two agree exactly, outside it the installer refuses everything. When parseHopPrefix gains a range,
// this test fails until the installer has it too.
func TestInstallerHopPrefix(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	script, err := os.ReadFile("../../../scripts/vps/cuven-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?ms)^hop_prefix_routable\(\) \{\n.*?^\}\n`).Find(script)
	if fn == nil {
		t.Fatal("hop_prefix_routable not found in the installer")
	}
	var inputs []netip.Prefix
	four := func(a, b, c, d uint16) netip.Prefix {
		return netip.MustParsePrefix(fmt.Sprintf("%x:%x:%x:%x::/64", a, b, c, d))
	}
	// Both edges of every refused range, and random prefixes over the whole space and inside 2000::/3.
	for _, u := range unroutablePrefixes {
		first := u.Masked().Addr().As16()
		a, b := uint16(first[0])<<8|uint16(first[1]), uint16(first[2])<<8|uint16(first[3])
		for _, d := range []int{-1, 0, 1} {
			inputs = append(inputs, four(a, uint16(int(b)+d), 1, 2), four(uint16(int(a)+d), b, 1, 2))
		}
		if u.Bits() < 32 {
			span := uint16(1) << (32 - u.Bits())
			inputs = append(inputs, four(a, b+span-1, 1, 2), four(a, b+span, 1, 2))
		}
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		inputs = append(inputs, four(uint16(rng.Uint32()), uint16(rng.Uint32()), 1, 2))
		inputs = append(inputs, four(0x2000+uint16(rng.IntN(0x2000)), uint16(rng.Uint32()), 1, 2))
		inputs = append(inputs, four(0x2001, uint16(rng.IntN(0x1000)), 1, 2), four(0x3fff, uint16(rng.Uint32()), 1, 2))
	}
	var in strings.Builder
	for _, p := range inputs {
		in.WriteString(p.String() + "\n")
	}
	cmd := exec.Command(bash, "-c", string(fn)+`
while IFS= read -r p; do if hop_prefix_routable "$p"; then echo 1; else echo 0; fi; done`)
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	in2000 := netip.MustParsePrefix("2000::/3")
	answered := 0
	for i := 0; scanner.Scan(); i++ {
		answered++
		if i >= len(inputs) {
			t.Fatalf("bash answered more lines than inputs")
		}
		p := inputs[i]
		installer := scanner.Text() == "1"
		_, err := parseHopPrefix(p.String())
		relay := err == nil
		switch {
		case installer && !relay:
			t.Fatalf("%s: the installer accepts a prefix the relay refuses (the relay would not start)", p)
		case in2000.Contains(p.Addr()) && installer != relay:
			t.Errorf("%s: installer %v, relay %v", p, installer, relay)
		}
	}
	// A function that stops the shell early must not pass by answering fewer prefixes.
	if answered != len(inputs) {
		t.Fatalf("bash answered %d of %d prefixes", answered, len(inputs))
	}
}
