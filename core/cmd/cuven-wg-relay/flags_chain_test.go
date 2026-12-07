package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestChainFlags(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "chain-key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pin := strings.Repeat("ab", 32)
	apply := func(https bool, args ...string) (cuventransport.Negotiation, error) {
		t.Helper()
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		return opts.extensions.apply(https)
	}
	n, err := apply(true, "-https3", "-chain-to", "192.0.2.7:443", "-chain-pin", pin, "-chain-key-file", keyFile)
	// cw and spl are offered by default (flags_open.go, flags_split.go); this checks chain's own position.
	if err != nil || n.Offer&^cuventransport.NegSetOf(cuventransport.NegCW, cuventransport.NegSpl) != cuventransport.NegSetOf(cuventransport.NegCH) || n.Upstream == nil {
		t.Fatalf("offer %v, upstream %v, %v", n.Offer, n.Upstream != nil, err)
	}
	if e := n.Extras(cuventransport.NegSetOf(cuventransport.NegCH)); e.Hops != 2 {
		t.Fatalf("extras %+v", e)
	}
	// Rotations are served by the relay that holds the WireGuard peers, not by a chain relay.
	if _, err := apply(true, "-https3", "-chain-to", "192.0.2.7:443", "-chain-pin", pin, "-chain-key-file", keyFile,
		"-pq-psk-rotation"); err == nil || !strings.Contains(err.Error(), "next relay") {
		t.Fatalf("chain with rotation: %v", err)
	}
	if n, err := apply(true, "-https3"); err != nil || n.Upstream != nil {
		t.Fatalf("default: %v", err)
	}
	for _, args := range [][]string{
		{"-chain-to", "192.0.2.7:443", "-chain-pin", pin, "-chain-key-file", keyFile},
		{"-https3", "-chain-to", "vpn.example:443", "-chain-pin", pin, "-chain-key-file", keyFile},
		{"-https3", "-chain-to", "192.0.2.7:443", "-chain-pin", "abcd", "-chain-key-file", keyFile},
		{"-https3", "-chain-to", "192.0.2.7:443", "-chain-pin", pin, "-chain-key-file", keyFile + ".missing"},
		{"-https3", "-chain-pin", pin},
	} {
		https := args[0] == "-https3"
		if _, err := apply(https, args...); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
	// Relay B's allowance for its upstream relays.
	fromFile := filepath.Join(t.TempDir(), "from")
	if err := os.WriteFile(fromFile, []byte("# A\n"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 32))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err = apply(true, "-https3", "-chain-from-key", fromFile, "-chain-from", "192.0.2.9")
	if err != nil || len(n.ChainFrom.Keys) != 1 || len(n.ChainFrom.Addrs) != 1 || n.Offer&^cuventransport.NegSetOf(cuventransport.NegCW, cuventransport.NegSpl) != 0 {
		t.Fatalf("allowance %+v, %v", n.ChainFrom, err)
	}
	for _, args := range [][]string{
		{"-https3", "-chain-from", "192.0.2.9"},
		{"-chain-from-key", fromFile},
		{"-https3", "-chain-from-key", fromFile, "-chain-from", "relay.example"},
		{"-https3", "-chain-from-key", keyFile + ".missing"},
	} {
		if _, err := apply(args[0] == "-https3", args...); err == nil {
			t.Fatalf("%v accepted", args)
		}
	}
}
