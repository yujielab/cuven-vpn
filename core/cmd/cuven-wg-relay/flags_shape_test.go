package main

import (
	"flag"
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

func TestShapeFlags(t *testing.T) {
	defer cuventransport.SetRelayShaper(nil, 0)
	var o shapeOptions
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	o.register(fs)
	if err := fs.Parse(nil); err != nil || o.install() != nil || cuventransport.RelayShapeAvailable() {
		t.Fatal("shaping on by default")
	}
	if err := fs.Parse([]string{"-shape", "-shape-max-mbps", "50"}); err != nil {
		t.Fatal(err)
	}
	if err := o.install(); err != nil || !cuventransport.RelayShapeAvailable() {
		t.Fatalf("-shape not installed: %v", err)
	}
	o.maxMbps = -1
	if o.install() == nil {
		t.Fatal("negative cap accepted")
	}
}

// TestRelaySessionsKeepTheFloor: a relay session never sends a downstream
// envelope below its bucket floor.
func TestRelaySessionsKeepTheFloor(t *testing.T) {
	f, _, err := channel.BuiltinDown()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := channel.Compile(f)
	if err != nil {
		t.Fatal(err)
	}
	p := relayTables{tb}.NewSession()
	for minWire := 1361; minWire < 1402; minWire++ {
		if w := p.TargetSize(cuventransport.ServerToClient, cuventransport.Data, minWire, 1402); w != 1402 {
			t.Fatalf("minWire %d under limit 1402 sent %d, not the floor's 1402", minWire, w)
		}
	}
}
