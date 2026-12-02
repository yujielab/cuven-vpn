package main

import (
	"flag"
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
