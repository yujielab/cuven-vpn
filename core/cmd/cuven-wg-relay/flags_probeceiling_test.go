package main

import (
	"io"
	"testing"
	"time"
)

// TestProbeCeilingFlag: -quic-probe-ceiling is off by default, takes 50-5000 ms and refuses other values;
// -cover-pause-silent is off by default.
func TestProbeCeilingFlag(t *testing.T) {
	t.Cleanup(func() {
		relayProbeCeiling, relayCoverPauseSilent, relayProbeSplit, relayProbeHeard = 0, false, false, false
	})
	apply := func(args ...string) error {
		t.Helper()
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		_, err = opts.extensions.apply(true)
		return err
	}
	if err := apply("-https3"); err != nil || relayProbeCeiling != 0 {
		t.Fatalf("default: %v, %v", relayProbeCeiling, err)
	}
	if !relayCoverPauseSilent {
		t.Fatal("-cover-pause-silent off by default (it is built in)")
	}
	if err := apply("-https3", "-cover-pause-silent=false"); err != nil || relayCoverPauseSilent {
		t.Fatalf("-cover-pause-silent=false: %v, %v", relayCoverPauseSilent, err)
	}
	if relayProbeSplit {
		t.Fatal("-quic-probe-split on by default")
	}
	if !relayProbeHeard { // R20: the reactive probe is built in
		t.Fatal("-quic-probe-heard off by default (it is built in)")
	}
	if err := apply("-https3", "-quic-probe-heard=false"); err != nil || relayProbeHeard {
		t.Fatalf("-quic-probe-heard=false: %v, %v", relayProbeHeard, err)
	}
	if err := apply("-https3", "-quic-probe-split"); err != nil || !relayProbeSplit {
		t.Fatalf("-quic-probe-split: %v, %v", relayProbeSplit, err)
	}
	if err := apply("-https3", "-quic-probe-ceiling=200"); err != nil || relayProbeCeiling != 200*time.Millisecond {
		t.Fatalf("200: %v, %v", relayProbeCeiling, err)
	}
	for _, bad := range []string{"10", "6000", "-1"} {
		if err := apply("-https3", "-quic-probe-ceiling="+bad); err == nil {
			t.Fatalf("%s ms was accepted", bad)
		}
	}
}
