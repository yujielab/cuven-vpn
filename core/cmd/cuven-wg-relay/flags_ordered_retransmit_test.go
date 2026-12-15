package main

import (
	"io"
	"testing"

	"github.com/quic-go/quic-go"
)

// TestOrderedRetransmitFlag (R21): -ordered-retransmit is on by default (built in) and =false turns it off.
func TestOrderedRetransmitFlag(t *testing.T) {
	was := quic.OrderedStreamRetransmission()
	t.Cleanup(func() { quic.SetOrderedStreamRetransmission(was) })
	apply := func(args ...string) {
		t.Helper()
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := opts.extensions.apply(true); err != nil {
			t.Fatal(err)
		}
	}
	quic.SetOrderedStreamRetransmission(false)
	apply("-https3")
	if !quic.OrderedStreamRetransmission() {
		t.Fatal("-ordered-retransmit is off by default (it is built in)")
	}
	apply("-https3", "-ordered-retransmit=false")
	if quic.OrderedStreamRetransmission() {
		t.Fatal("-ordered-retransmit=false left it on")
	}
}
