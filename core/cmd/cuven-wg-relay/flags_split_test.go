package main

import (
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// -split-envelopes is on by default with -https3, and -split-envelopes=false turns it off.
func TestSplitEnvelopesFlag(t *testing.T) {
	for _, c := range []struct {
		args  []string
		https bool
		want  bool
	}{
		{[]string{"-https3"}, true, true},
		{[]string{"-https3", "-split-envelopes=false"}, true, false},
		{nil, false, false},
	} {
		opts, err := parseFlags(c.args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		n, err := opts.extensions.apply(c.https)
		if err != nil || n.Offer.Has(cuventransport.NegSpl) != c.want {
			t.Errorf("%v: offer %v, %v; want spl %v", c.args, n.Offer, err, c.want)
		}
	}
}
