package main

import (
	"io"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The installer runs -https3 and inherits the built-in offer. Only rc is a
// product default. Ordered repair (ord) still needs an explicit lab flag.
func TestReliableCarriageFlag(t *testing.T) {
	t.Cleanup(func() { cuventransport.SetReliableCarriageAll(false) })
	rc := cuventransport.NegSetOf(cuventransport.NegRC)
	both := rc.With(cuventransport.NegOrd)
	for _, tc := range []struct {
		mode    string
		https   bool
		want    cuventransport.NegSet
		wantErr bool
	}{
		{"", true, rc, false},
		{"", false, 0, false},
		{"off", true, 0, false},
		{"on", true, both, false},
		{"on", false, 0, true},
		{"all", false, 0, true},
		{"unknown", true, 0, true},
		{"all", true, both, false},
	} {
		var args []string
		if tc.https {
			args = append(args, "-https3")
		}
		if tc.mode != "" {
			args = append(args, "-reliable-carriage="+tc.mode)
		}
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		n, err := opts.extensions.apply(tc.https)
		if got := n.Offer & both; (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("%v: got %v, %v; want %v, error %v", args, got, err, tc.want, tc.wantErr)
		}
	}
}
