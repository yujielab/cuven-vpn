//go:build advlab

package classify

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

// Coalesce moves the initiation's datagram and what follows one RTT earlier and leaves the rest.
func TestCoalesce(t *testing.T) {
	ms := time.Millisecond
	in := &trace.Trace{Meta: trace.Meta{Name: "solomon-h3/0001", Label: "solomon-h3", Source: trace.SourceInProcess},
		Records: []trace.Record{
			{T: 0, Dir: trace.Up, Size: 1280}, {T: 20 * ms, Dir: trace.Down, Size: 1280},
			{T: 43 * ms, Dir: trace.Up, Size: 345}, // the request flight
			{T: 64 * ms, Dir: trace.Down, Size: 325},
			{T: 85 * ms, Dir: trace.Up, Size: 56},
			{T: 86 * ms, Dir: trace.Up, Size: 282}, // the initiation
			{T: 107 * ms, Dir: trace.Down, Size: 222},
		}}
	out, err := Coalesce(in, 87*ms, 40*ms, 3*ms, "solomon-h3-cw")
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{0, 20 * ms, 43 * ms, 46 * ms, 64 * ms, 67 * ms, 85 * ms}
	sizes := []int{1280, 1280, 345, 282, 325, 222, 56}
	for i, r := range out.Records {
		if r.T != want[i] || r.Size != sizes[i] {
			t.Fatalf("record %d: %v %d, want %v %d", i, r.T, r.Size, want[i], sizes[i])
		}
	}
	if out.Meta.Label != "solomon-h3-cw" || out.Meta.Name != "solomon-h3-cw/0001" || out.Validate() != nil {
		t.Fatalf("meta %+v", out.Meta)
	}
	if _, err := Coalesce(in, 300*ms, 40*ms, 3*ms, "x"); err == nil {
		t.Fatal("an initiation with no datagram near it was accepted")
	}
}
