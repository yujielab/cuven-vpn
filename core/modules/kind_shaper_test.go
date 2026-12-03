package modules

import (
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping"
)

// TestShaperOverheadCaseReportsTheFloor checks that the overhead case, which judges the bare network, also shows
// what the tunnel pads: its upstream envelopes with the interim floor, replayed here independently. The bare figure
// alone understated the cost (17.9 % against about 26 % on the built-in case's trace).
func TestShaperOverheadCaseReportsTheFloor(t *testing.T) {
	m, err := shaping.DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	const seed, envelopes, limit = 4, 4000, 0.5
	got := runShaper(m, Case{Name: "overhead", Expect: expectOverhead,
		Trace: &TraceCase{Seed: seed, Envelopes: envelopes, Limit: limit}})
	if !got.Pass {
		t.Fatalf("the built-in model fails its overhead case: %s", got.Output)
	}

	trace := syntheticTrace(seed, envelopes)
	run, err := simulate(m, trace, seed)
	if err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	copy(key[8:], "cuven-modules-shaper-floored")
	sim, err := shaping.NewSimulator(m, key)
	if err != nil {
		t.Fatal(err)
	}
	var floorPad, floorBase, barePad, bareBase int
	for i, e := range trace {
		if e.direction != cuventransport.ClientToServer {
			continue
		}
		size, _ := sim.FlooredSize(e.direction, e.minWire, e.maxWire)
		if e.maxWire > e.minWire && size < shaping.BucketFloor(e.minWire, min(e.maxWire, cuventransport.MaxDatagramSize)) {
			t.Fatalf("envelope %d: floored size %d below its floor", i, size)
		}
		floorPad += size - e.minWire
		floorBase += e.minWire
		barePad += run.sizes[i] - e.minWire
		bareBase += e.minWire
	}
	bare := float64(run.pad) / float64(run.base)
	floored := float64(floorPad) / float64(floorBase)
	if bareUp := float64(barePad) / float64(bareBase); floored <= bareUp {
		t.Errorf("upstream padding with the floor %.3f, bare network %.3f: the floor should cost more", floored, bareUp)
	}
	want := fmt.Sprintf("网络本身额外流量 %.1f%%，上限 50%%；隧道只整形上行，加上填充下限后上行额外流量 %.1f%%",
		bare*100, floored*100)
	if got.Output != want {
		t.Errorf("output %q, want %q", got.Output, want)
	}
	t.Logf("%s", got.Output)
}
