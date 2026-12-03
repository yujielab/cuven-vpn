package solve

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// TestFloorCost computes exactly, at every limit from 1200 to 1452, the
// padding the built-in channel adds on the lab prior with and without the W1
// floor map (budget set aside), and logs the worst increase; the floor never
// pads less.
func TestFloorCost(t *testing.T) {
	prior, err := labUp().Normalize(1452)
	if err != nil {
		t.Fatal(err)
	}
	f, _, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	worst, worstLimit := 0.0, 0
	for limit := 1200; limit <= 1452; limit++ {
		var c Channel
		for _, tb := range f.Tables {
			if tb.Limit <= limit {
				c = FromTable(tb)
			}
		}
		mean := func(d int) float64 { // expected output of the table for draw d
			if c.Rows == nil || d > c.Limit {
				return float64(d)
			}
			var m float64
			for _, a := range c.row(d) {
				m += a.P * float64(a.Size)
			}
			return m
		}
		var padNo, padFloor, unpadded float64
		for _, a := range prior {
			tl := min(a.Size, limit)
			unpadded += a.P * float64(tl)
			for _, d := range Draw(tl, limit) {
				padNo += a.P * d.P * (mean(d.Size) - float64(tl))
				padFloor += a.P * d.P * (mean(channel.FloorDraw(d.Size, limit)) - float64(tl))
			}
		}
		added := (padFloor - padNo) / unpadded
		if added < -1e-12 {
			t.Fatalf("limit %d: the floor pads less", limit)
		}
		if added > worst {
			worst, worstLimit = added, limit
		}
	}
	t.Logf("the floor adds at most %.3f point of padding on the lab prior, at limit %d", 100*worst, worstLimit)
}
