package solve

import (
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/shaping/channel"
)

// TestFloorCost reports the padding of the built-in channel with and
// without the W1 floor map on the lab prior, at limits from 1200 to 1452
// (the figure the floor's cost is reported from; nothing asserted but that
// the floor never pads less).
func TestFloorCost(t *testing.T) {
	prior := labUp()
	cdf := make([]float64, len(prior))
	var acc float64
	for i, a := range prior {
		acc += a.P
		cdf[i] = acc
	}
	f, _, err := channel.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	f.BetaBP = channel.MaxBetaBP // budget out of the way: the channel's own padding
	for _, limit := range []int{1200, 1232, 1280, 1300, 1350, 1400, 1452} {
		var cost [2]float64
		var unpadded float64
		for i, floor := range []bool{false, true} {
			p, err := channel.New(f)
			if err != nil {
				t.Fatal(err)
			}
			p.SetFloor(floor)
			r := rand.New(rand.NewPCG(1, 1))
			for range 200_000 {
				k, _ := slices.BinarySearch(cdf, r.Float64()*acc)
				tl := min(prior[min(k, len(prior)-1)].Size, limit)
				_, w := p.DrawAndChoose(cuventransport.ClientToServer, tl, limit)
				cost[i] += float64(w - tl)
				if i == 0 {
					unpadded += float64(tl)
				}
			}
		}
		t.Logf("limit %d: padding %.1f %% without the floor, %.1f %% with it", limit, 100*cost[0]/unpadded, 100*cost[1]/unpadded)
		if cost[1] < cost[0]*0.98 {
			t.Fatalf("limit %d: the floor pads less", limit)
		}
	}
}
