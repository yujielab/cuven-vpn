package pathclass

import (
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestLog2Q8(t *testing.T) {
	for _, v := range []uint64{0, 1, 2, 3, 7, 100, 1000, 1 << 20, math.MaxUint64 - 1} {
		want := math.Log2(float64(v)+1) * 256
		// The mantissa is interpolated linearly: at most 0.086 in log2 below the exact value.
		if got := float64(log2Q8(v)); got > want+1 || got < want-0.09*256 {
			t.Errorf("log2Q8(%d) = %v, want about %v", v, got, want)
		}
	}
}

func TestSketch(t *testing.T) {
	w := Window{Elapsed: 10 * time.Second, Sent: 1000, Lost: 20, Received: 4000, Missing: 80, Bytes: 5_000_000,
		SRTT: 60 * time.Millisecond, MinRTT: 40 * time.Millisecond}
	f := Sketch([]Window{w})
	if f[FUpLossPermille] != 20 || f[FDownLossPermille] != 19 || f[FQueueMs] != 20 || f[FQueueRatio] != 384 ||
		f[FWindowsSeen] != 1 || f[FRateFlat] != 0 || f[FLossWindows] != 1 {
		t.Fatalf("%v", f)
	}
	g := Sketch([]Window{w, w, w})
	if g[FRateFlat] != 1024 || g[FRateFlat2] != 1024 || g[FPrevDownLoss] != 19 || g[FLossWindows] != 3 || g[FWindowsSeen] != 3 {
		t.Fatalf("%v", g)
	}
	// Every feature stays in range on arbitrary counters.
	rng := rand.New(rand.NewPCG(3, 4))
	for range 100000 {
		var ws []Window
		for range 1 + rng.IntN(4) {
			ws = append(ws, Window{Elapsed: time.Duration(rng.Int64N(int64(time.Minute))), Sent: rng.Uint64(), Lost: rng.Uint64(),
				Received: rng.Uint64N(1 << 40), Missing: rng.Uint64N(1 << 40), Bytes: rng.Uint64(),
				SRTT: time.Duration(rng.Int64N(int64(time.Minute))), MinRTT: time.Duration(rng.Int64N(int64(time.Minute)))})
		}
		for i, v := range Sketch(ws) {
			if v < 0 || v > featureMax {
				t.Fatalf("feature %d = %d for %+v", i, v, ws)
			}
		}
	}
}
