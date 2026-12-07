package train

import (
	"math"
	"slices"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestWithCover(t *testing.T) {
	work := SyntheticWireGuardWorkload(1, 20_000)
	if off := WithCover(work, cover.Off, 1); !slices.Equal(off, work) {
		t.Fatal("cover off changed the workload")
	}
	var last int
	for _, level := range []cover.Level{cover.Balanced, cover.Strong} {
		a, b := WithCover(work, level, 1), WithCover(work, level, 1)
		if !slices.Equal(a, b) {
			t.Fatalf("level %d: not deterministic", level)
		}
		var covers, data int
		for i, p := range a {
			if i > 0 && p.Time < a[i-1].Time {
				t.Fatal("not sorted")
			}
			switch p.Kind {
			case cuventransport.Cover:
				covers++
				if p.Size < 1 || p.Size > cuventransport.MaxPayloadSize {
					t.Fatalf("cover dataLen %d", p.Size)
				}
			case cuventransport.Data:
				data++
			}
		}
		if data != countKind(work, cuventransport.Data) {
			t.Fatalf("level %d: data entries changed", level)
		}
		if covers <= last {
			t.Fatalf("level %d adds %d cover entries, not more than the level below (%d)", level, covers, last)
		}
		last = covers
	}
}

func countKind(tr Trace, k cuventransport.Kind) int {
	n := 0
	for _, p := range tr {
		if p.Kind == k {
			n++
		}
	}
	return n
}

func TestLabPrior(t *testing.T) {
	for _, dir := range []cuventransport.Direction{Up, Down} {
		p := LabPrior(1, 20_000, dir)
		var sum float64
		for size, w := range p {
			if size < envelopeOverhead+1 || size > cuventransport.MaxDatagramSize || w <= 0 {
				t.Fatalf("atom %d: %v", size, w)
			}
			sum += w
		}
		if math.Abs(sum-1) > 1e-9 {
			t.Fatalf("dir %d sums to %v", dir, sum)
		}
		q := LabPrior(1, 20_000, dir)
		for size, w := range p {
			if q[size] != w {
				t.Fatalf("dir %d: not deterministic at %d", dir, size)
			}
		}
	}
}

// TestWithCoverIgnoresHandshakes: after an idle gap, WireGuard handshake
// messages (types 1-3) and keepalives start no cover episode; real data does.
func TestWithCoverIgnoresHandshakes(t *testing.T) {
	p := cover.Client(cover.Strong, false, false)
	t0 := 10 * p.IdleGap
	hs := Trace{
		{Time: t0, Dir: Up, Size: wgInitiation, Kind: cuventransport.Data},
		{Time: t0 + 40*time.Millisecond, Dir: Down, Size: wgResponse, Kind: cuventransport.Data},
		{Time: t0 + 80*time.Millisecond, Dir: Up, Size: wgKeepalive, Kind: cuventransport.Data},
		{Time: t0 + 90*time.Millisecond, Dir: Down, Size: wgCookieReply, Kind: cuventransport.Data},
	}
	if n := countKind(WithCover(hs, cover.Strong, 1), cuventransport.Cover); n != 0 {
		t.Fatalf("handshakes started cover: %d entries", n)
	}
	real := append(hs, Packet{Time: t0 + 2*p.IdleGap, Dir: Up, Size: 1312, Kind: cuventransport.Data})
	if n := countKind(WithCover(real, cover.Strong, 1), cuventransport.Cover); n == 0 {
		t.Fatal("real data after an idle gap started no cover episode")
	}
}
