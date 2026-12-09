//go:build fieldlab && advlab && linux

package speed

import (
	"fmt"
	"testing"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// Running a row one index at a time (AtIndex, the matrix's adaptive n) gives exactly the runs a whole cell gives:
// the same indices, seeds, retries in place and values, and voids moving on to the next index. Later calls skip
// the preflight.
func TestAtIndexSameRuns(t *testing.T) {
	defer RetryInPlace(0)
	RetryInPlace(3)
	calls := map[int]int{}
	// A measurement that depends on the seed only; index 2 is void on every try, index 5 on its first two tries.
	m := func(_, i int, s uint64) fieldlab.Run {
		calls[i]++
		if i == 2 || (i == 5 && calls[i] <= 2) {
			return fieldlab.Run{Harness: "void: stub"}
		}
		return fieldlab.Run{Value: float64(s%977) + 0.5}
	}
	whole := fieldlab.Cell{Rows: []fieldlab.Row{{Protocol: "x"}}}
	runCell(&whole, 10, 30, seeds, m)
	clear(calls)
	var series []fieldlab.Run
	for i := 0; ; i++ {
		c := fieldlab.Cell{Rows: []fieldlab.Row{{Protocol: "x"}}}
		AtIndex(i, i == 0, func() { runCell(&c, 1, i+1, seeds, m) })
		series = append(series, c.Rows[0].Runs...)
		kept := 0
		for _, r := range series {
			if r.Kept() {
				kept++
			}
		}
		if kept == 10 {
			break
		}
	}
	if got, want := fmt.Sprint(series), fmt.Sprint(whole.Rows[0].Runs); got != want {
		t.Fatalf("one index at a time:\n%s\nwhole cell:\n%s", got, want)
	}
	if atIndex != 0 || skipPreflight {
		t.Error("AtIndex left its state set")
	}
	skip := false
	AtIndex(3, false, func() {
		skip = len(Preflight(Path{}, []Protocol{stubRow{"x", false}}, Settings{})) == 0 && skipPreflight
	})
	if !skip {
		t.Error("a later AtIndex call ran the preflight")
	}
}
