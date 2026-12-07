//go:build fieldlab && advlab && linux

package speed

import "github.com/yujielab/cuven-vpn/core/internal/fieldlab"

// SeedOffset shifts every cell's run seeds (run i uses seeds(i+SeedOffset)) once OffsetSeeds is installed: the
// matrix runs a row's n runs in chunks of a few, each chunk a small cell whose indices it then shifts by the same
// offset, so every row's run k has the same seed and index wherever its chunk ran.
var SeedOffset int

// OffsetSeeds wraps the cells' run loop so seeds follow SeedOffset.
func OffsetSeeds() {
	prev := runCell
	runCell = func(c *fieldlab.Cell, n, maxRuns int, seed func(int) uint64, m fieldlab.Measure) {
		prev(c, n, maxRuns, func(i int) uint64 { return seed(i + SeedOffset) }, m)
	}
}
