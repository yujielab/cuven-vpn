package mobile

import (
	"strconv"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/gctune"
)

// SetGCArm turns DESIGN19 COST-B's GC arm on with GOGC percent (clamped to 200–400) or off (0, the default). While
// the Go live heap is under 24 MiB the collector runs less often; above it GOGC returns to 100, and the 32 MiB soft
// memory limit stays the backstop. 实验性: the app lists it only after a device reading (live heap ≤ 24 MiB, GC share
// of CPU down). It weakens nothing in 高安全模式 and stores nothing.
func SetGCArm(percent int64) {
	quiet()
	gctune.Start(int(min(max(percent, 0), 1000)))
}

// GCArmStats is the arm's state for the device read-out (COST-A): the arm's GOGC (0 when off), the GOGC in effect,
// the collections it looked at, its back-offs above 24 MiB and the last live heap in bytes, space separated.
func GCArmStats() string {
	quiet()
	s := gctune.Current()
	return strings.Join([]string{strconv.Itoa(s.Percent), strconv.Itoa(s.Applied), strconv.FormatUint(s.Checks, 10),
		strconv.FormatUint(s.Backoffs, 10), strconv.FormatUint(s.LiveHeap, 10)}, " ")
}
