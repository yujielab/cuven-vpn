package mobile

import (
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/gctune"
)

// SetGCArm turns DESIGN19 COST-B's GC arm on with GOGC percent (clamped to 200–400) or off (0). Without a call, an engine start turns it on at defaultGCArmPercent (battery.go). The
// collector then runs less often while the Go live heap is well below the 32 MiB soft memory limit, which stays the
// guard: near it the limit, not GOGC, decides when the collector runs. Turning the arm on sets that limit now if no
// engine has yet (the same once as the engine), and the arm raises GOGC only while a soft limit is set. 实验性: the
// app lists it only after a device reading (live heap ≤ 24 MiB, GC share of CPU down). It weakens nothing in
// 高安全模式 and stores nothing.
func SetGCArm(percent int64) {
	quiet()
	gcArmChosen.Store(true) // the app's choice replaces the default arm (battery.go)
	if percent > 0 {
		memoryLimitOnce.Do(func() { debug.SetMemoryLimit(memoryLimit) })
	}
	gctune.Start(int(min(max(percent, 0), 1000)))
}

// GCArmStats is the arm's state for the device read-out (COST-A), five fields separated by spaces: the arm's GOGC
// (0 when off), the GOGC in effect (100 when off), the collections the arm looked at since it started, how many of
// those found no soft memory limit (GOGC held at 100), and the live heap in bytes after the last of them (0 before
// the first).
func GCArmStats() string {
	quiet()
	s := gctune.Current()
	applied := s.Applied
	if s.Percent == 0 {
		applied = gctune.DefaultPercent
	}
	return strings.Join([]string{strconv.Itoa(s.Percent), strconv.Itoa(applied), strconv.FormatUint(s.Checks, 10),
		strconv.FormatUint(s.Held, 10), strconv.FormatUint(s.LiveHeap, 10)}, " ")
}
