package mobile

import (
	"math"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/gctune"
)

// TestGCArm: every field of the read-out, off and on; on, the arm runs with the soft memory limit set.
func TestGCArm(t *testing.T) {
	// No engine has set the limit yet: SetGCArm sets it.
	previous := debug.SetMemoryLimit(math.MaxInt64)
	memoryLimitOnce = sync.Once{}
	t.Cleanup(func() { debug.SetMemoryLimit(previous) })
	defer SetGCArm(0)
	resetDefaultGCArm(t)
	if got := GCArmStats(); got != "0 100 0 0 0" {
		t.Fatalf("stats before the arm %q", got)
	}
	SetGCArm(5000)
	if got := GCArmStats(); got != "400 400 0 0 0" {
		t.Fatalf("stats right after SetGCArm(5000) %q", got)
	}
	if limit := debug.SetMemoryLimit(-1); limit != memoryLimit {
		t.Fatalf("soft memory limit %d after SetGCArm, want %d", limit, memoryLimit)
	}
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	fields := strings.Fields(GCArmStats())
	checks, _ := strconv.Atoi(fields[2])
	live, _ := strconv.Atoi(fields[4])
	if len(fields) != 5 || fields[0] != "400" || fields[1] != "400" || checks < 1 || fields[3] != "0" || live <= 0 {
		t.Fatalf("stats after a collection %q", GCArmStats())
	}
	SetGCArm(0)
	if got := GCArmStats(); got != "0 100 0 0 0" {
		t.Fatalf("stats after off %q", got)
	}
	if p := debug.SetGCPercent(100); p != 100 {
		t.Fatalf("GOGC %d after the arm is off", p)
	}
}

// resetDefaultGCArm isolates a test from the default GC arm (battery.go) that an earlier test's engine may still hold
// (an engine left running when that test failed before its Stop), and restores the default afterwards.
func resetDefaultGCArm(t *testing.T) {
	t.Helper()
	defaultArmMu.Lock()
	holders := defaultArmHolders
	defaultArmHolders = 0
	defaultArmMu.Unlock()
	if gctune.Current().Percent == defaultGCArmPercent {
		gctune.Stop()
	}
	t.Cleanup(func() {
		defaultArmMu.Lock()
		defaultArmHolders += holders
		defaultArmMu.Unlock()
		gcArmChosen.Store(false)
	})
}
