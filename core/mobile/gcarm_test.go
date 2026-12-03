package mobile

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestGCArm(t *testing.T) {
	defer SetGCArm(0)
	SetGCArm(300)
	fields := strings.Fields(GCArmStats())
	if len(fields) != 5 || fields[0] != "300" {
		t.Fatalf("stats %q", GCArmStats())
	}
	SetGCArm(0)
	if GCArmStats() != "0 0 0 0 0" {
		t.Fatalf("stats after off %q", GCArmStats())
	}
	if p := debug.SetGCPercent(100); p != 100 {
		t.Fatalf("GOGC %d after the arm is off", p)
	}
}
