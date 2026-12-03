package main

import (
	"testing"

	"golang.org/x/sys/unix"
)

// TestNotDumpable: the process (this test binary, which runs the same init) is not dumpable.
func TestNotDumpable(t *testing.T) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Skipf("PR_GET_DUMPABLE: %v", err)
	}
	if v != 0 {
		t.Fatalf("dumpable = %d, want 0", v)
	}
}
