package cuventransport

import (
	"runtime/debug"
	"strconv"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// gc-relay=N (10 to 100; built in at 50, core/rome/exp) sets the relay process's GC target percentage (GOGC) when the relay starts:
// the Go heap may grow to (1 + N/100) times the live heap before a collection, instead of twice it. The relay's
// peak resident memory then follows its live heap (resume buffers, QUIC send frames) more closely, for some more
// CPU spent collecting. It is process-wide, so Solomon's connections on the same relay are collected the same way.
const romeGCExp = "gc-relay"

// RomeProcessExperiments applies the experiments that set process-wide state; the relay calls it once, after
// exp.Set. It returns the GC percentage it set, or -1.
func RomeProcessExperiments() int {
	v, ok := exp.Value(romeGCExp)
	if !ok {
		return -1
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 10 || n > 100 {
		n = 50
	}
	debug.SetGCPercent(n)
	return n
}
