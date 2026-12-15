//go:build !windows

package mobile

import (
	"syscall"
	"time"
)

// processCPU is the process's CPU time so far, user and system (the procs=auto governor's meter).
func processCPU() time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}
