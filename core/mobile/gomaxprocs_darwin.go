//go:build darwin

package mobile

import (
	"runtime"

	"golang.org/x/sys/unix"
)

// On Apple silicon GOMAXPROCS defaults to every core, efficiency cores included. The packet path runs on the
// performance cores (hw.perflevel0), so GOMAXPROCS matches their count; without that sysctl (Intel Macs, older
// kernels) the default stays.
func init() {
	if n, err := unix.SysctlUint32("hw.perflevel0.physicalcpu"); err == nil && n > 0 {
		runtime.GOMAXPROCS(min(int(n), runtime.NumCPU()))
	}
}
