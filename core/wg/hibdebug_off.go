//go:build !hibdebug

package wg

// hibDebug and dbg trace hibernation events only in a lab build (-tags hibdebug, hibdebug_on.go): linked code never
// writes a log (internal/nolog).
const hibDebug = false

func dbg(string, ...any) {}
