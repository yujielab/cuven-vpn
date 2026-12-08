//go:build fieldlab

package mobile

import "github.com/yujielab/cuven-vpn/core/netpath"

// LabSetStandbyPath passes a standby path (NetworkChanged's arguments) to a running Cuven Solomon tunnel: the lab's
// entry to the R18 warm standby prototype (wg/carriers_warm.go), which has no gomobile entry. Lab builds only.
func (e *Engine) LabSetStandbyPath(available bool, interfaceName string, interfaceIndex, interfaceType, flags int64) bool {
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	hint := parseHint(available, interfaceName, interfaceIndex, interfaceType, flags)
	type standbyAware interface{ SetStandbyPath(netpath.Hint) }
	if t, ok := live.transport.(standbyAware); ok {
		t.SetStandbyPath(hint)
		return true
	}
	if t, ok := live.tunnel.(standbyAware); ok {
		t.SetStandbyPath(hint)
		return true
	}
	return false
}
