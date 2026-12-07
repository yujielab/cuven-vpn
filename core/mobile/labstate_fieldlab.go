//go:build fieldlab

package mobile

// LabCarrierState is the running tunnel's carrier for the field lab (never built into the app): wg.Tunnel's
// LabCarrierState, or "" when the engine is not running or its tunnel has no such report.
func (e *Engine) LabCarrierState() string {
	live := e.current()
	if live == nil {
		return ""
	}
	if s, ok := live.tunnel.(interface{ LabCarrierState() string }); ok {
		return s.LabCarrierState()
	}
	return ""
}
