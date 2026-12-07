//go:build fieldlab

package wg

import "fmt"

// LabCarrierState describes the current carrier for the field lab (never built into the app): its kind, whether
// its QUIC connection used 0-RTT, and the WP-NEG positions the relay granted (which name the downlink controller).
func (t *Tunnel) LabCarrierState() string {
	if t.mgr == nil {
		return "carrier=none"
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return "carrier=none"
	}
	f := ac.conn.relayFeatures()
	granted := "-"
	if f.Present && f.X.Present {
		granted = f.X.Granted.String()
	}
	switch c := ac.conn.(type) {
	case *https3Carrier:
		early := c.conn != nil && c.conn.ConnectionState().Used0RTT
		return fmt.Sprintf("carrier=https3 early=%t granted=%s", early, granted)
	case *tcpCarrier:
		return fmt.Sprintf("carrier=tcp early=false granted=%s", granted)
	default:
		return fmt.Sprintf("carrier=%T granted=%s", c, granted)
	}
}
