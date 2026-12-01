package wg

import (
	"crypto/tls"
	"time"
)

// WireStats reports the HTTPS/3 carrier's QUIC bytes on the network (QUIC
// packets without UDP and IP headers) and its RTT estimates for the app's
// traffic monitor. The plain UDP carrier cannot measure them: ok is false and
// the other values are zero. It reads atomics, never blocks, and is safe to
// call concurrently with every other method, including Close.
func (t *Tunnel) WireStats() (sent, received uint64, smoothedRTT, minRTT time.Duration, ok bool) {
	carrier, isHTTPS3 := t.https3Carrier()
	if !isHTTPS3 {
		return 0, 0, 0, 0, false
	}
	stats := carrier.conn.ConnectionStats()
	return stats.BytesSent, stats.BytesReceived, stats.SmoothedRTT, stats.MinRTT, true
}

// KeyExchange returns the HTTPS/3 carrier's negotiated TLS key exchange group,
// or 0 for the plain UDP carrier.
func (t *Tunnel) KeyExchange() tls.CurveID {
	carrier, isHTTPS3 := t.https3Carrier()
	if !isHTTPS3 {
		return 0
	}
	return carrier.conn.ConnectionState().TLS.CurveID
}

// https3Carrier returns the tunnel's HTTPS/3 carrier, if it uses one. The
// relay session is set when the tunnel opens and never replaced.
func (t *Tunnel) https3Carrier() (*https3Carrier, bool) {
	if t.relay == nil {
		return nil, false
	}
	carrier, ok := t.relay.relayCarrier.(*https3Carrier)
	if !ok || carrier == nil || carrier.conn == nil {
		return nil, false
	}
	return carrier, true
}
