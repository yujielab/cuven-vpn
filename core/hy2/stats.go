package hy2

import (
	"crypto/tls"
	"time"
)

// WireStats reports the QUIC connection's bytes on the network (QUIC packets
// without UDP and IP headers) and its RTT estimates for the app's traffic
// monitor. ok is always true. It is safe to call concurrently with every other
// method, including Close, and never blocks.
func (c *Client) WireStats() (sent, received uint64, smoothedRTT, minRTT time.Duration, ok bool) {
	stats := c.connection.ConnectionStats()
	return stats.BytesSent, stats.BytesReceived, stats.SmoothedRTT, stats.MinRTT, true
}

// KeyExchange returns the TLS key exchange group the handshake negotiated.
func (c *Client) KeyExchange() tls.CurveID { return c.connection.ConnectionState().TLS.CurveID }
