package utils

import "sync/atomic"

// ConnectionStats stores stats for the connection. See the public
// ConnectionStats struct in connection.go for more information
type ConnectionStats struct {
	CongestionWindow atomic.Uint64

	BytesSent       atomic.Uint64
	PacketsSent     atomic.Uint64
	BytesReceived   atomic.Uint64
	PacketsReceived atomic.Uint64
	BytesLost       atomic.Int64
	PacketsLost     atomic.Int64
	// Cuven: PacketsMissing counts gaps in the peer's 1-RTT packet numbers
	// that no later packet filled (see ConnectionStats.PacketsMissing).
	PacketsMissing atomic.Int64
	// Cuven: BytesAcked counts the bytes of acknowledged packets (patch 15's
	// delivery rate).
	BytesAcked atomic.Uint64
	// Cuven: CCFallbacks counts patch 19 controllers replaced by NewReno after violating an invariant.
	CCFallbacks atomic.Uint64
}
