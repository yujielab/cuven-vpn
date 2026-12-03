package cuventransport

import (
	"context"
	"encoding/binary"
	"time"
)

// The relay half of the opening scheduler (DESIGN15 I2, WP-OPEN).
//
// Coalescing (I2b): a client that saw this relay grant `cw` may send the
// WireGuard handshake initiation as a Data envelope in its request flight,
// right after its early probe. The relay keeps its order, authorize → read
// the body → forward, and may hold its 200 response until WireGuard's
// response to that initiation is ready, at most FlightHoldMax and never
// longer: a cookie reply under load or a revoked key must not stall
// authorization. The carrier stewards (https3_relay.go, h2_relay.go) call
// these helpers; nothing here reads or keeps a template, an address or a
// key.

// FlightHoldMax is the longest a relay holds its response for a coalesced
// handshake.
const FlightHoldMax = 5 * time.Millisecond

// wgInitiationLen is the length of a WireGuard handshake initiation.
const wgInitiationLen = 148

// IsCoalescedInitiation reports whether payload, the first Data envelope a
// client sent in its request flight, is a WireGuard handshake initiation.
func IsCoalescedInitiation(payload []byte) bool {
	return len(payload) == wgInitiationLen && binary.LittleEndian.Uint32(payload) == 1
}

// HoldFlight waits until ready is closed (WireGuard's response is queued for
// the client), FlightHoldMax passes or ctx ends, whichever comes first, and
// reports whether the response was ready. A nil ready returns at once.
func HoldFlight(ctx context.Context, ready <-chan struct{}) bool {
	if ready == nil {
		return false
	}
	select {
	case <-ready:
		return true
	default:
	}
	timer := time.NewTimer(FlightHoldMax)
	defer timer.Stop()
	select {
	case <-ready:
		return true
	case <-timer.C:
	case <-ctx.Done():
	}
	return false
}
