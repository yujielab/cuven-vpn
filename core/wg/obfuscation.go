package wg

import (
	"context"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverLink is what client obfuscation needs from the tunnel. The carrier
// manager (unit 1) implements it. Every method is safe for concurrent use and
// never blocks.
type coverLink interface {
	// sendCover seals body as a Cover envelope sized like Data of dataLen
	// bytes and writes it with carrierConn.writeCover on the current
	// carrier. It returns the envelope length, or false when there is no
	// carrier or the envelope was dropped.
	sendCover(body []byte, dataLen int) (wire int, ok bool)
	// sendData seals payload, a WireGuard message, as Data and writes it on
	// the carrier current at the time of the call; it drops it when there is
	// none. The level 2 delay line releases packets through it.
	sendData(payload []byte)
	// maxDataLen is the current carrier's maxEnvelope minus the version 3
	// overhead, or 0 without a carrier.
	maxDataLen() int
	// stats are the current carrier's counters; zero without a carrier.
	stats() carrierStats
	// carrier is the current carrier's kind, or CarrierNone.
	carrier() Carrier
	// relayCoverLevel is the level the relay granted on the current carrier
	// (cuventransport.RelayFeatures.CoverLevel), or cover.Off.
	relayCoverLevel() cover.Level
	// lastActivity is when an envelope was last sent or received on any
	// carrier of this tunnel.
	lastActivity() time.Time
	// keepalive makes wireguard-go send a keepalive now, or start a
	// handshake when it has no current keypair (Peer.SendKeepalive).
	keepalive()
}

// clientObfuscation is the client half of traffic obfuscation for one Cuven
// WG tunnel: keepers that replace the fixed keepalives, cover episodes, flow
// blunting and, at level 2, gap filling and the delay line. All methods accept
// a nil receiver, which means level 0 and changes nothing.
//
// Step 0 stub: unit 3 implements it; the method set is fixed.
type clientObfuscation struct {
	_ [0]func()
}

// newClientObfuscation returns nil for cover.Off. state may be nil. cost
// reports whether the current network is expensive or constrained.
func newClientObfuscation(level cover.Level, state *cover.State, cost func() (expensive, constrained bool), link coverLink) *clientObfuscation {
	_, _, _, _ = level, state, cost, link
	return nil
}

// ownsKeepalives reports whether the obfuscation sends the keepalives itself.
// The tunnel then sets WireGuard's persistent keepalive and quic-go's
// KeepAlivePeriod to zero and sends one WireGuard keepalive after Up.
func (o *clientObfuscation) ownsKeepalives() bool { return false }

// run runs the keepers and the cover scheduler until ctx ends.
func (o *clientObfuscation) run(ctx context.Context) { _ = ctx }

// holdData reports whether the level 2 delay line took a copy of payload, a
// WireGuard message, to release it later through coverLink.sendData. When it
// reports false the caller sends payload now.
func (o *clientObfuscation) holdData(payload []byte) bool {
	_ = payload
	return false
}

// sentData records a Data envelope of wire bytes carrying the WireGuard
// message msg, after it was written. msg is not retained.
func (o *clientObfuscation) sentData(wire int, msg []byte) { _, _ = wire, msg }

// receivedData records an authenticated Data envelope from the relay. msg is
// not retained.
func (o *clientObfuscation) receivedData(wire int, msg []byte) { _, _ = wire, msg }

// receivedCover records an authenticated Cover envelope from the relay.
func (o *clientObfuscation) receivedCover(wire int) { _ = wire }

// carrierUp reports a newly authorized carrier. reconnect is false for the
// first carrier of the tunnel and true for one that replaced a failed
// carrier; a migration or an upgrade swap is not reported.
func (o *clientObfuscation) carrierUp(reconnect bool) { _ = reconnect }

// flowStarted reports a new inner flow; innerRTT is 0 when unknown.
func (o *clientObfuscation) flowStarted(innerRTT time.Duration) { _ = innerRTT }

// coverBytes returns the cover envelope bytes sent and received so far.
func (o *clientObfuscation) coverBytes() (sent, received uint64) { return 0, 0 }
