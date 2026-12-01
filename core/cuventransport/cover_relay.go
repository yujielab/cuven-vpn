package cuventransport

import (
	"context"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// coverOutput is what the relay half of traffic obfuscation needs from one
// authorized carrier session. The relay's session loop implements it. The
// methods are safe for concurrent use.
type coverOutput interface {
	// sendData seals payload, a WireGuard message from the server, as a Data
	// envelope and sends it like any other (reliable fallback allowed).
	sendData(payload []byte) error
	// sendCover seals body as a Cover envelope sized like Data of dataLen
	// bytes and sends it without a reliable fallback: a QUIC DATAGRAM, or
	// the HTTP/2 cover queue. It reports false when the envelope was dropped.
	sendCover(body []byte, dataLen int) bool
	// maxDataLen is the largest dataLen sendCover sends now.
	maxDataLen() int
	// busy reports congestion: data waiting to be written, or a smoothed RTT
	// above 1.5 times the minimum RTT.
	busy() bool
}

// coverLimiter bounds the cover traffic of all sessions together
// (cuven-wg-relay -cover-max-mbps).
//
// Step 0 stub: unit 3 implements it; the constructor is fixed.
type coverLimiter struct {
	_ [0]func()
}

// newCoverLimiter returns a limiter for bytesPerSecond of cover in total.
func newCoverLimiter(bytesPerSecond int) *coverLimiter {
	_ = bytesPerSecond
	return &coverLimiter{}
}

// relayCover is the relay half of traffic obfuscation for one authorized
// carrier session: it executes the client's downstream cover requests, and at
// level 2 fills gaps and jitters downstream packets. All methods accept a nil
// receiver, which means level 0.
//
// Step 0 stub: unit 3 implements it; the method set is fixed.
type relayCover struct {
	_ [0]func()
}

// newRelayCover returns nil when granted is cover.Off.
func newRelayCover(granted cover.Level, out coverOutput, limiter *coverLimiter) *relayCover {
	_, _, _ = granted, out, limiter
	return nil
}

// run schedules cover until ctx ends.
func (c *relayCover) run(ctx context.Context) { _ = ctx }

// request handles the payload of an authenticated Cover envelope from the
// client.
func (c *relayCover) request(body []byte) { _ = body }

// downstream reports whether it took over sending payload, a WireGuard
// message from the server: now, after a keepalive delay, or through the
// level 2 delay line, in order. It copies payload when it keeps it. When it
// reports false the caller sends payload itself.
func (c *relayCover) downstream(payload []byte) bool {
	_ = payload
	return false
}
