package hy2

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/cover"
)

// Keeper datagram sizes. The datagram starts with the 8 bytes of a Hysteria 2
// UDP message header (session ID, packet ID, fragment ID and count), random,
// then an address length of zero, which a standard server rejects while
// parsing, before any session lookup or dial, and random filler.
const (
	keeperMinSize = 16
	keeperMaxSize = 120
	keeperHeader  = 8 + 1
)

// keeper replaces HY2's fixed QUIC keep-alive at obfuscation level 1 and 2
// with cover datagrams at random intervals that a standard Hysteria 2 server
// acknowledges and drops. All methods accept a nil receiver, which means
// level 0.
type keeper struct {
	_ [0]func()

	conn func() *quic.Conn
	// wait waits for d or until ctx ends; tests replace it.
	wait func(ctx context.Context, d time.Duration) bool
	sent atomic.Uint64
	// limit is the largest datagram payload the connection accepted, learned
	// from DatagramTooLargeError; 0 while unknown.
	limit atomic.Int64

	mu  sync.Mutex
	rng *rand.Rand
}

// newKeeper returns nil for cover.Off. conn returns the current connection,
// or nil while the session reconnects.
func newKeeper(level cover.Level, conn func() *quic.Conn) *keeper {
	if level == cover.Off || !level.Valid() || conn == nil {
		return nil
	}
	return &keeper{conn: conn, wait: sleepContext, rng: cover.NewRand()}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// ownsKeepalive reports whether quic-go's KeepAlivePeriod must be zero.
func (k *keeper) ownsKeepalive() bool { return k != nil }

// keeperSnapshot identifies the traffic of one connection at one moment.
type keeperSnapshot struct {
	conn           *quic.Conn
	sent, received uint64
	valid          bool
}

func snapshotOf(c *quic.Conn) keeperSnapshot {
	if c == nil {
		return keeperSnapshot{}
	}
	stats := c.ConnectionStats()
	return keeperSnapshot{conn: c, sent: stats.PacketsSent, received: stats.PacketsReceived, valid: true}
}

// run sends keeper datagrams until ctx ends. After a silence drawn from
// U[3 s, 9 s] without a QUIC packet sent or received, checked from the
// connection's counters when the timer fires, it sends one datagram. A packet
// right after a check delays the next datagram by at most two draws, 18 s,
// well inside the 30 s idle timeout.
func (k *keeper) run(ctx context.Context) {
	if k == nil {
		return
	}
	before := snapshotOf(k.conn())
	for {
		k.mu.Lock()
		d := cover.HY2Keeper(k.rng)
		k.mu.Unlock()
		if !k.wait(ctx, d) {
			return
		}
		c := k.conn()
		now := snapshotOf(c)
		if c != nil && before.valid && now.conn == before.conn &&
			now.sent == before.sent && now.received == before.received {
			k.send(c)
			now = snapshotOf(c)
		}
		before = now
	}
}

// send sends one keeper datagram on c. When the datagram is too large it
// learns the limit and tries once more within it.
func (k *keeper) send(c *quic.Conn) {
	for range 2 {
		if !k.trySend(c) {
			return
		}
	}
}

// trySend reports whether a smaller datagram may succeed.
func (k *keeper) trySend(c *quic.Conn) bool {
	k.mu.Lock()
	size := cover.UniformInt(k.rng, keeperMinSize, keeperMaxSize)
	if limit := k.limit.Load(); limit > 0 {
		size = min(size, int(limit))
	}
	if size < keeperHeader {
		k.mu.Unlock()
		return false
	}
	datagram := make([]byte, size)
	for i := range datagram {
		datagram[i] = byte(k.rng.Uint32())
	}
	k.mu.Unlock()
	datagram[8] = 0 // Address length varint 0: dropped by the server's parser.
	err := c.SendDatagram(datagram)
	var tooLarge *quic.DatagramTooLargeError
	if errors.As(err, &tooLarge) && tooLarge.MaxDatagramPayloadSize < int64(size) {
		k.limit.Store(tooLarge.MaxDatagramPayloadSize)
		return true
	}
	if err == nil {
		k.sent.Add(uint64(size))
	}
	return false
}

// coverBytesSent returns the keeper datagram bytes sent so far.
func (k *keeper) coverBytesSent() uint64 {
	if k == nil {
		return 0
	}
	return k.sent.Load()
}
