package cuventransport

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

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
	// above 1.5 times the minimum RTT and at least cover.CongestionFloor above it.
	busy() bool
}

// defaultCoverBytesPerSecond is the limit for all sessions together when the
// operator sets none (32 Mbit/s).
const defaultCoverBytesPerSecond = 4_000_000

// coverLimiter bounds the cover traffic of all sessions together
// (cuven-wg-relay -cover-max-mbps). It is safe for concurrent use.
type coverLimiter struct {
	_ [0]func()

	mu     sync.Mutex
	bucket cover.Bucket
}

// newCoverLimiter returns a limiter for bytesPerSecond of cover in total.
func newCoverLimiter(bytesPerSecond int) *coverLimiter {
	if bytesPerSecond <= 0 {
		bytesPerSecond = defaultCoverBytesPerSecond
	}
	return &coverLimiter{bucket: cover.NewBucket(float64(bytesPerSecond))}
}

// allow takes bytes of cover at now when the limit permits. A nil limiter
// permits everything.
func (l *coverLimiter) allow(now time.Time, bytes int) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucket.Allow(now, float64(bytes))
}

// maxQueuedKeepalives bounds the downstream keepalives held for their delay;
// beyond it they are sent at once.
const maxQueuedKeepalives = 16

type heldKeepalive struct {
	at      time.Time
	payload []byte
}

// relayCover is the relay half of traffic obfuscation for one authorized
// carrier session: it executes the client's downstream cover requests, and at
// level 2 fills gaps and jitters downstream packets. The engine (caps, the
// operator's limit, keepalive delays, the delay line) is fixed; the requests
// and the gap filler are the relay's built-in cover machines v1 (core/cover).
// All methods accept a nil receiver, which means level 0.
type relayCover struct {
	_ [0]func()

	params  cover.RelayParams
	profile cover.Profile
	out     coverOutput
	limiter *coverLimiter
	now     func() time.Time
	wake    chan struct{}
	running atomic.Bool
	stopped atomic.Bool
	sent    atomic.Uint64 // Estimated cover envelope bytes sent.

	mu         sync.Mutex
	rng        *rand.Rand
	schedule   cover.Schedule
	keepalives []heldKeepalive
	lastHeld   time.Time
	sizes      cover.Sizes
	machines   *cover.Runtime // Draws from rng.
	push       func(cover.Event)
	packets    cover.Bucket
	bytes      cover.Bucket
	delay      *cover.DelayLine // Level 2 only.
}

// newRelayCover returns nil when granted is cover.Off.
func newRelayCover(granted cover.Level, out coverOutput, limiter *coverLimiter) *relayCover {
	if granted == cover.Off || !granted.Valid() || out == nil {
		return nil
	}
	p := cover.Relay(granted)
	profile, _ := cover.RelayProfile(granted)
	c := &relayCover{
		params:  p,
		profile: profile,
		out:     out,
		limiter: limiter,
		now:     time.Now,
		wake:    make(chan struct{}, 1),
		packets: cover.NewBucket(float64(p.PacketsPerSecond)),
		bytes:   cover.NewBucket(float64(p.BytesPerSecond)),
	}
	// The engine bounds the schedule whatever the machines do; the built-in
	// request machine stops at MaxOutstanding itself (InRoom).
	c.push = func(e cover.Event) {
		if c.schedule.Len() < c.params.MaxOutstanding+cover.MaxEmit {
			c.schedule.Push(e)
		}
	}
	c.setRand(cover.NewRand())
	if p.MaxJitter > 0 {
		c.delay = cover.NewDelayLine(p.MaxJitter, cover.NewRand())
	}
	return c
}

// setRand makes r the source of the machines and the engine's draws.
func (c *relayCover) setRand(r *rand.Rand) {
	c.rng = r
	c.machines = cover.NewRuntime(cover.BuiltinRelay(), r, c.now(), nil)
}

func (c *relayCover) poke() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// run schedules cover until ctx ends.
func (c *relayCover) run(ctx context.Context) {
	if c == nil || !c.running.CompareAndSwap(false, true) {
		return
	}
	defer c.stop()
	if c.delay != nil {
		var lines sync.WaitGroup
		defer lines.Wait()
		lines.Go(func() { c.delay.Run(ctx, c.now, c.release) })
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		next := c.step(c.now())
		wait := time.Hour
		if !next.IsZero() {
			wait = max(next.Sub(c.now()), 0)
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-c.wake:
		}
	}
}

// stop drops everything held once run ends; later calls send nothing.
func (c *relayCover) stop() {
	c.stopped.Store(true)
	if c.delay != nil {
		c.delay.Close()
	}
	c.mu.Lock()
	c.keepalives = nil
	c.schedule.Clear()
	c.mu.Unlock()
}

// request handles the payload of an authenticated Cover envelope from the
// client.
func (c *relayCover) request(body []byte) {
	if c == nil || c.stopped.Load() {
		return
	}
	req, ok := cover.ParseRequest(body)
	if !ok {
		return
	}
	now := c.now()
	c.mu.Lock()
	woke := c.machines.Dispatch(cover.EvRequest, c.profile, now, cover.Inputs{
		Room:     c.params.MaxOutstanding - c.schedule.Len(),
		ReqCount: req.Count, ReqWindow: req.Window, ReqDelay: req.Delay, ReqMix: req.Mix,
	}, c.push)
	c.mu.Unlock()
	if woke {
		c.poke()
	}
}

// downstream reports whether it took over sending payload, a WireGuard
// message from the server: now, after a keepalive delay, or through the
// level 2 delay line, in order. It copies payload when it keeps it. When it
// reports false the caller sends payload itself.
func (c *relayCover) downstream(payload []byte) bool {
	if c == nil || !c.running.Load() || c.stopped.Load() {
		return false
	}
	now := c.now()
	if isWireGuardKeepalive(payload) {
		c.mu.Lock()
		if len(c.keepalives) >= maxQueuedKeepalives {
			c.mu.Unlock()
			return false
		}
		// Keepalives keep their order among themselves; WireGuard's replay
		// window accepts them after later data.
		at := now.Add(cover.Uniform(c.rng, 0, c.params.KeepaliveDelay))
		if at.Before(c.lastHeld) {
			at = c.lastHeld
		}
		c.lastHeld = at
		c.keepalives = append(c.keepalives, heldKeepalive{at: at, payload: append([]byte(nil), payload...)})
		first := len(c.keepalives) == 1
		c.mu.Unlock()
		if first {
			c.poke()
		}
		return true
	}
	c.mu.Lock()
	c.sizes.Observe(now, len(payload))
	c.mu.Unlock()
	if c.delay != nil {
		return c.delay.Push(now, payload)
	}
	return false
}

// release sends a packet the delay line let go and puts it on the gap
// filler's timeline.
func (c *relayCover) release(payload []byte) {
	_ = c.out.sendData(payload)
	c.realSent()
}

// realSent records a real packet on the gap filler's timeline.
func (c *relayCover) realSent() {
	if !c.params.AGF {
		return
	}
	c.mu.Lock()
	woke := c.machines.Dispatch(cover.EvRealSent, c.profile, c.now(),
		cover.Inputs{Room: c.params.MaxOutstanding - c.schedule.Len()}, c.push)
	c.mu.Unlock()
	if woke {
		c.poke()
	}
}

// step sends whatever is due at now and returns the next deadline, or the
// zero time when nothing is pending.
func (c *relayCover) step(now time.Time) time.Time {
	c.mu.Lock()
	var due [][]byte
	for len(c.keepalives) > 0 && !c.keepalives[0].at.After(now) {
		due = append(due, c.keepalives[0].payload)
		c.keepalives = c.keepalives[1:]
	}
	if len(c.keepalives) == 0 {
		c.keepalives = nil
	}
	// A due machine timer (the gap filler of 强) schedules its dummy now; it
	// is paced like any other cover.
	c.machines.Dispatch(cover.EvTimer, c.profile, now, cover.Inputs{Room: c.params.MaxOutstanding - c.schedule.Len()}, c.push)
	dummies := c.schedule.Due(now, c.params.MicroBurst, cover.BurstSpacing)
	c.mu.Unlock()

	for _, payload := range due {
		_ = c.out.sendData(payload)
	}
	if len(dummies) > 0 && !c.out.busy() {
		maxData := c.out.maxDataLen()
		for _, e := range dummies {
			c.mu.Lock()
			dataLen := cover.DataLen(c.rng, e.Class, &c.sizes, now, maxData)
			wire := estimateWire(dataLen)
			ok := dataLen > 0 && c.packets.Allow(now, 1) && c.bytes.Allow(now, float64(wire))
			c.mu.Unlock()
			if ok && c.limiter.allow(now, wire) && c.out.sendCover(cover.PlainBody(), dataLen) {
				c.sent.Add(uint64(wire))
			}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	var next time.Time
	earliest := func(t time.Time, ok bool) {
		if ok && (next.IsZero() || t.Before(next)) {
			next = t
		}
	}
	if len(c.keepalives) > 0 {
		earliest(c.keepalives[0].at, true)
	}
	earliest(c.machines.Deadline(c.profile))
	earliest(c.schedule.Next())
	return next
}

// estimateWire is the bucket policy's length for a Data envelope of dataLen
// bytes, which bounds cover against the per-session and global byte caps. It
// uses the v3 overhead for every session: for a v4 session (21 B, not 47 B)
// that is an upper bound, which keeps the caps conservative.
func estimateWire(dataLen int) int {
	minWire := max(dataLen, 1) + v3Overhead
	for _, bucket := range wireBuckets {
		if bucket >= minWire {
			return bucket
		}
	}
	return min(minWire, MaxDatagramSize)
}

// isWireGuardKeepalive reports whether payload is a WireGuard keepalive: a
// 32-byte transport data message without content.
func isWireGuardKeepalive(payload []byte) bool {
	return len(payload) == 32 && binary.LittleEndian.Uint32(payload[:4]) == 4
}
