package wg

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
)

// No retry storms (C1/C3/I11): at most maxAttemptsPerMinute failed races in any minute; the next waits until the
// oldest ages out; a race that connected gives its slot back.
func TestAttemptLimiter(t *testing.T) {
	var l attemptLimiter
	t0 := time.Unix(1000, 0)
	for i := range maxAttemptsPerMinute {
		if d := l.reserve(t0.Add(time.Duration(i) * time.Second)); d != 0 {
			t.Fatalf("race %d waited %v under the cap", i, d)
		}
	}
	if d := l.reserve(t0.Add(10 * time.Second)); d != 50*time.Second {
		t.Fatalf("race past the cap waits %v, want 50s (until the first ages out)", d)
	}
	if d := l.reserve(t0.Add(time.Minute)); d != 0 {
		t.Fatalf("after the oldest aged out the race waited %v", d)
	}
	// A connected race is refunded: the slot is free again at once.
	l.refund(t0.Add(time.Minute))
	l.refund(t0.Add(time.Second))
	if d := l.reserve(t0.Add(time.Minute + time.Second)); d != 0 {
		t.Fatalf("a refunded slot was not free: waited %v", d)
	}
}

// failingPhaseOne makes a manager whose QUIC leg fails after quicFails and whose TCP leg records when it started
// and fails at once.
func failingPhaseOne(sequential bool, quicFails time.Duration) (*carrierManager, *atomic.Int64) {
	m := newTestManager()
	m.allowed[CarrierHTTPS3], m.allowed[CarrierTCP] = true, true
	m.preferred = CarrierHTTPS3
	m.sequentialCarriers = sequential
	var tcpAt atomic.Int64
	start := time.Now()
	m.dial.quic = func(ctx context.Context, _ netip.AddrPort, _ netpath.Hint) (pendingCarrier, error) {
		select {
		case <-time.After(quicFails):
			return nil, errors.New("quic blocked")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m.dial.tcp = func(context.Context, netip.AddrPort, netpath.Hint) (pendingCarrier, error) {
		tcpAt.Store(int64(time.Since(start)))
		return nil, errors.New("tcp blocked")
	}
	return m, &tcpAt
}

// Carrier racing only as configured (C1): by default TCP starts after QUIC's head start even while QUIC is still
// dialing; with SequentialCarriers it starts only once QUIC has failed, so the two never run toward the relay at once.
func TestSequentialCarriers(t *testing.T) {
	const quicFails = 900 * time.Millisecond
	for _, sequential := range []bool{false, true} {
		m, tcpAt := failingPhaseOne(sequential, quicFails)
		if _, err := m.connectPhaseOne(context.Background(), m.endpoint, netpath.Hint{}); err == nil {
			t.Fatal("both legs failed, yet phase one succeeded")
		}
		at := time.Duration(tcpAt.Load())
		switch {
		case at == 0:
			t.Fatalf("sequential=%v: TCP never started", sequential)
		case sequential && at < quicFails:
			t.Errorf("sequential: TCP started at %v, before QUIC failed at %v", at, quicFails)
		case !sequential && at >= quicFails:
			t.Errorf("racing: TCP started at %v, not within QUIC's head start", at)
		}
	}
}
