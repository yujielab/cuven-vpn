package speedtest

import (
	"context"
	"errors"
	"sync"
)

// ErrRunning is Start's error while a test runs.
var ErrRunning = errors.New("speedtest: a test is running")

// Test runs one relay speed test at a time. Its methods may be called from
// any goroutine.
type Test struct {
	mu     sync.Mutex
	runner *runner // Nil before the first Start.
	cancel context.CancelFunc
	done   chan struct{} // Closed when the run ends.
}

// New returns a Test that has not started.
func New() *Test { return &Test{} }

// Start checks p and starts a test with StandardPlan in the background. It
// fails when p is invalid or a test runs. The relay key is copied, and the
// copy is cleared when the test ends; the caller may clear p's.
func (t *Test) Start(p Params) error {
	if err := p.validate(); err != nil {
		return err
	}
	dialer := newRelayDialer(p)
	if err := t.start(StandardPlan().Limited(p.Limited), p.Carrier, dialer.dial, dialer.clear); err != nil {
		dialer.clear()
		return err
	}
	return nil
}

// start starts a test with plan over dial; release runs when it ends.
func (t *Test) start(plan Plan, carrier Carrier, dial Dialer, release func()) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done != nil {
		select {
		case <-t.done:
		default:
			return ErrRunning
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := newRunner(plan, carrier, dial)
	done := make(chan struct{})
	t.runner, t.cancel, t.done = r, cancel, done
	go func() {
		defer close(done)
		defer release()
		defer cancel()
		r.run(ctx)
	}()
	return nil
}

// Snapshot returns the current state: PhaseIdle before the first Start,
// then the running or last test's.
func (t *Test) Snapshot() Snapshot {
	t.mu.Lock()
	r := t.runner
	t.mu.Unlock()
	if r == nil {
		return newSnapshot(StandardPlan(), "")
	}
	return r.snapshot()
}

// Stop ends a running test at once: its state becomes PhaseStopped with
// every result so far, and nothing changes it afterwards; its requests and
// connections are cancelled and closed in the background. It does nothing
// when no test runs.
func (t *Test) Stop() {
	t.mu.Lock()
	r, cancel := t.runner, t.cancel
	t.mu.Unlock()
	if r == nil {
		return
	}
	r.stop()
	cancel()
}

// Wait waits until the current test, if any, has ended and closed its
// connections.
func (t *Test) Wait() {
	t.mu.Lock()
	done := t.done
	t.mu.Unlock()
	if done != nil {
		<-done
	}
}
