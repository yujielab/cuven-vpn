package speedtest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

// Client is one connection to the relay's speed test routes.
type Client interface {
	// Ping sends one ping and returns its round trip in milliseconds, less
	// the relay's own time (Server-Timing).
	Ping(ctx context.Context) (float64, error)
	// Download requests n bytes and calls count with every part received.
	Download(ctx context.Context, n int64, count func(int64)) error
	// Upload sends n bytes and calls count with every part handed to the
	// connection.
	Upload(ctx context.Context, n int64, count func(int64)) error
	// Close closes the connection.
	Close()
}

// Dialer opens a connection to the relay.
type Dialer func(ctx context.Context) (Client, error)

// errSizeRefused is a transfer the relay refused for its size (413): the
// ladder steps down.
var errSizeRefused = errors.New("speedtest: the relay refused the size")

// runner runs one test (SPEC10 §2 without packet loss) and writes every
// result into its state, as SpeedTestRunner.swift does.
//
// Order: unloaded latency, download (with loaded latency), upload (with
// loaded latency). A phase that cannot reach the relay fails the test and
// keeps the results so far.
type runner struct {
	plan  Plan
	dial  Dialer
	start time.Time // The monotonic clock's zero.

	mu    sync.Mutex
	state *state
	// transfer cancels the request in progress; nil between requests.
	transfer context.CancelFunc
}

func newRunner(plan Plan, carrier Carrier, dial Dialer) *runner {
	return &runner{plan: plan, dial: dial, start: time.Now(), state: newState(plan, carrier)}
}

// now returns the monotonic clock in seconds.
func (r *runner) now() float64 { return time.Since(r.start).Seconds() }

func (r *runner) update(f func(*state)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f(r.state)
}

func (r *runner) snapshot() Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state.snapshot.clone()
}

// stop closes the state as stopped and cancels the transfer in progress.
// The caller cancels the run's context.
func (r *runner) stop() {
	r.mu.Lock()
	r.state.close("", 0)
	cancel := r.transfer
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// run runs the test to its end. A failure closes the state with its code;
// after a stop, which closed it already, nothing changes.
func (r *runner) run(ctx context.Context) {
	err := r.measure(ctx)
	r.update(func(s *state) {
		if err == nil {
			s.finish()
		} else if ctx.Err() == nil {
			s.close(codeOf(err))
		}
	})
}

func (r *runner) measure(ctx context.Context) error {
	main, err := r.connect(ctx)
	if err != nil {
		return err
	}
	defer main.Close()
	if err := r.measureLatency(ctx, main); err != nil {
		return err
	}
	if err := r.measureDirection(ctx, Download, main); err != nil {
		return err
	}
	return r.measureDirection(ctx, Upload, main)
}

// connect dials within the request timeout.
func (r *runner) connect(ctx context.Context) (Client, error) {
	ctx, cancel := context.WithTimeout(ctx, r.plan.RequestTimeout)
	defer cancel()
	return r.dial(ctx)
}

// ping sends one ping within the request timeout.
func (r *runner) ping(ctx context.Context, client Client) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, r.plan.RequestTimeout)
	defer cancel()
	return client.Ping(ctx)
}

// measureLatency sends the latency phase's pings on the warm connection.
// The first pays for the connection's setup and is not counted. A failed
// first ping fails the phase, and so does the LatencyFailureLimit-th
// failure; an older relay, which answers with its decoy, fails it at once.
func (r *runner) measureLatency(ctx context.Context, client Client) error {
	var succeeded, failed int
	for i := range r.plan.LatencyRequests {
		if err := ctx.Err(); err != nil {
			return err
		}
		ms, err := r.ping(ctx, client)
		if err != nil {
			failed++
			code, _ := codeOf(err)
			if succeeded == 0 || failed >= r.plan.LatencyFailureLimit || code == ErrUnsupported || ctx.Err() != nil {
				return err
			}
			r.update(func(s *state) { s.recordLatency(0, false) })
			continue
		}
		succeeded++
		r.update(func(s *state) { s.recordLatency(ms, i != 0) })
	}
	r.update((*state).endLatency)
	return nil
}

// measureDirection runs one direction: sequential transfers on the main
// connection, a ping every LoadedLatencyInterval on a second connection, and
// a clock that closes windows and ends the phase on time.
func (r *runner) measureDirection(ctx context.Context, d Direction, client Client) error {
	r.update(func(s *state) { s.beginDirection(d) })
	phase, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	workers.Go(func() { r.probeLoadedLatency(phase) })
	workers.Go(func() { r.runClock(phase) })
	err := r.transferLoop(ctx, d, client)
	cancel()
	workers.Wait()
	if err != nil {
		return err
	}
	r.update((*state).endDirection)
	return nil
}

// transferLoop sends sequential requests sized by the ladder until the
// meter says the phase is over.
func (r *runner) transferLoop(ctx context.Context, d Direction, client Client) error {
	ladder := r.plan.ladder(d)
	started := r.now()
	var last error
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var done, begun bool
		var remaining int64
		r.update(func(s *state) { done, remaining, begun = s.meterDone(), s.meterRemaining(), s.meterBegun() })
		if done {
			return nil
		}
		// Requests that end without a byte must not go on forever.
		if !begun && r.now()-started > r.plan.RequestTimeout.Seconds() {
			if code, _ := codeOf(last); last != nil && code == ErrBusy {
				return last
			}
			return &Error{Code: ErrUnreachable}
		}
		size, ok := ladder.NextSize(remaining)
		if !ok {
			r.update(func(s *state) { s.finishMeter(r.now()) })
			return nil
		}
		requestStarted := r.now()
		err := r.transferOnce(ctx, d, size, client, begun)
		if err == nil {
			ladder.Record(r.now() - requestStarted)
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.update(func(s *state) { done = s.meterDone() })
		if done {
			// The clock or the cap ended the phase during the request.
			return nil
		}
		last = err
		switch code, _ := codeOf(err); {
		case errors.Is(err, errSizeRefused):
			if !ladder.Refuse() {
				return &Error{Code: ErrProtocol}
			}
		case code == ErrBusy:
			// The previous phase's cancelled transfer may still count at
			// the relay for a round trip.
			if !sleep(ctx, r.plan.BusyRetry) {
				return ctx.Err()
			}
		default:
			return err
		}
	}
}

// transferOnce runs one request. Until the phase's first byte it is bounded
// by the request timeout, like URLSession's timeoutIntervalForRequest: a
// request that has not begun the phase by then fails as unreachable. After
// the first byte the meter ends the phase on time. Bytes the connection
// reads or delivers after the request ended are not counted.
func (r *runner) transferOnce(ctx context.Context, d Direction, size int64, client Client, begun bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var timedOut atomic.Bool
	if !begun {
		timer := time.AfterFunc(r.plan.RequestTimeout, func() {
			var begun bool
			r.update(func(s *state) { begun = s.meterBegun() })
			if !begun {
				timedOut.Store(true)
				cancel()
			}
		})
		defer timer.Stop()
	}
	r.mu.Lock()
	if r.state.closed {
		r.mu.Unlock()
		return context.Canceled
	}
	r.transfer = cancel
	r.mu.Unlock()
	var active atomic.Bool
	active.Store(true)
	defer func() {
		active.Store(false)
		r.mu.Lock()
		r.transfer = nil
		r.mu.Unlock()
	}()
	count := func(n int64) {
		if !active.Load() {
			return
		}
		var done bool
		r.update(func(s *state) { done = s.recordBytes(n, r.now()) })
		if done {
			cancel()
		}
	}
	var err error
	if d == Download {
		err = client.Download(ctx, size, count)
	} else {
		err = client.Upload(ctx, size, count)
	}
	if err != nil && timedOut.Load() {
		return &Error{Code: ErrUnreachable}
	}
	return err
}

// cancelTransfer cancels the request in progress, if any.
func (r *runner) cancelTransfer() {
	r.mu.Lock()
	cancel := r.transfer
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// runClock closes windows while data stalls, moves the progress, and ends
// the phase on time.
func (r *runner) runClock(ctx context.Context) {
	ticker := time.NewTicker(r.plan.Tick)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var done bool
		r.update(func(s *state) { done = s.tick(r.now()) })
		if done {
			r.cancelTransfer()
			return
		}
	}
}

// probeLoadedLatency pings every LoadedLatencyInterval on a second
// connection while the direction runs. The connection's first ping is not
// counted; errors are skipped.
func (r *runner) probeLoadedLatency(ctx context.Context) {
	prober, err := r.connect(ctx)
	if err != nil {
		return
	}
	defer prober.Close()
	first := true
	for ctx.Err() == nil {
		started := time.Now()
		ms, err := r.ping(ctx, prober)
		if err == nil && !first && ctx.Err() == nil {
			r.update(func(s *state) { s.recordLoadedLatency(ms) })
		}
		first = false
		if !sleep(ctx, r.plan.LoadedLatencyInterval-time.Since(started)) {
			return
		}
	}
}

// sleep waits for d, and reports false when ctx ends first.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}
