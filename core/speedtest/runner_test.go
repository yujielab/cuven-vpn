package speedtest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// quickPlan is StandardPlan with times short enough for tests.
func quickPlan() Plan {
	plan := StandardPlan()
	plan.LatencyRequests = 6
	plan.LoadedLatencyInterval = 40 * time.Millisecond
	plan.PhaseDuration = 600 * time.Millisecond
	plan.SampleWindow = 100 * time.Millisecond
	plan.MinimumFirstSampleBytes = 1000
	plan.SlowStart = 200 * time.Millisecond
	plan.StepUpBelow = 150 * time.Millisecond
	plan.RequestTimeout = 2 * time.Second
	plan.Tick = 10 * time.Millisecond
	plan.BusyRetry = 10 * time.Millisecond
	return plan
}

// fakeRelay is a relay in memory: its connections deliver bytes at a fixed
// rate and answer pings with fixed latencies.
type fakeRelay struct {
	mu sync.Mutex
	// pings are the latencies of the next pings, in order; the last
	// repeats.
	pings []float64
	// pingErr fails every ping from pingFail on (counting from 1); 0 never.
	pingErr  error
	pingFail int
	pinged   int
	// transferErr answers transfers, counted from 1, up to transferFails.
	transferErr   func(size int64) error
	transferFails int
	transfers     int
	// uploadErr fails every upload.
	uploadErr error
	// firstDelay passes before a transfer's first byte.
	firstDelay time.Duration
	// chunk bytes every interval.
	chunk    int64
	interval time.Duration
	dials    atomic.Int32
	open     atomic.Int32
}

func (f *fakeRelay) dial(ctx context.Context) (Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.dials.Add(1)
	f.open.Add(1)
	return &fakeClient{relay: f}, nil
}

type fakeClient struct {
	relay  *fakeRelay
	closed sync.Once
}

func (c *fakeClient) Close() { c.closed.Do(func() { c.relay.open.Add(-1) }) }

func (c *fakeClient) Ping(ctx context.Context) (float64, error) {
	f := c.relay
	f.mu.Lock()
	f.pinged++
	n := f.pinged
	ms := f.pings[min(n, len(f.pings))-1]
	err := f.pingErr
	fail := f.pingFail != 0 && n >= f.pingFail
	f.mu.Unlock()
	if fail {
		return 0, err
	}
	if !sleep(ctx, time.Millisecond) {
		return 0, ctx.Err()
	}
	return ms, nil
}

func (c *fakeClient) transfer(ctx context.Context, n int64, count func(int64)) error {
	f := c.relay
	f.mu.Lock()
	f.transfers++
	var err error
	if f.transferErr != nil && f.transfers <= f.transferFails {
		err = f.transferErr(n)
	}
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if !sleep(ctx, f.firstDelay) {
		return ctx.Err()
	}
	for sent := int64(0); sent < n; {
		if !sleep(ctx, f.interval) {
			return ctx.Err()
		}
		part := min(f.chunk, n-sent)
		count(part)
		sent += part
	}
	return nil
}

func (c *fakeClient) Download(ctx context.Context, n int64, count func(int64)) error {
	return c.transfer(ctx, n, count)
}

func (c *fakeClient) Upload(ctx context.Context, n int64, count func(int64)) error {
	if c.relay.uploadErr != nil {
		return c.relay.uploadErr
	}
	return c.transfer(ctx, n, count)
}

func newFakeRelay() *fakeRelay {
	// 100 kB every 2 ms: about 400 Mbit/s.
	return &fakeRelay{pings: []float64{50, 10, 14, 10, 14, 10}, chunk: 100_000, interval: 2 * time.Millisecond}
}

// runFake runs one test against f and returns its last snapshot.
func runFake(t *testing.T, f *fakeRelay, plan Plan) Snapshot {
	t.Helper()
	test := New()
	released := make(chan struct{})
	if err := test.start(plan, CarrierHTTPS3, f.dial, func() { close(released) }); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		test.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		test.Stop()
		t.Fatal("the test did not end")
	}
	<-released
	if open := f.open.Load(); open != 0 {
		t.Fatalf("%d connections left open", open)
	}
	return test.Snapshot()
}

func TestRunnerMeasuresEveryPhase(t *testing.T) {
	f := newFakeRelay()
	s := runFake(t, f, quickPlan())
	if s.Phase != PhaseFinished || s.Progress != 1 || s.Error != "" {
		t.Fatalf("phase %s, progress %v, error %q", s.Phase, s.Progress, s.Error)
	}
	// The first ping is not counted: 10 14 10 14 10.
	if s.LatencyMs == nil || *s.LatencyMs != 10 || s.JitterMs == nil || *s.JitterMs != 4 {
		t.Fatalf("latency %v, jitter %v", s.LatencyMs, s.JitterMs)
	}
	for name, d := range map[string]DirectionResult{"download": s.Download, "upload": s.Upload} {
		if len(d.Samples) < 3 || d.Reading == nil || *d.Reading < 50 || d.PlannedDuration != 0.6 {
			t.Fatalf("%s: %d samples, reading %v", name, len(d.Samples), d.Reading)
		}
		for _, sample := range d.Samples {
			if sample.Time > 0.6+1e-9 {
				t.Fatalf("%s: a sample at %v s", name, sample.Time)
			}
		}
		// The prober's first ping (50 ms) is not counted either.
		if d.LoadedLatencyMs == nil || *d.LoadedLatencyMs > 14 || d.LoadedJitterMs == nil {
			t.Fatalf("%s: loaded latency %v", name, d.LoadedLatencyMs)
		}
	}
	if s.BytesUsed < 1_000_000 {
		t.Fatalf("%d bytes used", s.BytesUsed)
	}
	// The main connection and one prober per direction.
	if dials := f.dials.Load(); dials != 3 {
		t.Fatalf("%d connections", dials)
	}
}

func TestRunnerCaps(t *testing.T) {
	plan := quickPlan()
	plan.DownloadCap, plan.UploadCap = 300_000, 200_000
	plan.PhaseDuration = 5 * time.Second
	// 10 kB every 2 ms, so the cap takes more than a fifth of a window: a
	// shorter transfer gives no sample, as in the app.
	f := newFakeRelay()
	f.chunk = 10_000
	s := runFake(t, f, plan)
	if s.Phase != PhaseFinished || s.BytesUsed != 500_000 {
		t.Fatalf("phase %s, %d bytes used", s.Phase, s.BytesUsed)
	}
	if s.Download.Reading == nil || s.Upload.Reading == nil {
		t.Fatal("no reading at the cap")
	}
}

func TestRunnerLatencyFailures(t *testing.T) {
	// The first ping fails: the test fails at once, with nothing measured.
	f := newFakeRelay()
	f.pingErr, f.pingFail = &Error{Code: ErrUnsupported}, 1
	s := runFake(t, f, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrUnsupported || s.LatencyMs != nil || s.Download.Reading != nil {
		t.Fatalf("%+v", s)
	}
	// Failures after a success fail it at the third: pings 3, 4 and 5.
	f = newFakeRelay()
	f.pingErr, f.pingFail = &Error{Code: ErrUnreachable}, 3
	s = runFake(t, f, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrUnreachable || s.LatencyMs == nil || *s.LatencyMs != 10 {
		t.Fatalf("phase %s, error %s, latency %v", s.Phase, s.Error, s.LatencyMs)
	}
	if f.pinged != 5 {
		t.Fatalf("%d pings", f.pinged)
	}
}

func TestRunnerTransferErrors(t *testing.T) {
	// The relay refuses sizes over 100 kB: the ladder steps back down.
	f := newFakeRelay()
	f.transferFails = 1 << 30
	f.transferErr = func(size int64) error {
		if size > 100_000 {
			return errSizeRefused
		}
		return nil
	}
	if s := runFake(t, f, quickPlan()); s.Phase != PhaseFinished || s.Download.Reading == nil {
		t.Fatalf("refused sizes: phase %s", s.Phase)
	}
	// Busy for the first three transfers: retried.
	f = newFakeRelay()
	f.transferFails = 3
	f.transferErr = func(int64) error { return &Error{Code: ErrBusy} }
	if s := runFake(t, f, quickPlan()); s.Phase != PhaseFinished {
		t.Fatalf("briefly busy: phase %s, error %s", s.Phase, s.Error)
	}
	// Busy for good: the test fails as busy after the request timeout.
	plan := quickPlan()
	plan.RequestTimeout = 300 * time.Millisecond
	f = newFakeRelay()
	f.transferFails = 1 << 30
	f.transferErr = func(int64) error { return &Error{Code: ErrBusy} }
	if s := runFake(t, f, plan); s.Phase != PhaseFailed || s.Error != ErrBusy || s.LatencyMs == nil {
		t.Fatalf("busy: phase %s, error %s", s.Phase, s.Error)
	}
	// Out of budget: the test fails with the wait.
	f = newFakeRelay()
	f.transferFails = 1 << 30
	f.transferErr = func(int64) error { return &Error{Code: ErrBudget, RetryAfter: 90 * time.Second} }
	if s := runFake(t, f, quickPlan()); s.Phase != PhaseFailed || s.Error != ErrBudget || s.RetryAfter != 90 {
		t.Fatalf("budget: phase %s, error %s, retry %d", s.Phase, s.Error, s.RetryAfter)
	}
	// A connection that fails during the upload keeps the download.
	f = newFakeRelay()
	f.uploadErr = &Error{Code: ErrUnreachable}
	s := runFake(t, f, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrUnreachable || s.Download.Reading == nil || s.Download.LoadedLatencyMs == nil {
		t.Fatalf("failed upload: %+v", s)
	}
}

// The request timeout bounds a transfer until the phase's first byte only:
// a slow transfer that has begun is not cut, one that never begins fails
// the test as unreachable.
func TestRunnerRequestTimeout(t *testing.T) {
	plan := quickPlan()
	plan.RequestTimeout = 300 * time.Millisecond
	// 1 kB every 20 ms: the first 100 kB request takes 2 s.
	f := newFakeRelay()
	f.chunk = 1000
	f.interval = 20 * time.Millisecond
	s := runFake(t, f, plan)
	if s.Phase != PhaseFinished || s.Download.Reading == nil || len(s.Download.Samples) < 4 {
		t.Fatalf("slow transfer: phase %s, error %q, %d samples", s.Phase, s.Error, len(s.Download.Samples))
	}
	f = newFakeRelay()
	f.firstDelay = time.Minute
	start := time.Now()
	s = runFake(t, f, plan)
	if s.Phase != PhaseFailed || s.Error != ErrUnreachable || time.Since(start) > 5*time.Second {
		t.Fatalf("no first byte: phase %s, error %q after %v", s.Phase, s.Error, time.Since(start))
	}
}

// Stop ends the test at once; nothing changes afterwards, and every
// connection is closed.
func TestStop(t *testing.T) {
	f := newFakeRelay()
	plan := quickPlan()
	plan.PhaseDuration = 10 * time.Second
	test := New()
	released := make(chan struct{})
	if err := test.start(plan, CarrierTCP, f.dial, func() { close(released) }); err != nil {
		t.Fatal(err)
	}
	if err := test.start(plan, CarrierTCP, f.dial, func() {}); !errors.Is(err, ErrRunning) {
		t.Fatalf("second start: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for test.Snapshot().Phase != PhaseDownload || len(test.Snapshot().Download.Samples) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("the download did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	test.Stop()
	stopped := test.Snapshot()
	if stopped.Phase != PhaseStopped || stopped.Error != "" || stopped.Carrier != CarrierTCP {
		t.Fatalf("phase %s, error %q", stopped.Phase, stopped.Error)
	}
	test.Wait()
	<-released
	time.Sleep(50 * time.Millisecond)
	if after := test.Snapshot(); after.BytesUsed != stopped.BytesUsed || len(after.Download.Samples) != len(stopped.Download.Samples) {
		t.Fatal("the snapshot changed after the stop")
	}
	if f.open.Load() != 0 {
		t.Fatal("connections left open")
	}
	// The interrupted direction keeps its loaded latency; the next test
	// starts afresh.
	if stopped.Download.LoadedLatencyMs == nil || stopped.LatencyMs == nil {
		t.Fatalf("stopped snapshot lost values: %+v", stopped)
	}
	test.Stop()
	if err := test.start(quickPlan(), CarrierHTTPS3, newFakeRelay().dial, func() {}); err != nil {
		t.Fatal(err)
	}
	if s := test.Snapshot(); s.Phase != PhaseLatency || s.BytesUsed != 0 || s.Carrier != CarrierHTTPS3 {
		t.Fatalf("restart: %+v", s)
	}
	test.Stop()
	test.Wait()
	// Before any test: idle.
	if s := New().Snapshot(); s.Phase != PhaseIdle {
		t.Fatalf("new test: %s", s.Phase)
	}
	New().Stop()
}
