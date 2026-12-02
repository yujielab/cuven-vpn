package speedtest

import "time"

// state is one test's working state: the snapshot, and what it is computed
// from, as SpeedTestState.swift without packet loss. Pure; the runner holds
// it under a lock, and every call that takes a time gets it from the same
// monotonic clock, in seconds.
//
// Values appear when they are ready: latency and jitter when the latency
// phase ends, a direction's loaded latency and final reading when that phase
// ends. Stopping or failing keeps everything measured so far and fills in the
// latency figures of the phase it interrupts. After that the state is closed:
// later writes change nothing, so no measurement moves after a stop.
type state struct {
	snapshot Snapshot
	plan     Plan
	closed   bool

	latencyRequestsDone int
	latencySamples      []float64
	latencyEnded        bool
	direction           Direction // Zero between directions.
	meter               DirectionMeter
	loadedSamples       []float64
}

func newState(plan Plan, carrier Carrier) *state {
	s := &state{plan: plan, snapshot: newSnapshot(plan, carrier)}
	s.snapshot.Phase = PhaseLatency
	return s
}

// recordLatency notes that one ping of the latency phase finished; ok is
// false when it gives no sample (the discarded first ping, or a failure).
func (s *state) recordLatency(ms float64, ok bool) {
	if s.closed {
		return
	}
	s.latencyRequestsDone++
	if ok && isFinite(ms) {
		s.latencySamples = append(s.latencySamples, ms)
	}
	s.moveProgress(float64(s.latencyRequestsDone) / float64(max(1, s.plan.LatencyRequests)))
}

func (s *state) endLatency() {
	if !s.closed {
		s.publishLatency()
	}
}

func (s *state) beginDirection(d Direction) {
	if s.closed {
		return
	}
	s.direction = d
	s.meter = s.plan.meter(d)
	s.loadedSamples = nil
	s.snapshot.Phase = PhaseDownload
	if d == Upload {
		s.snapshot.Phase = PhaseUpload
	}
	s.moveProgress(0)
}

// meterDone reports whether the current direction is over, by time or at
// the cap.
func (s *state) meterDone() bool { return s.direction == 0 || s.meter.Done() }

// meterRemaining returns the bytes left under the current direction's cap.
func (s *state) meterRemaining() int64 {
	if s.direction == 0 {
		return 0
	}
	return s.meter.Remaining()
}

// meterBegun reports whether the current direction's first byte has
// arrived (or been sent).
func (s *state) meterBegun() bool { return s.direction != 0 && s.meter.Begun() }

// recordBytes notes payload bytes of the current direction at now and
// reports whether the phase is over.
func (s *state) recordBytes(count int64, now float64) bool {
	if s.closed || s.direction == 0 {
		return true
	}
	samples := s.meter.Record(count, now)
	s.snapshot.BytesUsed += max(0, count)
	s.appendSamples(samples, now)
	return s.meter.Done()
}

// tick closes windows during a stall and ends the phase on time; it reports
// whether the phase is over.
func (s *state) tick(now float64) bool {
	if s.closed || s.direction == 0 {
		return true
	}
	s.appendSamples(s.meter.Advance(now), now)
	return s.meter.Done()
}

// finishMeter ends the current direction early: no further request fits
// under the cap.
func (s *state) finishMeter(now float64) {
	if s.closed || s.direction == 0 {
		return
	}
	s.appendSamples(s.meter.Finish(now), now)
}

// recordLoadedLatency adds a round trip on the second connection while the
// current direction runs.
func (s *state) recordLoadedLatency(ms float64) {
	if s.closed || s.direction == 0 || !isFinite(ms) {
		return
	}
	s.loadedSamples = append(s.loadedSamples, ms)
}

// endDirection publishes the current direction's final reading and loaded
// latency.
func (s *state) endDirection() {
	if s.closed || s.direction == 0 {
		return
	}
	s.result(s.direction).finish(s.plan.SlowStart.Seconds())
	s.publishLoadedLatency()
	s.direction = 0
}

func (s *state) finish() {
	if s.closed {
		return
	}
	s.snapshot.Phase = PhaseFinished
	s.snapshot.Progress = 1
	s.closed = true
}

// close ends the test: stopped when code is empty, otherwise failed. Every
// measurement so far stays.
func (s *state) close(code ErrorCode, retryAfter time.Duration) {
	if s.closed {
		return
	}
	if !s.latencyEnded {
		s.publishLatency()
	}
	if s.direction != 0 {
		s.publishLoadedLatency()
	}
	s.snapshot.Phase = PhaseStopped
	if code != "" {
		s.snapshot.Phase = PhaseFailed
		s.snapshot.Error = code
		if retryAfter > 0 {
			s.snapshot.RetryAfter = int64((retryAfter + time.Second - 1) / time.Second)
		}
	}
	s.closed = true
}

func (s *state) appendSamples(samples []Sample, now float64) {
	s.result(s.direction).append(samples)
	s.moveProgress(s.meter.Fraction(now))
}

func (s *state) publishLatency() {
	s.latencyEnded = true
	s.snapshot.LatencyMs = value(Median(s.latencySamples))
	s.snapshot.JitterMs = value(Jitter(s.latencySamples))
}

func (s *state) publishLoadedLatency() {
	result := s.result(s.direction)
	result.LoadedLatencyMs = value(Median(s.loadedSamples))
	result.LoadedJitterMs = value(Jitter(s.loadedSamples))
}

func (s *state) result(d Direction) *DirectionResult {
	if d == Upload {
		return &s.snapshot.Upload
	}
	return &s.snapshot.Download
}

// moveProgress moves the progress; it never moves back.
func (s *state) moveProgress(fraction float64) {
	if value, ok := progress(s.snapshot.Phase, fraction); ok {
		s.snapshot.Progress = max(s.snapshot.Progress, value)
	}
}
