package speedtest

// ThroughputWindow turns bytes and their arrival times into throughput
// samples, as ios/App/SpeedTest/ThroughputWindow.swift. Pure: the caller
// passes a monotonic clock time, in seconds, with every call.
//
// Time zero is the first byte. The first sample covers the transfer from
// there until at least WindowLength seconds and MinimumFirstBytes bytes have
// passed; every later sample covers one window of WindowLength seconds.
// Windows close exactly at their end: bytes that arrive at or after a
// window's end belong to the next one, so a late clock tick never moves bytes
// between samples. A window without bytes (a stall) is a sample of 0 Mbps.
type ThroughputWindow struct {
	WindowLength      float64
	MinimumFirstBytes int64

	origin       float64 // Clock time of the first byte, once hasOrigin.
	hasOrigin    bool
	totalBytes   int64
	windowStart  float64 // The open window, in seconds since origin.
	windowBytes  int64
	firstEmitted bool
	latest       float64 // The latest time seen since origin; it never runs backwards.
}

// shortestFirstShare is the shortest share of a window that still makes a
// sample when the phase ends before the first sample.
const shortestFirstShare = 0.2

// NewThroughputWindow returns a window of windowLength seconds whose first
// sample needs minimumFirstBytes.
func NewThroughputWindow(windowLength float64, minimumFirstBytes int64) ThroughputWindow {
	return ThroughputWindow{WindowLength: windowLength, MinimumFirstBytes: minimumFirstBytes}
}

// Origin returns the clock time of the first byte; false before it.
func (w *ThroughputWindow) Origin() (float64, bool) { return w.origin, w.hasOrigin }

// TotalBytes returns the bytes recorded.
func (w *ThroughputWindow) TotalBytes() int64 { return w.totalBytes }

// Elapsed returns the seconds since the first byte; 0 before it.
func (w *ThroughputWindow) Elapsed(now float64) float64 {
	if !w.hasOrigin {
		return 0
	}
	return max(w.latest, now-w.origin)
}

// Record records bytes that arrived at now and returns the samples of the
// windows that closed.
func (w *ThroughputWindow) Record(bytes int64, now float64) []Sample {
	if bytes <= 0 {
		return w.Advance(now)
	}
	if !w.hasOrigin {
		w.origin, w.hasOrigin = now, true
		w.totalBytes = bytes
		w.windowBytes = bytes
		return nil
	}
	time := w.moveClock(now)
	samples := w.close(time)
	w.windowBytes += bytes
	w.totalBytes += bytes
	if !w.firstEmitted && time >= w.WindowLength && w.windowBytes >= w.MinimumFirstBytes {
		// The bytes reached the minimum after the first window: the first
		// sample ends here.
		samples = append(samples, w.emit(time))
	}
	return samples
}

// Advance closes the windows that ended by now.
func (w *ThroughputWindow) Advance(now float64) []Sample {
	if !w.hasOrigin {
		return nil
	}
	return w.close(w.moveClock(now))
}

// Finish ends the phase at now: it closes the windows that ended, then the
// open one when it covers at least half a window (before the first sample:
// when it has bytes and covers shortestFirstShare of a window).
func (w *ThroughputWindow) Finish(now float64) []Sample {
	if !w.hasOrigin {
		return nil
	}
	time := w.moveClock(now)
	samples := w.close(time)
	span := time - w.windowStart
	long := w.windowBytes > 0 && span >= w.WindowLength*shortestFirstShare
	if w.firstEmitted {
		long = span >= w.WindowLength/2
	}
	if long {
		samples = append(samples, w.emit(time))
	}
	return samples
}

func (w *ThroughputWindow) moveClock(now float64) float64 {
	if !w.hasOrigin {
		return 0
	}
	w.latest = max(w.latest, now-w.origin)
	return w.latest
}

func (w *ThroughputWindow) close(time float64) []Sample {
	var samples []Sample
	if !w.firstEmitted {
		// Every byte so far arrived before time. If they already reached
		// the minimum, they did so within the first window (Record closes
		// it otherwise), so it ends on time.
		if time < w.WindowLength || w.windowBytes < w.MinimumFirstBytes {
			return samples
		}
		samples = append(samples, w.emit(w.WindowLength))
	}
	for time >= w.windowStart+w.WindowLength {
		samples = append(samples, w.emit(w.windowStart+w.WindowLength))
	}
	return samples
}

func (w *ThroughputWindow) emit(end float64) Sample {
	span := end - w.windowStart
	var rate float64
	if span > 0 {
		rate = float64(w.windowBytes) * 8 / span / 1_000_000
	}
	w.windowStart = end
	w.windowBytes = 0
	w.firstEmitted = true
	return Sample{Time: end, Mbps: rate}
}

// DirectionMeter is one direction's transfer, as DirectionMeter in
// ThroughputWindow.swift: it counts payload bytes against the data cap,
// turns them into samples, and says when the phase is over: Duration seconds
// after the first byte, or at the cap. Bytes that arrive after that still
// count toward the data used.
type DirectionMeter struct {
	Duration float64
	Cap      int64
	window   ThroughputWindow
	bytes    int64
	done     bool
}

// NewDirectionMeter returns the meter of a phase of duration seconds.
func NewDirectionMeter(duration float64, cap int64, windowLength float64, minimumFirstBytes int64) DirectionMeter {
	return DirectionMeter{Duration: duration, Cap: cap, window: NewThroughputWindow(windowLength, minimumFirstBytes)}
}

// Done reports whether the phase is over.
func (m *DirectionMeter) Done() bool { return m.done }

// Bytes returns every payload byte counted, including those after the end.
func (m *DirectionMeter) Bytes() int64 { return m.bytes }

// Begun reports whether the first byte has arrived (or been sent).
func (m *DirectionMeter) Begun() bool { return m.window.hasOrigin }

// Remaining returns the bytes left under the cap.
func (m *DirectionMeter) Remaining() int64 { return max(0, m.Cap-m.bytes) }

// Fraction returns how far the phase is, 0 to 1: by time since the first
// byte or by the cap, whichever is further.
func (m *DirectionMeter) Fraction(now float64) float64 {
	if m.done {
		return 1
	}
	byTime, byCap := 1.0, 1.0
	if m.Duration > 0 {
		byTime = m.window.Elapsed(now) / m.Duration
	}
	if m.Cap > 0 {
		byCap = float64(m.bytes) / float64(m.Cap)
	}
	return min(1, max(byTime, byCap))
}

// Record records bytes that arrived at now and returns new samples.
func (m *DirectionMeter) Record(count int64, now float64) []Sample {
	if count <= 0 {
		return m.Advance(now)
	}
	m.bytes += count
	if m.done {
		return nil
	}
	if end, ok := m.endTime(); ok && now >= end {
		// These bytes came after the phase's end: they count as used, not
		// as throughput.
		m.done = true
		return m.window.Finish(end)
	}
	samples := m.window.Record(count, now)
	if m.bytes >= m.Cap {
		m.done = true
		samples = append(samples, m.window.Finish(now)...)
	}
	return samples
}

// Advance closes windows on the clock, and ends the phase when its time is
// over.
func (m *DirectionMeter) Advance(now float64) []Sample {
	if m.done {
		return nil
	}
	if end, ok := m.endTime(); ok && now >= end {
		m.done = true
		return m.window.Finish(end)
	}
	return m.window.Advance(now)
}

// Finish ends the phase at now (no request fits under the cap any more).
func (m *DirectionMeter) Finish(now float64) []Sample {
	if m.done {
		return nil
	}
	m.done = true
	if end, ok := m.endTime(); ok {
		now = min(end, now)
	}
	return m.window.Finish(now)
}

// endTime returns the clock time at which the phase is over; false before
// the first byte.
func (m *DirectionMeter) endTime() (float64, bool) {
	origin, ok := m.window.Origin()
	return origin + m.Duration, ok
}

// SizeLadder sizes the requests of one direction, as SizeLadder.swift.
// Requests are sequential; after one finishes in under StepUpBelow seconds
// the next is one step larger, otherwise the size stays. It steps down only
// when the relay refuses a size (Refuse), and then never goes back up.
type SizeLadder struct {
	Steps       []int64
	StepUpBelow float64
	index       int
	ceiling     int
}

// NewSizeLadder returns a ladder of steps (positive, smallest first).
func NewSizeLadder(steps []int64, stepUpBelow float64) SizeLadder {
	return SizeLadder{Steps: steps, StepUpBelow: stepUpBelow, ceiling: len(steps) - 1}
}

// Current returns the current step.
func (l *SizeLadder) Current() int64 { return l.Steps[l.index] }

// NextSize returns the next request's size with remaining bytes left under
// the data cap: the current step, or less near the cap. False when nothing
// is left.
func (l *SizeLadder) NextSize(remaining int64) (int64, bool) {
	if remaining <= 0 || len(l.Steps) == 0 {
		return 0, false
	}
	return min(l.Current(), remaining), true
}

// Record notes that a request finished after duration seconds.
func (l *SizeLadder) Record(duration float64) {
	if duration < l.StepUpBelow && l.index < l.ceiling {
		l.index++
	}
}

// Refuse notes that the relay refused the current size: the ladder goes one
// step down and stays at or below it. It returns false when there is no
// smaller step.
func (l *SizeLadder) Refuse() bool {
	if l.index == 0 {
		return false
	}
	l.index--
	l.ceiling = l.index
	return true
}
