// Package speedtest measures the segment from this device to the user's own
// Cuven relay (SPEC11 §5): unloaded latency, download and upload throughput
// with their loaded latency, against the relay's speed test routes
// (cuventransport.SpeedPathForKey), over HTTP/3 or the HTTP/2 carrier port,
// with the relay's certificate pin.
//
// The methodology and its constants are those of the app's Cloudflare speed
// test (SPEC10 §2, ios/App/SpeedTest): 20 sequential pings on a warm
// connection without the first, the median as latency and the mean absolute
// difference of consecutive pings as jitter; sequential transfers sized by a
// ladder for 10 s after the first byte, in 0.5 s throughput windows, read as
// the 90th percentile; and, during each transfer, a ping every 400 ms on a
// second connection for the loaded latency. Packet loss is not measured on
// this segment.
//
// In the app process, while the VPN is up, the connections follow the
// tunnel, so the test measures the phone, the tunnel and the relay: the
// segment Cuven optimises. Results live in memory only.
package speedtest

import "time"

// Plan is everything one test is set to do. StandardPlan is the product;
// tests shrink the times.
type Plan struct {
	// Data caps per test (SPEC10 §2.6), and whether the lower caps of an
	// expensive or constrained path apply.
	DownloadCap       int64
	UploadCap         int64
	LimitedByDataMode bool

	// Latency (§2.1, §2.4).
	LatencyRequests       int
	LoadedLatencyInterval time.Duration
	// LatencyFailureLimit is the number of failed pings after which the
	// latency phase fails; a failed first ping always fails it.
	LatencyFailureLimit int

	// Download and upload (§2.2, §2.3).
	PhaseDuration           time.Duration
	SampleWindow            time.Duration
	MinimumFirstSampleBytes int64
	SlowStart               time.Duration
	DownloadLadder          []int64
	UploadLadder            []int64
	StepUpBelow             time.Duration

	// RequestTimeout bounds a connection's setup, a ping, and a transfer
	// until the phase's first byte (§2.7).
	RequestTimeout time.Duration
	// Tick is how often a direction's clock closes windows and moves the
	// progress.
	Tick time.Duration
	// BusyRetry is the pause before a transfer is retried after the relay
	// answered that the key already runs two requests: the previous
	// transfer, cancelled at the phase's end, may still count there for a
	// round trip.
	BusyRetry time.Duration
}

// The caps on an expensive or constrained path (Low Data Mode).
const (
	LimitedDownloadCap = 50_000_000
	LimitedUploadCap   = 25_000_000
)

// StandardPlan returns the plan of the app's Cloudflare test, with its
// constants.
func StandardPlan() Plan {
	return Plan{
		DownloadCap:             200_000_000,
		UploadCap:               100_000_000,
		LatencyRequests:         20,
		LoadedLatencyInterval:   400 * time.Millisecond,
		LatencyFailureLimit:     3,
		PhaseDuration:           10 * time.Second,
		SampleWindow:            500 * time.Millisecond,
		MinimumFirstSampleBytes: 64_000,
		SlowStart:               time.Second,
		DownloadLadder:          []int64{100_000, 1_000_000, 10_000_000, 25_000_000, 100_000_000},
		UploadLadder:            []int64{100_000, 1_000_000, 10_000_000, 25_000_000, 50_000_000},
		StepUpBelow:             1500 * time.Millisecond,
		RequestTimeout:          10 * time.Second,
		Tick:                    50 * time.Millisecond,
		BusyRetry:               100 * time.Millisecond,
	}
}

// Limited returns p with the caps of an expensive or constrained path when
// limited is true.
func (p Plan) Limited(limited bool) Plan {
	p.LimitedByDataMode = limited
	if limited {
		p.DownloadCap = min(p.DownloadCap, LimitedDownloadCap)
		p.UploadCap = min(p.UploadCap, LimitedUploadCap)
	}
	return p
}

func (p Plan) ladder(d Direction) SizeLadder {
	if d == Download {
		return NewSizeLadder(p.DownloadLadder, p.StepUpBelow.Seconds())
	}
	return NewSizeLadder(p.UploadLadder, p.StepUpBelow.Seconds())
}

func (p Plan) cap(d Direction) int64 {
	if d == Download {
		return p.DownloadCap
	}
	return p.UploadCap
}

func (p Plan) meter(d Direction) DirectionMeter {
	return NewDirectionMeter(p.PhaseDuration.Seconds(), p.cap(d), p.SampleWindow.Seconds(), p.MinimumFirstSampleBytes)
}

// progressWeights are each phase's share of the ring: latency, download,
// upload. They are SPEC10's 0.08, 0.36 and 0.36 without packet loss's 0.20,
// scaled to a sum of 1.
var progressWeights = [3]float64{0.10, 0.45, 0.45}

// progress returns the overall progress, 0 to 1, with fraction (0 to 1) of
// phase done; false for the phases that keep the progress they had.
func progress(phase Phase, fraction float64) (float64, bool) {
	var index int
	switch phase {
	case PhaseIdle:
		return 0, true
	case PhaseFinished:
		return 1, true
	case PhaseLatency:
		index = 0
	case PhaseDownload:
		index = 1
	case PhaseUpload:
		index = 2
	default:
		return 0, false
	}
	var before float64
	for _, weight := range progressWeights[:index] {
		before += weight
	}
	if !isFinite(fraction) {
		fraction = 0
	}
	return min(1, before+progressWeights[index]*min(max(fraction, 0), 1)), true
}
