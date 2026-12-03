package speedtest

import (
	"errors"
	"fmt"
	"time"
)

// Phase is where a test is: idle, then latency, download and upload, then
// finished, stopped or failed. The values are the case names of SPEC10's
// SpeedTestPhase.
type Phase string

const (
	PhaseIdle     Phase = "idle"
	PhaseLatency  Phase = "latency"
	PhaseDownload Phase = "download"
	PhaseUpload   Phase = "upload"
	PhaseFinished Phase = "finished"
	PhaseStopped  Phase = "stopped"
	PhaseFailed   Phase = "failed"
)

// Direction is download or upload.
type Direction int

const (
	Download Direction = iota + 1
	Upload
)

// Sample is one throughput sample: the rate over one window.
type Sample struct {
	// Time is the seconds since the phase's first byte, at the end of the
	// window.
	Time float64 `json:"time"`
	Mbps float64 `json:"mbps"`
}

// DirectionResult is one direction, in the shape of SPEC10's
// SpeedDirectionResult. Missing values are null in JSON.
type DirectionResult struct {
	Samples []Sample `json:"samples"`
	// Reading is what the big number shows: the latest sample until there
	// are 3, then the p90 of the samples so far; once the phase ends, the
	// final value (FinalReading).
	Reading *float64 `json:"reading"`
	// P90 is the 「第 90 百分位」 line: nil until there are 5 samples, then
	// equal to Reading.
	P90 *float64 `json:"p90"`
	// LoadedLatencyMs and LoadedJitterMs are the median round trip while
	// this direction ran, and their jitter; set when the phase ends.
	LoadedLatencyMs *float64 `json:"loadedLatencyMs"`
	LoadedJitterMs  *float64 `json:"loadedJitterMs"`
	// PlannedDuration is the chart's fixed x-domain, in seconds.
	PlannedDuration float64 `json:"plannedDuration"`
}

// Snapshot is a test's state, in the shape of SPEC10's SpeedTestSnapshot
// without packet loss. Its JSON is
//
//	{"phase":"download","progress":0.31,"latencyMs":38.2,"jitterMs":1.9,
//	 "download":{…},"upload":{…},"bytesUsed":1234567,"limitedByDataMode":false,
//	 "carrier":"https3","error":"busy","retryAfter":0}
//
// with null for a value not measured, and error and retryAfter only when
// the phase is failed.
type Snapshot struct {
	Phase Phase `json:"phase"`
	// Progress is 0 to 1 over latency, download and upload, for the ring.
	Progress float64 `json:"progress"`
	// LatencyMs and JitterMs are the idle round trip (median) and jitter,
	// set when the latency phase ends.
	LatencyMs *float64        `json:"latencyMs"`
	JitterMs  *float64        `json:"jitterMs"`
	Download  DirectionResult `json:"download"`
	Upload    DirectionResult `json:"upload"`
	// BytesUsed counts the payload bytes this test received and sent.
	BytesUsed int64 `json:"bytesUsed"`
	// LimitedByDataMode is true when the lower caps of an expensive or
	// constrained path applied.
	LimitedByDataMode bool `json:"limitedByDataMode"`
	// Carrier is the protocol the test ran over: "https3" or "tcp".
	Carrier Carrier `json:"carrier"`
	// Error says why the test failed (PhaseFailed).
	Error ErrorCode `json:"error,omitempty"`
	// RetryAfter is, for ErrBudget, the whole seconds until the relay
	// accepts this key's tests again.
	RetryAfter int64 `json:"retryAfter,omitempty"`
}

// newSnapshot returns the state before any test: empty charts, no values.
func newSnapshot(plan Plan, carrier Carrier) Snapshot {
	duration := plan.PhaseDuration.Seconds()
	return Snapshot{
		Phase:             PhaseIdle,
		Download:          DirectionResult{Samples: []Sample{}, PlannedDuration: duration},
		Upload:            DirectionResult{Samples: []Sample{}, PlannedDuration: duration},
		LimitedByDataMode: plan.LimitedByDataMode,
		Carrier:           carrier,
	}
}

// clone returns a copy that shares nothing with s.
func (s Snapshot) clone() Snapshot {
	s.Download = s.Download.clone()
	s.Upload = s.Upload.clone()
	s.LatencyMs, s.JitterMs = cloneValue(s.LatencyMs), cloneValue(s.JitterMs)
	return s
}

func (d DirectionResult) clone() DirectionResult {
	d.Samples = append([]Sample{}, d.Samples...)
	d.Reading, d.P90 = cloneValue(d.Reading), cloneValue(d.P90)
	d.LoadedLatencyMs, d.LoadedJitterMs = cloneValue(d.LoadedLatencyMs), cloneValue(d.LoadedJitterMs)
	return d
}

func cloneValue(v *float64) *float64 {
	if v == nil {
		return nil
	}
	value := *v
	return &value
}

// value returns v as a JSON value: nil unless ok and finite.
func value(v float64, ok bool) *float64 {
	if !ok || !isFinite(v) {
		return nil
	}
	return &v
}

// append adds the samples of windows that closed and updates the live
// reading and the p90 line.
func (d *DirectionResult) append(samples []Sample) {
	if len(samples) == 0 {
		return
	}
	d.Samples = append(d.Samples, samples...)
	d.Reading = value(LiveReading(d.Samples))
	d.P90 = nil
	if len(d.Samples) >= SamplesForLine {
		d.P90 = cloneValue(d.Reading)
	}
}

// finish makes the reading the final value; the line follows it.
func (d *DirectionResult) finish(slowStart float64) {
	d.Reading = value(FinalReading(d.Samples, slowStart))
	d.P90 = nil
	if len(d.Samples) >= SamplesForLine {
		d.P90 = cloneValue(d.Reading)
	}
}

// ErrorCode says why a test failed.
type ErrorCode string

const (
	// ErrUnsupported: the relay does not serve the speed test routes. It is
	// older, or has them disabled, and answered with its decoy.
	ErrUnsupported ErrorCode = "unsupported"
	// ErrUnreachable: no connection to the relay, or no answer in time.
	ErrUnreachable ErrorCode = "unreachable"
	// ErrPinMismatch: the relay's certificate does not match the pin.
	ErrPinMismatch ErrorCode = "pin"
	// ErrTLS: another TLS failure, such as an untrusted certificate.
	ErrTLS ErrorCode = "tls"
	// ErrBusy: the relay already runs two speed test requests of this key,
	// for example a test from another device with the same key.
	ErrBusy ErrorCode = "busy"
	// ErrBudget: the key used up its hourly speed test budget; see
	// Error.RetryAfter.
	ErrBudget ErrorCode = "budget"
	// ErrProtocol: an answer that does not follow the protocol.
	ErrProtocol ErrorCode = "protocol"
)

// Error is a failed test's error.
type Error struct {
	Code ErrorCode
	// RetryAfter is the relay's Retry-After for ErrBudget.
	RetryAfter time.Duration
}

func (e *Error) Error() string { return fmt.Sprintf("speedtest: %s", e.Code) }

// codeOf returns the code of err, or ErrUnreachable.
func codeOf(err error) (ErrorCode, time.Duration) {
	var speedErr *Error
	if errors.As(err, &speedErr) && speedErr.Code != "" {
		return speedErr.Code, speedErr.RetryAfter
	}
	return ErrUnreachable, 0
}
