package speedtest

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The pure logic, ported with the cases of ios/Tests/SpeedTestLogicTests.swift
// so both engines compute the same numbers.

func near(t *testing.T, got, want float64, what string) {
	t.Helper()
	if math.Abs(got-want) > 1e-6*max(1, math.Abs(want)) {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

// mustFor returns a function that unwraps a value that must be present.
func mustFor(t *testing.T) func(float64, bool) float64 {
	return func(v float64, ok bool) float64 {
		t.Helper()
		if !ok {
			t.Fatal("no value")
		}
		return v
	}
}

func TestMedianAndPercentile(t *testing.T) {
	must := mustFor(t)
	if _, ok := Median(nil); ok {
		t.Fatal("median of nothing")
	}
	near(t, must(Median([]float64{3})), 3, "median 3")
	near(t, must(Median([]float64{5, 1, 3})), 3, "median 5 1 3")
	near(t, must(Median([]float64{4, 1, 3, 2})), 2.5, "median 4 1 3 2")
	near(t, must(Median([]float64{1, math.NaN(), 3, math.Inf(1)})), 2, "median without non-finite values")
	near(t, must(P90([]float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10})), 9.1, "p90 1…10")
	near(t, must(P90([]float64{7})), 7, "p90 7")
	near(t, must(P90([]float64{10, 0})), 9, "p90 10 0")
	near(t, must(Percentile([]float64{1, 2, 3}, 0)), 1, "p0")
	near(t, must(Percentile([]float64{1, 2, 3}, 1)), 3, "p100")
	if _, ok := P90([]float64{math.NaN()}); ok {
		t.Fatal("p90 of NaN")
	}
}

func TestJitter(t *testing.T) {
	must := mustFor(t)
	for _, values := range [][]float64{nil, {5}} {
		if _, ok := Jitter(values); ok {
			t.Fatalf("jitter of %v", values)
		}
	}
	near(t, must(Jitter([]float64{10, 12})), 2, "jitter 10 12")
	// |12−10| + |9−12| + |9−9| = 5 over 3 differences, in the order given.
	near(t, must(Jitter([]float64{10, 12, 9, 9})), 5.0/3.0, "jitter 10 12 9 9")
}

func samplesOf(values ...float64) []Sample {
	samples := make([]Sample, len(values))
	for i, v := range values {
		samples[i] = Sample{Time: float64(i+1) * 0.5, Mbps: v}
	}
	return samples
}

func TestReadings(t *testing.T) {
	must := mustFor(t)
	if _, ok := LiveReading(nil); ok {
		t.Fatal("reading without samples")
	}
	near(t, must(LiveReading(samplesOf(5))), 5, "one sample")
	near(t, must(LiveReading(samplesOf(5, 50))), 50, "two samples")
	near(t, must(LiveReading(samplesOf(10, 50, 20))), 44, "three samples")
	samples := []Sample{{0.5, 100}, {1.0, 100}, {1.5, 10}, {2.0, 10}}
	near(t, must(FinalReading(samples, 1)), 10, "final without the first second")
	near(t, must(FinalReading(samples[:2], 1)), 100, "final of a short phase")
	if _, ok := FinalReading(nil, 1); ok {
		t.Fatal("final reading without samples")
	}

	result := DirectionResult{PlannedDuration: 10}
	result.append(nil)
	if result.Reading != nil {
		t.Fatal("reading without samples")
	}
	result.append([]Sample{{0.5, 80}, {1.0, 90}})
	if *result.Reading != 90 || result.P90 != nil {
		t.Fatalf("two samples: reading %v, p90 %v", *result.Reading, result.P90)
	}
	result.append([]Sample{{1.5, 10}, {2.0, 10}, {2.5, 10}})
	if result.P90 == nil || *result.P90 != *result.Reading {
		t.Fatal("no p90 line at 5 samples")
	}
	near(t, *result.Reading, must(P90([]float64{80, 90, 10, 10, 10})), "reading at 5 samples")
	result.finish(1)
	if *result.Reading != 10 || *result.P90 != 10 {
		t.Fatalf("final reading %v", *result.Reading)
	}
}

func TestThroughputWindowFirstSample(t *testing.T) {
	w := NewThroughputWindow(0.5, 64_000)
	if len(w.Record(10_000, 100.0)) != 0 || len(w.Record(10_000, 100.3)) != 0 || len(w.Advance(100.6)) != 0 ||
		len(w.Record(10_000, 100.6)) != 0 {
		t.Fatal("a sample before 64 kB")
	}
	// The bytes reach 64 kB at 0.8 s: the first sample covers 0…0.8 s.
	samples := w.Record(40_000, 100.8)
	if len(samples) != 1 {
		t.Fatalf("samples %v", samples)
	}
	near(t, samples[0].Time, 0.8, "first sample's time")
	near(t, samples[0].Mbps, 70_000*8/0.8/1e6, "first sample's rate")
	if len(w.Record(50_000, 101.0)) != 0 || len(w.Advance(101.25)) != 0 {
		t.Fatal("a sample before the window's end")
	}
	next := w.Advance(101.35)
	if len(next) != 1 {
		t.Fatalf("samples %v", next)
	}
	near(t, next[0].Time, 1.3, "second sample's time")
	near(t, next[0].Mbps, 50_000*8/0.5/1e6, "second sample's rate")
}

func TestThroughputWindowBoundariesAndStalls(t *testing.T) {
	w := NewThroughputWindow(0.5, 1000)
	w.Record(100_000, 0)
	w.Record(100_000, 0.2)
	if got := w.Advance(0.55); !reflect.DeepEqual(got, []Sample{{0.5, 200_000 * 8 / 0.5 / 1e6}}) {
		t.Fatalf("first window %v", got)
	}
	// Bytes that arrive exactly at a window's end belong to the next one.
	if got := w.Record(25_000, 1.0); !reflect.DeepEqual(got, []Sample{{1.0, 0}}) {
		t.Fatalf("stalled window %v", got)
	}
	stall := w.Advance(2.1)
	if len(stall) != 2 || stall[0].Time != 1.5 || stall[1].Time != 2.0 || stall[1].Mbps != 0 {
		t.Fatalf("stall %v", stall)
	}
	near(t, stall[0].Mbps, 25_000*8/0.5/1e6, "window with the late bytes")
	if w.TotalBytes() != 225_000 {
		t.Fatalf("total %d", w.TotalBytes())
	}
	near(t, w.Elapsed(2.1), 2.1, "elapsed")
	// Time never runs backwards.
	if len(w.Advance(1.0)) != 0 {
		t.Fatal("samples from a clock that went back")
	}
	near(t, w.Elapsed(1.0), 2.1, "elapsed after the clock went back")
}

func TestThroughputWindowFinish(t *testing.T) {
	w := NewThroughputWindow(0.5, 1000)
	w.Record(50_000, 0)
	w.Advance(0.5)
	w.Record(10_000, 0.6)
	if got := w.Finish(0.7); len(got) != 0 {
		t.Fatalf("a partial window shorter than half a window: %v", got)
	}
	longer := NewThroughputWindow(0.5, 1000)
	longer.Record(50_000, 0)
	longer.Advance(0.5)
	longer.Record(10_000, 0.6)
	samples := longer.Finish(0.8)
	if len(samples) != 1 {
		t.Fatalf("samples %v", samples)
	}
	near(t, samples[0].Mbps, 10_000*8/0.3/1e6, "partial window's rate")

	// A cap reached in 0.3 s: one sample for the whole transfer.
	fast := NewThroughputWindow(0.5, 64_000)
	fast.Record(1_000_000, 10)
	fast.Record(1_000_000, 10.3)
	samples = fast.Finish(10.3)
	if len(samples) != 1 {
		t.Fatalf("samples %v", samples)
	}
	near(t, samples[0].Time, 0.3, "fast sample's time")
	near(t, samples[0].Mbps, 2_000_000*8/0.3/1e6, "fast sample's rate")
	instant := NewThroughputWindow(0.5, 64_000)
	instant.Record(1_000_000, 10)
	if len(instant.Finish(10.05)) != 0 {
		t.Fatal("a sample of 0.05 s")
	}
	empty := NewThroughputWindow(0.5, 64_000)
	if len(empty.Finish(3)) != 0 || len(empty.Advance(3)) != 0 {
		t.Fatal("a sample without bytes")
	}
	if _, ok := empty.Origin(); ok {
		t.Fatal("origin without bytes")
	}
}

func TestDirectionMeter(t *testing.T) {
	m := NewDirectionMeter(10, 200_000_000, 0.5, 64_000)
	if m.Fraction(50) != 0 {
		t.Fatal("fraction before the first byte")
	}
	var samples []Sample
	// 125 kB every 0.1 s, the last at 9.8 s: 10 Mbps.
	for step := range 99 {
		samples = append(samples, m.Record(125_000, 50+float64(step)*0.1)...)
		if step == 49 {
			near(t, m.Fraction(55), 0.5, "fraction at 5 s")
		}
	}
	if m.Done() {
		t.Fatal("done before 10 s")
	}
	samples = append(samples, m.Advance(60.3)...)
	if !m.Done() || m.Fraction(60.3) != 1 || len(samples) != 20 {
		t.Fatalf("done %v, %d samples", m.Done(), len(samples))
	}
	near(t, samples[19].Time, 10, "last window's end")
	near(t, samples[5].Mbps, 10, "rate")
	before := m.Bytes()
	if len(m.Record(1000, 60.4)) != 0 || m.Bytes() != before+1000 {
		t.Fatal("bytes after the end")
	}

	capped := NewDirectionMeter(10, 1_000_000, 0.5, 64_000)
	capped.Record(400_000, 0)
	if capped.Remaining() != 600_000 {
		t.Fatalf("remaining %d", capped.Remaining())
	}
	near(t, capped.Fraction(0.1), 0.4, "fraction by the cap")
	capped.Record(400_000, 0.6)
	last := capped.Record(200_000, 1.0)
	if !capped.Done() || capped.Remaining() != 0 || len(last) == 0 || last[len(last)-1].Time != 1.0 {
		t.Fatalf("at the cap: done %v, samples %v", capped.Done(), last)
	}
	if len(capped.Advance(20)) != 0 {
		t.Fatal("samples after the end")
	}

	finished := NewDirectionMeter(10, 1_000_000, 0.5, 1000)
	finished.Record(100_000, 0)
	finished.Advance(0.5)
	finished.Record(100_000, 0.7)
	if got := finished.Finish(1.0); !finished.Done() || len(got) != 1 || got[0].Time != 1.0 {
		t.Fatalf("finish: %v", got)
	}
	if len(finished.Finish(2)) != 0 {
		t.Fatal("finish twice")
	}
}

func TestSizeLadder(t *testing.T) {
	plan := StandardPlan()
	ladder := plan.ladder(Download)
	if ladder.Current() != 100_000 {
		t.Fatal("first step")
	}
	ladder.Record(0.2)
	if ladder.Current() != 1_000_000 {
		t.Fatal("no step up after a fast request")
	}
	ladder.Record(1.5)
	if ladder.Current() != 1_000_000 {
		t.Fatal("1.5 s is not under 1.5 s")
	}
	for range 4 {
		ladder.Record(0.1)
	}
	if ladder.Current() != 100_000_000 {
		t.Fatalf("top step %d", ladder.Current())
	}
	if !ladder.Refuse() || ladder.Current() != 25_000_000 {
		t.Fatal("refuse")
	}
	ladder.Record(0.1)
	if ladder.Current() != 25_000_000 {
		t.Fatal("back up to a refused size")
	}
	first := plan.ladder(Upload)
	if first.Refuse() || first.Current() != 100_000 {
		t.Fatal("refuse below the first step")
	}
	if !reflect.DeepEqual(plan.UploadLadder, []int64{100_000, 1_000_000, 10_000_000, 25_000_000, 50_000_000}) {
		t.Fatal("upload ladder")
	}
	ladder = plan.ladder(Download)
	ladder.Record(0.1)
	ladder.Record(0.1)
	if size, ok := ladder.NextSize(50_000_000); !ok || size != 10_000_000 {
		t.Fatal("next size")
	}
	if size, ok := ladder.NextSize(3_000_000); !ok || size != 3_000_000 {
		t.Fatal("next size near the cap")
	}
	if _, ok := ladder.NextSize(0); ok {
		t.Fatal("next size at the cap")
	}
}

func TestServerTiming(t *testing.T) {
	must := mustFor(t)
	for header, want := range map[string]float64{
		"cuven;dur=12.5":                          12.5,
		`l4;desc="?a=1,b=2;x=3", cuven;dur="7"`:   7,
		"CUVEN ; DUR = 3":                         3,
		"other;dur=1, cuven;dur=2":                2,
		`cuven;desc="x;dur=9";dur=0.125`:          0.125,
		`cuven;desc="a\"b,c";dur=4, cuven;dur=99`: 4,
	} {
		if got, ok := ServerTimingDuration(header, "cuven"); !ok || got != want {
			t.Fatalf("%q: %v %v, want %v", header, got, ok, want)
		}
	}
	for _, header := range []string{"", "cuven", "cuven;dur=-1", "cuven;dur=x", "cuven;dur=NaN", "other;dur=3"} {
		if got, ok := ServerTimingDuration(header, "cuven"); ok {
			t.Fatalf("%q: %v", header, got)
		}
	}
	ms, ok := LatencyMs(40*time.Millisecond, "cuven;dur=2.500")
	near(t, must(ms, ok), 37.5, "latency")
	if ms, _ := LatencyMs(time.Millisecond, "cuven;dur=5"); ms != 0 {
		t.Fatalf("latency below zero: %v", ms)
	}
	if _, ok := LatencyMs(-time.Millisecond, ""); ok {
		t.Fatal("negative round trip")
	}
}

func TestPlanAndProgress(t *testing.T) {
	plan := StandardPlan()
	if plan.DownloadCap != 200_000_000 || plan.UploadCap != 100_000_000 || plan.LimitedByDataMode {
		t.Fatalf("caps %+v", plan)
	}
	limited := plan.Limited(true)
	if limited.DownloadCap != 50_000_000 || limited.UploadCap != 25_000_000 || !limited.LimitedByDataMode {
		t.Fatalf("limited caps %+v", limited)
	}
	if plan.Limited(false).DownloadCap != 200_000_000 {
		t.Fatal("unlimited plan changed")
	}
	for _, test := range []struct {
		phase    Phase
		fraction float64
		want     float64
		ok       bool
	}{
		{PhaseIdle, 0.5, 0, true},
		{PhaseLatency, 0.5, 0.05, true},
		{PhaseDownload, 0, 0.10, true},
		{PhaseDownload, 1, 0.55, true},
		{PhaseUpload, 0.5, 0.775, true},
		{PhaseUpload, 2, 1, true},
		{PhaseUpload, math.NaN(), 0.55, true},
		{PhaseFinished, 0, 1, true},
		{PhaseStopped, 0.5, 0, false},
		{PhaseFailed, 0.5, 0, false},
	} {
		got, ok := progress(test.phase, test.fraction)
		if ok != test.ok || math.Abs(got-test.want) > 1e-9 {
			t.Fatalf("progress(%s, %v) = %v %v", test.phase, test.fraction, got, ok)
		}
	}
}

// The snapshot's JSON has the documented keys, with null for values not
// measured and no error before a failure.
func TestSnapshotJSON(t *testing.T) {
	data, err := json.Marshal(newSnapshot(StandardPlan(), CarrierTCP))
	if err != nil {
		t.Fatal(err)
	}
	want := `{"phase":"idle","progress":0,"latencyMs":null,"jitterMs":null,` +
		`"download":{"samples":[],"reading":null,"p90":null,"loadedLatencyMs":null,"loadedJitterMs":null,"plannedDuration":10},` +
		`"upload":{"samples":[],"reading":null,"p90":null,"loadedLatencyMs":null,"loadedJitterMs":null,"plannedDuration":10},` +
		`"bytesUsed":0,"limitedByDataMode":false,"carrier":"tcp"}`
	if string(data) != want {
		t.Fatalf("JSON\n%s\nwant\n%s", data, want)
	}
	s := newState(StandardPlan(), CarrierHTTPS3)
	s.recordLatency(10, false)
	s.recordLatency(12, true)
	s.recordLatency(14, true)
	s.close(ErrBudget, 1500*time.Millisecond)
	data, _ = json.Marshal(s.snapshot)
	for _, part := range []string{`"phase":"failed"`, `"latencyMs":13`, `"jitterMs":2`, `"error":"budget"`, `"retryAfter":2`} {
		if !strings.Contains(string(data), part) {
			t.Fatalf("JSON %s has no %s", data, part)
		}
	}
}
