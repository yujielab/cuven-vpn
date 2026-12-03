package wg

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestDefaultThrottleParamsAreTheBuiltIns(t *testing.T) {
	p := DefaultThrottleParams()
	want := ThrottleParams{
		SuspectLoss: 0.02, Window: 10 * time.Second, Dwell: 60 * time.Second, Trial: 15 * time.Second,
		TrialGain: 1.5, VerdictBase: 5 * time.Minute, VerdictMax: 2 * time.Hour, MinPackets: 300,
		ShapedDelay: 100 * time.Millisecond,
	}
	if p != want {
		t.Fatalf("DefaultThrottleParams() = %+v, want %+v", p, want)
	}
	if defaultHealth.withThrottle(p) != defaultHealth {
		t.Fatal("applying the default parameters changed the default health configuration")
	}
}

func testThrottleParams() ThrottleParams {
	return ThrottleParams{
		SuspectLoss: 0.05, Window: 20 * time.Second, Dwell: 120 * time.Second, Trial: 30 * time.Second,
		TrialGain: 2, VerdictBase: 10 * time.Minute, VerdictMax: 4 * time.Hour, MinPackets: 1000,
		ShapedDelay: 200 * time.Millisecond,
	}
}

func checkThrottleHealth(t *testing.T, h healthConfig, p ThrottleParams) {
	t.Helper()
	if h.suspectLoss != p.SuspectLoss || h.throttleWindow != p.Window || h.switchDwell != p.Dwell ||
		h.trialWindow != p.Trial || h.trialGain != p.TrialGain || h.verdictBase != p.VerdictBase ||
		h.verdictMax != p.VerdictMax || h.minPackets != p.MinPackets || h.shapedDelay != p.ShapedDelay {
		t.Fatalf("health %+v does not carry %+v", h, p)
	}
	// The other checks keep their values.
	if h.staleAfter != defaultHealth.staleAfter || h.outage != defaultHealth.outage || h.quicIdle != defaultHealth.quicIdle {
		t.Fatalf("health %+v changed a check that is not a throttle parameter", h)
	}
}

func TestConfigThrottleHealth(t *testing.T) {
	t.Cleanup(func() { UseThrottle(nil) })
	custom := testThrottleParams()

	if h, err := (Config{}).throttleHealth(defaultHealth); err != nil || h != defaultHealth {
		t.Fatalf("no parameters: %+v, %v", h, err)
	}
	h, err := Config{Throttle: &custom}.throttleHealth(defaultHealth)
	if err != nil {
		t.Fatal(err)
	}
	checkThrottleHealth(t, h, custom)

	// The process default applies when the configuration has none, and the
	// registry's copy is not shared with the caller.
	process := custom
	process.TrialGain = 2.5
	UseThrottle(&process)
	process.TrialGain = 9
	if h, err := (Config{}).throttleHealth(defaultHealth); err != nil || h.trialGain != 2.5 {
		t.Fatalf("process default: trial gain %v, %v", h.trialGain, err)
	}
	if CurrentThrottleParams().TrialGain != 2.5 {
		t.Fatalf("CurrentThrottleParams() = %+v", CurrentThrottleParams())
	}
	if h, err := (Config{Throttle: &custom}).throttleHealth(defaultHealth); err != nil || h.trialGain != 2 {
		t.Fatalf("configuration over process default: trial gain %v, %v", h.trialGain, err)
	}
	UseThrottle(nil)
	if CurrentThrottleParams() != DefaultThrottleParams() {
		t.Fatal("CurrentThrottleParams after UseThrottle(nil) is not the default")
	}
	if h, err := (Config{}).throttleHealth(defaultHealth); err != nil || h != defaultHealth {
		t.Fatalf("after UseThrottle(nil): %+v, %v", h, err)
	}

	for name, mutate := range map[string]func(*ThrottleParams){
		"zero window":       func(p *ThrottleParams) { p.Window = 0 },
		"negative dwell":    func(p *ThrottleParams) { p.Dwell = -time.Second },
		"zero trial":        func(p *ThrottleParams) { p.Trial = 0 },
		"loss 0":            func(p *ThrottleParams) { p.SuspectLoss = 0 },
		"loss 1":            func(p *ThrottleParams) { p.SuspectLoss = 1 },
		"loss NaN":          func(p *ThrottleParams) { p.SuspectLoss = math.NaN() },
		"gain below 1":      func(p *ThrottleParams) { p.TrialGain = 0.9 },
		"gain NaN":          func(p *ThrottleParams) { p.TrialGain = math.NaN() },
		"gain infinite":     func(p *ThrottleParams) { p.TrialGain = math.Inf(1) },
		"max below base":    func(p *ThrottleParams) { p.VerdictMax = p.VerdictBase - time.Second },
		"no packets":        func(p *ThrottleParams) { p.MinPackets = 0 },
		"zero shaped delay": func(p *ThrottleParams) { p.ShapedDelay = 0 },
		"zero verdict base": func(p *ThrottleParams) { p.VerdictBase = 0 },
	} {
		p := custom
		mutate(&p)
		if _, err := (Config{Throttle: &p}).throttleHealth(defaultHealth); err == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
}

// The parameters reach the open tunnel's controller.
func TestOpenAppliesThrottleParams(t *testing.T) {
	t.Cleanup(func() { UseThrottle(nil) })
	env := newTestEnv(t, false, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	custom := testThrottleParams()
	cfg := env.cfg
	cfg.Throttle = &custom
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	checkThrottleHealth(t, client.health, custom)
	checkThrottleHealth(t, client.mgr.health, custom)
	client.Close()

	process := custom
	process.MinPackets = 2000
	UseThrottle(&process)
	client, err = Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	checkThrottleHealth(t, client.mgr.health, process)
	client.Close()

	broken := custom
	broken.SuspectLoss = 2
	cfg.Throttle = &broken
	if client, err := Open(ctx, cfg, 1280); err == nil {
		client.Close()
		t.Fatal("Open accepted throttle parameters the controller cannot use")
	}
}

func TestAssessWindow(t *testing.T) {
	ms := time.Millisecond
	window := func(sent, lost, received, missing uint64, srtt, minRTT time.Duration) WindowSample {
		return WindowSample{
			PacketsSent: sent, PacketsLost: lost, PacketsReceived: received, PacketsMissing: missing,
			Bytes: 2_000_000, SRTT: srtt, MinRTT: minRTT, Elapsed: 2 * time.Second,
		}
	}
	defaults := DefaultThrottleParams()
	strict := defaults
	strict.SuspectLoss = 0.05
	strict.ShapedDelay = 300 * ms
	for _, test := range []struct {
		name          string
		params        ThrottleParams
		window        WindowSample
		suspect, loss bool
	}{
		{"clean path", defaults, window(2000, 2, 2000, 2, 40*ms, 38*ms), false, false},
		{"3 % upload loss", defaults, window(2000, 60, 2000, 0, 40*ms, 38*ms), true, true},
		{"3 % download loss", defaults, window(1000, 0, 1940, 60, 40*ms, 38*ms), true, true},
		{"bloat without loss", defaults, window(2000, 0, 2000, 0, 400*ms, 40*ms), true, false},
		{"3 % loss under a 5 % threshold", strict, window(2000, 60, 2000, 0, 40*ms, 38*ms), false, false},
		{"bloat under a 300 ms delay", strict, window(2000, 0, 2000, 0, 200*ms, 90*ms), false, false},
		{"too few packets", defaults, window(100, 50, 100, 50, 40*ms, 38*ms), false, false},
	} {
		v := AssessWindow(test.params, test.window)
		if v.Suspect != test.suspect || v.Loss != test.loss {
			t.Errorf("%s: suspect %v, loss %v; want %v, %v", test.name, v.Suspect, v.Loss, test.suspect, test.loss)
		}
		if v.Rate != 1_000_000 {
			t.Errorf("%s: rate %v B/s, want 1e6", test.name, v.Rate)
		}
	}
}

func TestRemedyPlan(t *testing.T) {
	var none *RemedyPlan
	if _, ok := none.Lookup(ClassPoliced, GainAny); ok {
		t.Fatal("a nil plan has cells")
	}
	if got := DefaultRemedyOrder(true); len(got) != 2 || got[0] != RemedyPort || got[1] != RemedyTCP {
		t.Fatalf("today's order after loss: %v", got)
	}
	if got := DefaultRemedyOrder(false); len(got) != 1 || got[0] != RemedyTCP {
		t.Fatalf("today's order after queueing: %v", got)
	}
	p := DefaultThrottleParams()
	p.Plan = &RemedyPlan{Cells: []RemedyCell{{Class: ClassPoliced, Gain: GainHigh, Order: []Remedy{RemedyTCP}, Return: p.VerdictBase}}}
	if err := p.sane(); err != nil {
		t.Fatal(err)
	}
	p.Plan = &RemedyPlan{Cells: []RemedyCell{{Class: ClassClean, Gain: GainAny, Order: []Remedy{RemedyPort}}}}
	if p.sane() == nil {
		t.Fatal("a plan acting on a clean path is sane")
	}
	p.Plan = &RemedyPlan{Cells: []RemedyCell{{Class: ClassQueue, Gain: GainAny, Return: p.VerdictMax + time.Second}}}
	if p.sane() == nil {
		t.Fatal("a return delay past the verdict maximum is sane")
	}
	// A tunnel refuses parameters with an invalid plan, as it refuses any insane parameters.
	if _, err := (Config{Throttle: &p}).throttleHealth(defaultHealth); err == nil {
		t.Fatal("throttleHealth accepted an invalid plan")
	}
}
