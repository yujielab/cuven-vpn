package mobile

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// ccWindowOf is the view wg reports for a window of counters.
func ccWindowOf(w pathclass.Window, policed bool) ccWindow {
	ratio := func(lost, total uint64) float64 {
		if total == 0 {
			return 0
		}
		return float64(lost) / float64(total)
	}
	return ccWindow{WindowView: wg.WindowView{
		UpLoss: ratio(w.Lost, w.Sent), DownLoss: ratio(w.Missing, w.Received+w.Missing),
		UpLost: w.Lost, DownLost: w.Missing, SRTT: w.SRTT, MinRTT: w.MinRTT,
	}, Policed: policed}
}

// ccTestWindow is a 10 s window: 3000 packets each way, the given loss in per mille downstream, and the SRTT.
func ccTestWindow(perMille uint64, srtt time.Duration, policed bool) ccWindow {
	return ccWindowOf(pathclass.Window{
		Elapsed: 10 * time.Second, Sent: 3000, Received: 3000, Missing: perMille * 3,
		SRTT: srtt, MinRTT: srtt,
	}, policed)
}

func TestCCAutoRule(t *testing.T) {
	cleanStart(t) // the steady-state rule; the unseen start pick: TestCCAutoUnseenStartsLossTolerant
	var a ccAuto
	at := time.Unix(1_800_000_000, 0)
	step := func(network string, w ccWindow) (int64, bool) {
		at = at.Add(10 * time.Second)
		return a.observe(network, w, at)
	}
	long, short := 150*time.Millisecond, 40*time.Millisecond
	// A new network starts on ccClean. One lossy window is not enough; the second of three is (a short path: loss alone
	// asks for the loss-tolerant pick).
	if choice, changed := step("A", ccTestWindow(30, short, false)); changed || choice != ccClean {
		t.Fatalf("after one lossy window: %d %v", choice, changed)
	}
	if choice, changed := step("A", ccTestWindow(30, short, false)); !changed || choice != ccLossyLong {
		t.Fatalf("after two lossy windows: %d %v", choice, changed)
	}
	// Six clean windows would return to ccClean, but not within 10 minutes of the last change.
	for range ccCleanWindows {
		if choice, changed := step("A", ccTestWindow(0, short, false)); changed || choice != ccLossyLong {
			t.Fatalf("a change within 10 minutes: %d %v", choice, changed)
		}
	}
	at = at.Add(ccSwitchInterval)
	// A window that is not clean restarts the count: six clean windows straddling a lossy one do not yet return.
	step("A", ccTestWindow(30, short, false))
	for range ccCleanWindows - 1 {
		if choice, changed := step("A", ccTestWindow(0, short, false)); changed || choice != ccLossyLong {
			t.Fatalf("clean windows straddling a lossy one returned: %d %v", choice, changed)
		}
	}
	if choice, changed := step("A", ccTestWindow(0, short, false)); !changed || choice != ccClean {
		t.Fatalf("clean after 10 minutes: %d %v", choice, changed)
	}
	// A long path (base delay ≥ 80 ms) picks L without any loss, and its loss-free windows are not clean.
	step("G", ccTestWindow(0, long, false))
	if choice, changed := step("G", ccTestWindow(0, long, false)); !changed || choice != ccLossyLong {
		t.Fatalf("a long path: %d %v", choice, changed)
	}
	// A standing queue on a short path inflates SRTT, not MinRTT: still clean, so the clean pick (BBRv3, for
	// bufferbloat) stays.
	bloat := ccWindowOf(pathclass.Window{Elapsed: 10 * time.Second, Sent: 3000, Received: 3000,
		SRTT: 400 * time.Millisecond, MinRTT: 20 * time.Millisecond}, false)
	for range 3 {
		step("H", bloat)
	}
	if a.choice("H") != ccClean {
		t.Fatalf("a bloated short path left the clean pick: %d", a.choice("H"))
	}
	// Light loss on a short path never picks L.
	for range 10 {
		step("B", ccTestWindow(15, short, false))
	}
	if a.choice("B") != ccClean {
		t.Fatalf("light loss: %d", a.choice("B"))
	}
	// Ten lost packets at least: 2 % of a small window is not lossy.
	small := ccWindowOf(pathclass.Window{Sent: 300, Received: 300, Missing: 9, SRTT: short, MinRTT: short}, false)
	for range 3 {
		step("D", small)
	}
	if a.choice("D") != ccClean {
		t.Fatal("nine lost packets counted as lossy")
	}
	// A policer: back to NewReno at once, even within 10 minutes of a change; L never runs while it is active.
	step("E", ccTestWindow(30, short, false))
	step("E", ccTestWindow(30, short, false))
	if a.choice("E") != ccLossyLong {
		t.Fatal("E is not lossy")
	}
	if choice, changed := step("E", ccTestWindow(30, short, true)); !changed || choice != tunnelCCNewReno {
		t.Fatalf("under a policer: %d %v", choice, changed)
	}
	for range 5 {
		if choice, _ := step("E", ccTestWindow(30, short, true)); choice != tunnelCCNewReno {
			t.Fatal("L while policed")
		}
	}
	// A policed window restarts the clean count too.
	for range 3 {
		step("F", ccTestWindow(0, short, false))
	}
	step("F", ccTestWindow(0, short, true))
	if n := a.networks["F"]; n.clean != 0 {
		t.Fatalf("a policed window left the clean count at %d", n.clean)
	}
	// Networks are separate: E's policer left A alone.
	if a.choice("A") != ccClean || a.choice("unseen") != ccClean {
		t.Fatal("state leaked between networks")
	}
	// A: clean→L→clean; G: clean→L; E: clean→L→NewReno; F: clean→NewReno when ccClean is not NewReno.
	want := int64(5)
	if ccClean != tunnelCCNewReno {
		want++
	}
	if got := a.switchCount(); got != want {
		t.Fatalf("switches %d, want %d", got, want)
	}
}

// The state is bounded: past ccMaxNetworks the network seen longest ago is forgotten.
func TestCCAutoForgetsOldNetworks(t *testing.T) {
	var a ccAuto
	at := time.Unix(1_800_000_000, 0)
	for i := range ccMaxNetworks + 5 {
		at = at.Add(time.Second)
		a.observe(string(rune('a'+i)), ccTestWindow(0, 0, false), at)
	}
	if len(a.networks) != ccMaxNetworks {
		t.Fatalf("%d networks kept", len(a.networks))
	}
	if _, ok := a.networks["a"]; ok {
		t.Fatal("the oldest network was kept")
	}
}

// The rule over the Sim's recorded windows (internal/sim, 2026-12-02), with the cell's label standing in for the
// controller's policer signal: no change on clean, jitter, bloat, app-limited and policed cells; lossy, long cells
// pick L; short or light-loss cells do not. Decisions are a function of the windows alone, so seeds and replays agree.
func TestCCAutoOnRecordedCells(t *testing.T) {
	cleanStart(t) // the steady-state rule; the unseen start pick: TestCCAutoUnseenStartsLossTolerant
	cells := map[string][]ccWindow{}
	var order []string
	for _, name := range []string{"sim-stack-train-2026-12-02.jsonl", "sim-stack-held-2026-12-02.jsonl"} {
		f, err := os.Open(filepath.Join("..", "pathclass", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			var r struct {
				Cell, Class                   string
				ElapsedMS                     int64 `json:"elapsed_ms"`
				Sent, Lost, Received, Missing uint64
				SRTTMicros                    int64 `json:"srtt_us"`
				MinRTTMicros                  int64 `json:"min_rtt_us"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			if _, ok := cells[r.Cell]; !ok {
				order = append(order, r.Cell)
			}
			cells[r.Cell] = append(cells[r.Cell], ccWindowOf(pathclass.Window{
				Elapsed: time.Duration(r.ElapsedMS) * time.Millisecond, Sent: r.Sent, Lost: r.Lost,
				Received: r.Received, Missing: r.Missing,
				SRTT: time.Duration(r.SRTTMicros) * time.Microsecond, MinRTT: time.Duration(r.MinRTTMicros) * time.Microsecond,
			}, r.Class == "policed"))
		}
		_ = f.Close()
	}
	// Lossy (≥ 2 %) or long (base delay ≥ 80 ms) cells pick L (lead's 自动 table); short cells with light loss do not.
	want := map[string]bool{"lossy-3.0pct-150ms": true, "lossy-2.0pct-80ms": true, "lossy-5.0pct-20ms": true,
		"lossy-1.0pct-20ms": false, "lossy-0.5pct-150ms": true, "lossy-0.2pct-80ms": true, "lossy-1.5pct-40ms": false}
	run := func(cell string) []int64 {
		var a ccAuto
		at := time.Unix(1_800_000_000, 0)
		var choices []int64
		for _, w := range cells[cell] {
			at = at.Add(10 * time.Second)
			choice, _ := a.observe(cell, w, at)
			choices = append(choices, choice)
		}
		return choices
	}
	for _, cell := range order {
		choices := run(cell)
		picked, wants := false, false
		for i, c := range choices {
			picked = picked || c == ccLossyLong
			wants = wants || cells[cell][i].lossTolerant() || cells[cell][i].random()
		}
		lossy, isLossy := want[cell]
		switch {
		case isLossy && picked != lossy:
			t.Errorf("%s: picked L %v, want %v (%v)", cell, picked, lossy, choices)
		case !isLossy && picked && !wants:
			t.Errorf("%s: 自动 picked L on a cell that is neither lossy nor long: %v", cell, choices)
		}
		again := run(cell)
		for i := range choices {
			if choices[i] != again[i] {
				t.Fatalf("%s: a replay decided differently", cell)
			}
		}
	}
	if len(order) < 40 {
		t.Fatalf("only %d cells read", len(order))
	}
}

// ccTunnel is a WireGuard tunnel whose HTTPS/3 carrier reports its controllers, as *wg.Tunnel does.
type ccTunnel struct {
	recordingTunnel
	mu      sync.Mutex
	status  wg.UplinkCCStatus
	https3  bool
	granted cuventransport.NegSet
	age     time.Duration
}

func (c *ccTunnel) CarrierLimits() wg.CarrierLimits {
	c.mu.Lock()
	defer c.mu.Unlock()
	return wg.CarrierLimits{Carrier: wg.CarrierHTTPS3, OK: true, Age: c.age}
}

func (c *ccTunnel) UplinkCC() (wg.UplinkCCStatus, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.status, c.https3
}

func (c *ccTunnel) RelayGranted() cuventransport.NegSet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.granted
}

func (c *ccTunnel) set(change func(*ccTunnel)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(c)
}

func TestSetTunnelCC(t *testing.T) {
	restore := ccPollInterval
	ccPollInterval = time.Millisecond
	t.Cleanup(func() { ccPollInterval = restore })
	engine := NewEngine()
	for _, mode := range []int64{-1, 4} {
		if err := engine.SetTunnelCC(mode); err != errInvalidTunnelCC {
			t.Fatalf("mode %d: %v", mode, err)
		}
	}
	if err := engine.SetTunnelCC(tunnelCCAuto); err != nil {
		t.Fatal(err)
	}
	stack := &ccTunnel{status: wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCBBR3, CCFallbacks: 2}, https3: true, age: time.Minute}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	defer engine.Stop()
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := engine.SetTunnelCC(tunnelCCNewReno); err != errEngineUsed {
		t.Fatalf("SetTunnelCC after start: %v", err)
	}
	waitUntil(t, func() bool { return engine.Stats().TunnelCCUpload != "" })
	stats := engine.Stats()
	if stats.TunnelCCUpload != "bbr3" || stats.TunnelCCDownload != "none" || stats.TunnelCCFallbacks != 2 || stats.TunnelCCAutoSwitches != 0 {
		t.Fatalf("stats %+v", stats)
	}
	stack.set(func(c *ccTunnel) { c.granted = cuventransport.NegSetOf(cuventransport.NegTCC) })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCDownload == "breaker" })
	stack.set(func(c *ccTunnel) { c.granted = cuventransport.NegSetOf(cuventransport.NegBB3) })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCDownload == "bbr3" })
	// TCP 加速: the relay moved the downlink to its loss-tolerant controller, not 「服务器未启用」 (batch 15 review).
	stack.set(func(c *ccTunnel) { c.granted = cuventransport.NegSetOf(cuventransport.NegTrm) })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCDownload == "trm" })
	stack.set(func(c *ccTunnel) { c.granted = cuventransport.NegSetOf(cuventransport.NegBB3) })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCDownload == "bbr3" })
	// A new carrier connection starts its count at 0: the session's total keeps the earlier fallbacks, even when the
	// new connection's count is not smaller (it is known by its age).
	stack.set(func(c *ccTunnel) { c.age, c.status.CCFallbacks = time.Second, 2 })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCFallbacks == 4 })
	stack.set(func(c *ccTunnel) { c.age, c.status.CCFallbacks = 0, 0 })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCFallbacks == 4 })
	// BBRv3 asked for but replaced by NewReno: the upload in effect is NewReno, and the fallback counts.
	stack.set(func(c *ccTunnel) {
		c.status = wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCNewReno, CCFallbacks: 1}
		c.age = time.Second
	})
	waitUntil(t, func() bool { return engine.Stats().TunnelCCFallbacks == 5 })
	if got := engine.Stats().TunnelCCUpload; got != "newreno" {
		t.Fatalf("upload after a fallback %q", got)
	}
	// On TCP the carrier has no controller of its own: unknown, with the session's fallbacks kept.
	stack.set(func(c *ccTunnel) { c.https3 = false })
	waitUntil(t, func() bool { return engine.Stats().TunnelCCUpload == "" })
	if got := engine.Stats(); got.TunnelCCDownload != "" || got.TunnelCCFallbacks != 5 {
		t.Fatalf("on another carrier: %+v", got)
	}
}

// StartWireGuard hands the choice to wg: fixed controllers as chosen, 自动 as a chooser over this engine's rule, and in
// 高安全模式 always NewReno without a chooser (wg sends what the config says).
func TestTunnelCCConfig(t *testing.T) {
	cleanStart(t) // the steady-state rule; the unseen start pick: TestCCAutoUnseenStartsLossTolerant
	resetNetworkIdentity(t)
	for _, test := range []struct {
		mode        int64
		high        bool
		want        wg.TunnelCC
		wantChooser bool
	}{
		{mode: tunnelCCNewReno, want: wg.TunnelCCNewReno},
		{mode: tunnelCCBreaker, want: wg.TunnelCCBreaker},
		{mode: tunnelCCBBR3, want: wg.TunnelCCBBR3},
		{mode: tunnelCCAuto, want: wg.TunnelCCAuto, wantChooser: true},
		{mode: tunnelCCBreaker, high: true, want: wg.TunnelCCNewReno},
		{mode: tunnelCCBBR3, high: true, want: wg.TunnelCCNewReno},
		{mode: tunnelCCAuto, high: true, want: wg.TunnelCCNewReno},
	} {
		var got wg.Config
		hookWireGuard(t, func(_ context.Context, cfg wg.Config, _ int) (packetTunnel, error) {
			got = cfg
			return &recordingTunnel{}, nil
		})
		engine := NewEngine()
		if err := engine.SetTunnelCC(test.mode); err != nil {
			t.Fatal(err)
		}
		if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, test.high, true, "", "", 0); err != nil {
			t.Fatal(err)
		}
		if switches := engine.Stats().TunnelCCAutoSwitches; (switches >= 0) != test.wantChooser {
			t.Errorf("mode %d, 高安全 %v: 自动 switches %d", test.mode, test.high, switches)
		}
		if got.TunnelCC != test.want || (got.CCChooser != nil) != test.wantChooser {
			t.Errorf("mode %d, 高安全 %v: TunnelCC %d, chooser %v", test.mode, test.high, got.TunnelCC, got.CCChooser != nil)
		}
		if test.wantChooser {
			if c := got.CCChooser(); c != wg.TunnelCC(ccClean) { // a new network starts on the clean pick
				t.Errorf("自动 before any window chose %d", c)
			}
			// 自动's rule on this network turns the chooser to L.
			at := time.Unix(1_800_000_000, 0)
			for range 2 {
				at = at.Add(10 * time.Second)
				engine.auto.observe(ccNetworkKey(), ccTestWindow(30, 150*time.Millisecond, false), at)
			}
			if c := got.CCChooser(); c != wg.TunnelCC(ccLossyLong) {
				t.Errorf("自动 on a lossy, long path chose %d", c)
			}
		}
		engine.Stop()
	}
}

// viewTunnel is a WireGuard tunnel whose throttle controller closes windows on demand and whose upload controller
// can change mid-connection.
type viewTunnel struct {
	recordingTunnel
	// done, when set, is the tunnel's Done channel.
	done      chan struct{}
	mu        sync.Mutex
	view      wg.ThrottleView
	uplink    []wg.TunnelCC
	requested wg.TunnelCC
	// fellBack makes the carrier run NewReno whatever was asked (a controller replaced after an invariant broke).
	fellBack bool
}

func (v *viewTunnel) PacketsReceived() uint64 { return 0 }
func (v *viewTunnel) Done() <-chan struct{}   { return v.done }

func (v *viewTunnel) ThrottleView() wg.ThrottleView {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := v.view
	out.Windows = append([]wg.WindowView(nil), v.view.Windows...)
	return out
}

func (v *viewTunnel) SetUplinkCC(cc wg.TunnelCC) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.uplink = append(v.uplink, cc)
	v.requested = cc
	return nil
}

// UplinkCC reports the last request; the carrier connected with NewReno (the chooser's answer before any window).
func (v *viewTunnel) UplinkCC() (wg.UplinkCCStatus, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	st := wg.UplinkCCStatus{Requested: v.requested, InEffect: v.requested}
	if v.fellBack {
		st.InEffect, st.CCFallbacks = wg.TunnelCCNewReno, 1
	}
	return st, true
}

// close closes one window as wg does: newest first in Recent (three at most), and the controller's own Windows
// cleared when it acts at once (a migration or a move to TCP), as reset says.
func (v *viewTunnel) close(w wg.WindowView, reset bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if w.Network == "" {
		w.Network = ccNetworkKey() // wg stamps the path it measured
	}
	v.view.Recent = append([]wg.WindowView{w}, v.view.Recent...)
	if len(v.view.Recent) > 3 {
		v.view.Recent = v.view.Recent[:3]
	}
	v.view.Windows = append([]wg.WindowView(nil), v.view.Recent...)
	if reset {
		v.view.Windows = nil
	}
	v.view.Closed++
}

// trial sets the A/B signal, which wg shows without windows: the A/B runs on TCP.
func (v *viewTunnel) trial(on bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.view.Trial = on
	if on {
		v.view.Windows = nil
	}
}

func (v *viewTunnel) uplinks() []wg.TunnelCC {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]wg.TunnelCC(nil), v.uplink...)
}

// 自动 runs on the throttle controller's windows: two lossy, long windows move the upload controller to L and the
// chooser with it, even when the controller cleared its own windows as it acted; an A/B (shown without windows)
// moves both back to NewReno at once; a network change moves the upload controller to that network's choice.
// 高安全 runs no feed.
func TestAutoFeed(t *testing.T) {
	cleanStart(t) // the steady-state rule; the unseen start pick: TestCCAutoUnseenStartsLossTolerant
	resetHint(t)
	resetNetworkIdentity(t)
	restore := ccPollInterval
	ccPollInterval = time.Millisecond
	t.Cleanup(func() { ccPollInterval = restore })
	lossy := wg.WindowView{DownLoss: 0.03, DownLost: 90, SRTT: 150 * time.Millisecond}
	for _, high := range []bool{false, true} {
		stack := &viewTunnel{}
		var cfg wg.Config
		hookWireGuard(t, func(_ context.Context, c wg.Config, _ int) (packetTunnel, error) {
			cfg = c
			return stack, nil
		})
		NewEngine().NetworkChanged(true, "en0", 1, 1, 4)
		engine := NewEngine()
		t.Cleanup(engine.Stop) // a failure below must not leave the engine (and its GC arm) running into later tests
		if err := engine.SetTunnelCC(tunnelCCAuto); err != nil {
			t.Fatal(err)
		}
		if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, high, true, "", "", 0); err != nil {
			t.Fatal(err)
		}
		stack.close(lossy, false)
		stack.close(lossy, true) // the controller acts on it and clears its windows before 自动 looks
		if high {
			time.Sleep(50 * time.Millisecond)
			if got := stack.uplinks(); len(got) != 0 || engine.auto.switchCount() != 0 {
				t.Fatalf("高安全 ran 自动: %v", got)
			}
			engine.Stop()
			continue
		}
		waitUntil(t, func() bool { return len(stack.uplinks()) == 1 })
		if got := stack.uplinks(); got[0] != wg.TunnelCC(ccLossyLong) || cfg.CCChooser() != wg.TunnelCC(ccLossyLong) {
			t.Fatalf("after two lossy, long windows: uplink %v, chooser %d", got, cfg.CCChooser())
		}
		stack.trial(true)
		waitUntil(t, func() bool { return len(stack.uplinks()) == 2 })
		if got := stack.uplinks(); got[1] != wg.TunnelCCNewReno || cfg.CCChooser() != wg.TunnelCCNewReno {
			t.Fatalf("under an A/B: uplink %v, chooser %d", got, cfg.CCChooser())
		}
		stack.trial(false)
		// Back to L on this network after 10 minutes, then a network change: the new network starts on ccClean.
		engine.auto.mu.Lock()
		engine.auto.networks[ccNetworkKey()].switched = time.Now().Add(-ccSwitchInterval)
		engine.auto.mu.Unlock()
		stack.close(lossy, false)
		stack.close(lossy, false)
		waitUntil(t, func() bool { return len(stack.uplinks()) == 3 })
		SetNetworkIdentity("other network")
		NewEngine().NetworkChanged(true, "pdp_ip0", 2, 2, 4)
		waitUntil(t, func() bool { return len(stack.uplinks()) == 4 })
		if got := stack.uplinks(); got[2] != wg.TunnelCC(ccLossyLong) || got[3] != wg.TunnelCC(ccClean) {
			t.Fatalf("across a network change: uplink %v", got)
		}
		// Windows measured on the old network, read after the change, count for the old network; a policer signal on
		// the current network does not reach them.
		stack.trial(true)
		// The current network starts on ccClean (BBRv3 under the push): its own policer switch to NewReno is a switch
		// of its own, so it must land before the count is taken.
		waitUntil(t, func() bool {
			engine.auto.mu.Lock()
			defer engine.auto.mu.Unlock()
			n, ok := engine.auto.networks[ccNetworkKey()]
			return ok && n.choice == tunnelCCNewReno
		})
		old := engine.auto.choice("")
		before := engine.auto.switchCount()
		for range 2 {
			stack.close(wg.WindowView{DownLoss: 0.03, DownLost: 90, SRTT: 150 * time.Millisecond, Network: "previous"}, false)
		}
		waitUntil(t, func() bool { return engine.auto.choice("previous") == ccLossyLong })
		stack.close(wg.WindowView{DownLoss: 0.03, DownLost: 90, SRTT: 150 * time.Millisecond, Network: "previous"}, false)
		stack.close(wg.WindowView{Network: "marker"}, false)
		waitUntil(t, func() bool {
			engine.auto.mu.Lock()
			defer engine.auto.mu.Unlock()
			_, ok := engine.auto.networks["marker"]
			return ok
		})
		if engine.auto.choice("previous") != ccLossyLong {
			t.Fatal("the current network's A/B was applied to the old network's window")
		}
		if engine.auto.choice(ccNetworkKey()) != tunnelCCNewReno || engine.auto.choice("") != old || engine.auto.switchCount() != before+1 {
			t.Fatalf("windows of the old network moved the new one: current %d, \"\" %d (was %d), switches %d (want %d)",
				engine.auto.choice(ccNetworkKey()), engine.auto.choice(""), old, engine.auto.switchCount(), before+1)
		}
		stack.trial(false)
		engine.Stop()
	}
}

func waitUntil(t *testing.T, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}

// The feed ends when the tunnel reports it closed, before the app calls Stop.
func TestAutoFeedEndsWithTunnel(t *testing.T) {
	resetHint(t)
	restore := ccPollInterval
	ccPollInterval = time.Millisecond
	t.Cleanup(func() { ccPollInterval = restore })
	stack := &viewTunnel{done: make(chan struct{})}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	before := autoFeeds.Load()
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.SetTunnelCC(tunnelCCAuto); err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return autoFeeds.Load() == before+1 })
	close(stack.done)
	waitUntil(t, func() bool { return autoFeeds.Load() == before })
}

// uplinkFake records SetUplinkCC calls against a fixed status.
type uplinkFake struct {
	status wg.UplinkCCStatus
	calls  []wg.TunnelCC
}

func (u *uplinkFake) UplinkCC() (wg.UplinkCCStatus, bool) { return u.status, true }
func (u *uplinkFake) SetUplinkCC(cc wg.TunnelCC) error    { u.calls = append(u.calls, cc); return nil }

// syncUplink asks only for a change, retries a passing refusal, and leaves 断路器 without the relay's grant to the
// next connection.
func TestSyncUplink(t *testing.T) {
	for _, test := range []struct {
		name   string
		status wg.UplinkCCStatus
		want   int64
		call   bool
	}{
		{"already asked", wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3}, tunnelCCBBR3, false},
		{"a change", wg.UplinkCCStatus{Requested: wg.TunnelCCNewReno}, tunnelCCBBR3, true},
		{"refused within 10 s", wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, Err: quic.ErrCongestionControlTooSoon}, tunnelCCBBR3, true},
		{"handshake not confirmed", wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, Err: quic.ErrHandshakeNotConfirmed}, tunnelCCBBR3, true},
		{"failed to start", wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, Err: quic.ErrCongestionControlStart}, tunnelCCBBR3, false},
		{"connection closed", wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, Err: errors.New("closed")}, tunnelCCBBR3, false},
		{"断路器 not granted", wg.UplinkCCStatus{Requested: wg.TunnelCCBreaker, Err: wg.ErrBreakerNotGranted}, tunnelCCBreaker, false},
		{"back from 断路器", wg.UplinkCCStatus{Requested: wg.TunnelCCBreaker, Err: wg.ErrBreakerNotGranted}, tunnelCCNewReno, true},
	} {
		u := &uplinkFake{status: test.status}
		syncUplink(u, test.want)
		if (len(u.calls) == 1) != test.call || (test.call && u.calls[0] != wg.TunnelCC(test.want)) {
			t.Errorf("%s: calls %v", test.name, u.calls)
		}
	}
	syncUplink(&recordingTunnel{}, tunnelCCBBR3) // a tunnel without the switch: nothing happens
}

// A network where BBRv3 fell back to NewReno avoids it for an hour: 断路器 takes its place, at once and for new
// lossy, long stretches; the carrier's status is what tells (requested BBRv3, NewReno in effect, no error).
func TestCCAutoBBR3FallBack(t *testing.T) {
	restore := ccLossyLong
	ccLossyLong = tunnelCCBBR3
	t.Cleanup(func() { ccLossyLong = restore })
	engine := NewEngine()
	at := time.Unix(1_800_000_000, 0)
	lossy := func() (int64, bool) {
		at = at.Add(10 * time.Second)
		return engine.auto.observe("n", ccTestWindow(30, 150*time.Millisecond, false), at)
	}
	lossy()
	if choice, _ := lossy(); choice != tunnelCCBBR3 {
		t.Fatalf("L is %d", choice)
	}
	for _, st := range []wg.UplinkCCStatus{
		{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCBBR3},
		{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCNewReno, BBR3Unavailable: true},
		{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCNewReno, Err: quic.ErrCongestionControlTooSoon},
	} {
		engine.noteBBR3Fallback(&uplinkFake{status: st}, "n", at)
		if engine.auto.choice("n") != tunnelCCBBR3 {
			t.Fatalf("%+v counted as a fallback", st)
		}
	}
	// Refused at install because it failed to start: a fallback too (on another network, to see it alone).
	engine.auto.observe("m", ccTestWindow(30, 150*time.Millisecond, false), at)
	engine.auto.observe("m", ccTestWindow(30, 150*time.Millisecond, false), at.Add(10*time.Second))
	engine.noteBBR3Fallback(&uplinkFake{status: wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, Err: quic.ErrCongestionControlStart}}, "m", at)
	if engine.auto.choice("m") != tunnelCCBreaker {
		t.Fatal("a BBRv3 that failed to start is still chosen")
	}
	engine.noteBBR3Fallback(&uplinkFake{status: wg.UplinkCCStatus{Requested: wg.TunnelCCBBR3, InEffect: wg.TunnelCCNewReno, CCFallbacks: 1}}, "n", at)
	if engine.auto.choice("n") != tunnelCCBreaker {
		t.Fatal("a fallen-back BBRv3 is still chosen")
	}
	// Back to NewReno after clean windows (past 10 minutes), then lossy again within the hour: 断路器.
	at = at.Add(ccSwitchInterval)
	for range ccCleanWindows {
		at = at.Add(10 * time.Second)
		engine.auto.observe("n", ccTestWindow(0, 150*time.Millisecond, false), at)
	}
	at = at.Add(ccSwitchInterval)
	lossy()
	if choice, _ := lossy(); choice != tunnelCCBreaker {
		t.Fatalf("within the hour: %d", choice)
	}
	// After the hour, BBRv3 again (the 10-minute limit also passed).
	at = at.Add(ccBBR3Avoid)
	for range ccCleanWindows {
		at = at.Add(10 * time.Second)
		engine.auto.observe("n", ccTestWindow(0, 150*time.Millisecond, false), at)
	}
	at = at.Add(ccSwitchInterval)
	lossy()
	if choice, _ := lossy(); choice != tunnelCCBBR3 {
		t.Fatalf("after the hour: %d", choice)
	}
}

// The feed notices a BBRv3 fallback on the running carrier and moves 自动 to 断路器 on that network.
func TestAutoFeedBBR3FallBack(t *testing.T) {
	resetHint(t)
	resetNetworkIdentity(t)
	restoreL, restorePoll := ccLossyLong, ccPollInterval
	ccLossyLong, ccPollInterval = tunnelCCBBR3, time.Millisecond
	t.Cleanup(func() { ccLossyLong, ccPollInterval = restoreL, restorePoll })
	stack := &viewTunnel{}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	engine := NewEngine()
	defer engine.Stop()
	if err := engine.SetTunnelCC(tunnelCCAuto); err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	lossy := wg.WindowView{DownLoss: 0.03, DownLost: 90, SRTT: 150 * time.Millisecond}
	stack.close(lossy, false)
	stack.close(lossy, false)
	waitUntil(t, func() bool { u := stack.uplinks(); return len(u) > 0 && u[len(u)-1] == wg.TunnelCCBBR3 })
	stack.mu.Lock()
	stack.fellBack = true
	stack.mu.Unlock()
	waitUntil(t, func() bool { return engine.auto.choice(ccNetworkKey()) == tunnelCCBreaker })
}

// waitingTunnel is a viewTunnel that can be idle, as wg's WaitInner reports it, and counts the feed's polls.
type waitingTunnel struct {
	viewTunnel
	polls atomic.Int64
	imu   sync.Mutex
	idle  bool
	wake  chan struct{}
}

func (v *waitingTunnel) ThrottleView() wg.ThrottleView {
	v.polls.Add(1)
	return v.viewTunnel.ThrottleView()
}

func (v *waitingTunnel) setIdle(idle bool) {
	v.imu.Lock()
	defer v.imu.Unlock()
	v.idle = idle
	if !idle {
		close(v.wake)
		v.wake = make(chan struct{})
	}
}

func (v *waitingTunnel) WaitInner(ctx context.Context) time.Time {
	for {
		v.imu.Lock()
		idle, wake := v.idle, v.wake
		v.imu.Unlock()
		if !idle {
			return time.Now()
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return time.Time{}
		}
	}
}

// An idle tunnel is not polled: the feed waits for its next inner packet, which resumes the polls; Stop ends a
// waiting feed.
func TestAutoFeedWaitsWhileIdle(t *testing.T) {
	resetHint(t)
	restore := ccPollInterval
	ccPollInterval = time.Millisecond
	t.Cleanup(func() { ccPollInterval = restore })
	stack := &waitingTunnel{wake: make(chan struct{})}
	hookWireGuard(t, func(context.Context, wg.Config, int) (packetTunnel, error) { return stack, nil })
	before := autoFeeds.Load()
	engine := NewEngine()
	if err := engine.SetTunnelCC(tunnelCCAuto); err != nil {
		t.Fatal(err)
	}
	if err := engine.StartWireGuard("192.0.2.1:51820", "", "", "", "", 1280, false, false, true, "", "", 0); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return stack.polls.Load() > 3 })
	stack.setIdle(true)
	time.Sleep(20 * time.Millisecond) // a poll under way when it went idle ends
	idleAt := stack.polls.Load()
	time.Sleep(100 * time.Millisecond)
	if got := stack.polls.Load(); got != idleAt {
		t.Fatalf("%d polls while idle", got-idleAt)
	}
	stack.setIdle(false) // an inner packet
	waitUntil(t, func() bool { return stack.polls.Load() > idleAt+3 })
	stack.setIdle(true)
	time.Sleep(20 * time.Millisecond)
	engine.Stop()
	waitUntil(t, func() bool { return autoFeeds.Load() == before })
}

var _ innerWaiter = (*waitingTunnel)(nil)
