package wg

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// The golden traces of the client cover engine (WP-CMR, ROADMAP16 W2 gate "CMR golden traces byte for byte").
//
// coverGoldenScript drives one clientObfuscation through a random but seeded script: data in both directions,
// keepalives, new flows, carriers coming up, cost, carrier and relay changes, congestion and delay-line releases,
// stepping it at every deadline like run does. Every byte the engine hands the link (cover bodies and their sizes,
// keepalives, released WireGuard messages), every deadline and the budget are written to a trace. The traces in
// testdata/cover_golden were recorded from the engine of 7e1f516 (caa0d38 + W0) (FRONT, blunting and AGF written in Go)
// before the Cuven Machine Runtime replaced them; the runtime's built-in machines v1 must reproduce them byte for
// byte. Regenerate only on purpose: go test ./wg -run TestCoverGoldenClient -cover-golden-update.

var coverGoldenUpdate = flag.Bool("cover-golden-update", false, "rewrite testdata/cover_golden")

// coverGoldenScenarios are the recorded client scenarios: level, seed.
var coverGoldenScenarios = func() []struct {
	level cover.Level
	seed  uint64
} {
	var out []struct {
		level cover.Level
		seed  uint64
	}
	for seed := uint64(1); seed <= 24; seed++ {
		level := cover.Balanced
		if seed%2 == 0 {
			level = cover.Strong
		}
		out = append(out, struct {
			level cover.Level
			seed  uint64
		}{level, seed})
	}
	return out
}()

type coverGoldenCost struct{ expensive, constrained bool }

// coverGoldenRun runs scenario (level, seed) and returns its trace.
func coverGoldenRun(t testing.TB, level cover.Level, seed uint64) string {
	t.Helper()
	var b strings.Builder
	script := rand.New(rand.NewPCG(seed, 0xc0ffee))
	clock := &coverTestClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	start := clock.now
	link := &coverFakeLink{clock: clock, kind: CarrierHTTPS3, relay: level, maxData: 1405, activity: clock.now}
	cost := &coverGoldenCost{}
	state := cover.NewState()
	o := newClientObfuscationWith(level, state, func() (bool, bool) { return cost.expensive, cost.constrained },
		link, clock.Now, cover.SeededRand(seed))
	if o == nil {
		t.Fatal("no obfuscation")
	}
	link.obf = o
	o.running.Store(true)
	rel := func(at time.Time) int64 { return int64(at.Sub(start)) }

	flushed := 0
	flush := func() {
		link.mu.Lock()
		covers := link.covers[flushed:]
		flushed = len(link.covers)
		link.mu.Unlock()
		for _, c := range covers {
			fmt.Fprintf(&b, "cover %d %d %s\n", rel(c.at), c.dataLen, hex.EncodeToString(c.body))
		}
	}
	keeps, datas := 0, 0
	flushLink := func() {
		flush()
		link.mu.Lock()
		k := link.keepalives[keeps:]
		keeps = len(link.keepalives)
		d := link.data[datas:]
		datas = len(link.data)
		link.mu.Unlock()
		for _, at := range k {
			fmt.Fprintf(&b, "keepalive %d\n", rel(at))
		}
		for _, msg := range d {
			sum := sha256.Sum256(msg)
			fmt.Fprintf(&b, "data %d %s\n", len(msg), hex.EncodeToString(sum[:8]))
		}
	}
	// release pops the delay line like its Run goroutine does.
	release := func(now time.Time) {
		if o.delay == nil {
			return
		}
		for _, payload := range o.delay.Pop(now) {
			link.sendData(payload)
		}
	}
	// drive steps at every deadline (the engine's and the delay line's) until until.
	drive := func(until time.Time) {
		for range 100000 {
			now := clock.Now()
			release(now)
			next := o.step(now)
			fmt.Fprintf(&b, "step %d next %d\n", rel(now), rel(next))
			flushLink()
			if o.delay != nil {
				if at, ok := o.delay.Next(); ok && at.Before(next) {
					next = at
				}
			}
			if next.After(until) {
				clock.mu.Lock()
				clock.now = until
				clock.mu.Unlock()
				return
			}
			if !next.After(now) {
				next = now.Add(time.Microsecond)
			}
			clock.mu.Lock()
			clock.now = next
			clock.mu.Unlock()
		}
		t.Fatal("drive did not converge")
	}

	o.carrierUp(false)
	fmt.Fprintf(&b, "up 0\n")
	for i := range 260 {
		gap := time.Duration(script.Int64N(int64(3 * time.Second)))
		switch script.IntN(6) {
		case 0:
			gap = time.Duration(script.Int64N(int64(30 * time.Millisecond)))
		case 1:
			gap = time.Duration(script.Int64N(int64(25 * time.Second)))
		}
		drive(clock.Now().Add(gap))
		now := clock.Now()
		op := script.IntN(100)
		fmt.Fprintf(&b, "op %d %d %d\n", i, rel(now), op)
		switch {
		case op < 30: // A WireGuard message from the bind.
			var msg []byte
			if script.IntN(8) == 0 {
				msg = coverKeepaliveMessage()
			} else {
				msg = coverTransportMessage(byte(i), 33+script.IntN(1380))
			}
			if !o.holdData(msg) {
				link.sendData(msg)
			}
		case op < 55: // A Data envelope from the relay.
			msg := coverTransportMessage(byte(i), 33+script.IntN(1380))
			if script.IntN(10) == 0 {
				msg = coverKeepaliveMessage()
			}
			o.receivedData(len(msg)+coverOverhead, msg)
		case op < 63:
			o.receivedCover(100 + script.IntN(1300))
		case op < 75:
			inner := time.Duration(0)
			if script.IntN(2) == 0 {
				inner = time.Duration(script.Int64N(int64(400 * time.Millisecond)))
			}
			link.mu.Lock()
			link.st.srtt = time.Duration(script.Int64N(int64(300 * time.Millisecond)))
			link.mu.Unlock()
			o.flowStarted(inner)
		case op < 80:
			o.carrierUp(script.IntN(2) == 0)
		case op < 84:
			cost.expensive = script.IntN(3) == 0
			cost.constrained = script.IntN(4) == 0
			fmt.Fprintf(&b, "cost %v %v\n", cost.expensive, cost.constrained)
		case op < 88:
			link.mu.Lock()
			link.kind = []Carrier{CarrierHTTPS3, CarrierTCP, CarrierUDP, CarrierNone, CarrierHTTPS3}[script.IntN(5)]
			link.relay = cover.Level(script.IntN(3))
			link.maxData = []int{1405, 1200, 0, 1405}[script.IntN(4)]
			link.mu.Unlock()
		case op < 94:
			link.mu.Lock()
			link.st.queued = script.IntN(4) == 0
			link.st.minRTT = time.Duration(script.Int64N(int64(80 * time.Millisecond)))
			link.st.srtt = link.st.minRTT + time.Duration(script.Int64N(int64(120*time.Millisecond)))
			link.mu.Unlock()
		default: // A burst of data.
			for j := range 1 + script.IntN(40) {
				msg := coverTransportMessage(byte(j), 33+script.IntN(1380))
				if !o.holdData(msg) {
					link.sendData(msg)
				}
			}
		}
		flushLink()
	}
	drive(clock.Now().Add(30 * time.Second))
	sent, received := o.coverBytes()
	fmt.Fprintf(&b, "end cover %d %d credit %.3f\n", sent, received, state.Credit(o.params()))
	return b.String()
}

func coverGoldenPath(kind string, level cover.Level, seed uint64) string {
	return filepath.Join("testdata", "cover_golden", fmt.Sprintf("%s-l%d-s%02d.trace.gz", kind, level, seed))
}

// coverGoldenCheck compares trace with the golden file, or rewrites it with -cover-golden-update.
func coverGoldenCheck(t *testing.T, path, trace string) {
	t.Helper()
	if *coverGoldenUpdate {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		_, _ = zw.Write([]byte(trace))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := coverGoldenRead(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) == trace {
		return
	}
	got := bufio.NewScanner(strings.NewReader(trace))
	exp := bufio.NewScanner(strings.NewReader(string(want)))
	for line := 1; ; line++ {
		g, e := got.Scan(), exp.Scan()
		if !g || !e || got.Text() != exp.Text() {
			t.Fatalf("%s differs at line %d:\n got  %q\n want %q", path, line, got.Text(), exp.Text())
		}
	}
}

// coverGoldenRead returns the decompressed golden trace at path.
func coverGoldenRead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(zr); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func TestCoverGoldenClient(t *testing.T) {
	for _, sc := range coverGoldenScenarios {
		t.Run(fmt.Sprintf("l%d-s%d", sc.level, sc.seed), func(t *testing.T) {
			trace := coverGoldenRun(t, sc.level, sc.seed)
			if strings.Count(trace, "\ncover ") < 5 {
				t.Fatalf("scenario sends almost no cover:\n%s", trace[:min(len(trace), 2000)])
			}
			coverGoldenCheck(t, coverGoldenPath("client", sc.level, sc.seed), trace)
		})
	}
}

// TestCoverLedgerMatchesCounters: the data ledger splits exactly the cover bytes the engine counts into keepers and
// machines, and counts size-policy padding apart from payload.
func TestCoverLedgerMatchesCounters(t *testing.T) {
	o, link, clock := coverSetup(t, cover.Strong, nil, CarrierHTTPS3, cover.Strong, 5)
	o.carrierUp(false)
	for i := range 200 {
		coverDrive(o, clock, clock.Now().Add(time.Duration(i%7)*700*time.Millisecond))
		msg := coverTransportMessage(byte(i), 40+i*5)
		link.sendData(msg)
		o.receivedData(len(msg)+coverOverhead+16, msg)
		o.receivedCover(300)
	}
	coverDrive(o, clock, clock.Now().Add(2*time.Minute)) // Long enough for the QUIC keeper.
	l := o.dataLedger()
	sent, received := o.coverBytes()
	if up := l.Bytes(cover.Upstream, cover.SourceKeeper) + l.Bytes(cover.Upstream, cover.SourceCMR); up != sent || up == 0 {
		t.Fatalf("ledger upstream cover %d, engine %d", up, sent)
	}
	if l.Bytes(cover.Upstream, cover.SourceKeeper) == 0 || l.Bytes(cover.Upstream, cover.SourceCMR) == 0 {
		t.Fatal("keepers or machines missing from the ledger")
	}
	if down := l.Bytes(cover.Downstream, cover.SourceCMR); down != received {
		t.Fatalf("ledger downstream cover %d, engine %d", down, received)
	}
	if l.Bytes(cover.Downstream, cover.SourceSize) != 200*16 {
		t.Fatalf("downstream size padding %d", l.Bytes(cover.Downstream, cover.SourceSize))
	}
	if l.OverToday(cover.Upstream) != 0 || !l.WithinCap(cover.Off) {
		t.Fatal("today's sources count against the cap")
	}
	var nilObf *clientObfuscation
	if nilObf.dataLedger() != nil {
		t.Fatal("level 0 has a ledger")
	}
}

// TestClientCoverBoundsHostileMachines: whatever a machine set schedules, the client engine keeps its schedule
// within maxScheduledCover plus one event's worth.
func TestClientCoverBoundsHostileMachines(t *testing.T) {
	o, link, _ := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 1)
	m := cover.Machine{Name: "flood", Side: cover.SideClient, Profiles: 0b111, States: 1,
		Consts: [][]int64{{cover.MaxEmit}, {cover.MaxEmit}, {cover.MaxEmit}},
		Handlers: []cover.Handler{{Event: cover.EvRealSent, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Const(0), B: cover.Imm(0), C: cover.Imm(100)},
			{Code: cover.OpEmit, A: cover.Imm(0)},
		}}}}
	set := &cover.Set{Side: cover.SideClient, Machines: []cover.Machine{m}}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	o.machines = cover.NewRuntime(set, cover.SeededRand(1), o.epoch, nil)
	for i := range 20 {
		link.sendData(coverTransportMessage(byte(i), 200))
	}
	if n := o.schedule.Len(); n > maxScheduledCover+cover.MaxEmit || n < maxScheduledCover {
		t.Fatalf("schedule holds %d", n)
	}
}

// TestModuleCoverMachinesNeedTheSwitch: a module's machines run only while the experimental switch is on, never on
// a constrained path, and an invalid set is refused.
func TestModuleCoverMachinesNeedTheSwitch(t *testing.T) {
	defer UseCoverMachines(nil)
	defer EnableCoverMachines(false)
	set := cover.BuiltinClient()
	custom := &cover.Set{Side: cover.SideClient, Machines: append([]cover.Machine(nil), set.Machines...)}
	UseCoverMachines(custom)
	if o, _, _ := coverSetup(t, cover.Strong, nil, CarrierHTTPS3, cover.Strong, 1); o.builtins != nil {
		t.Fatal("module machines without the switch")
	}
	EnableCoverMachines(true)
	o, _, _ := coverSetup(t, cover.Strong, nil, CarrierHTTPS3, cover.Strong, 1)
	if o.builtins == nil || !o.moduleCover {
		t.Fatal("switch on, module machines not used")
	}
	constrained := false
	o.cost = func() (bool, bool) { return false, constrained }
	if _, _, m := o.current(); m != o.machines {
		t.Fatal("module machines not running")
	}
	constrained = true
	if _, _, m := o.current(); m != o.builtins {
		t.Fatal("module machines on a constrained path")
	}
	UseCoverMachines(&cover.Set{Side: cover.SideRelay})
	if currentCoverMachines() != nil {
		t.Fatal("invalid set accepted")
	}
}
