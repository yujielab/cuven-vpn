package bbr3

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"
)

var (
	update = flag.Bool("update", false, "re-pin the outputs of the recorded traces in testdata")
	record = flag.Bool("record", false, "record the traces in testdata anew from the simulated paths")
)

var epoch0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

const mss = 1200

func newTest() *Controller {
	return New(Config{MSS: mss, InitialCwnd: 10 * mss, Rand: rand.New(rand.NewPCG(7, 7))}, epoch0)
}

// cells are the recorded paths: clean and lossy, short and long, a shallow buffer, delayed and stretch ACKs, ECN
// marking, application-limited and on/off (idle) senders.
var cells = []struct {
	name string
	l    link
}{
	{"clean-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, mss: mss}},
	{"lossy1-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, loss: 0.01, mss: mss}},
	{"lossy3-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, loss: 0.03, mss: mss}},
	{"shallow-20mbit-100ms", link{rate: 20e6 / 8, delay: 50 * time.Millisecond, queueBytes: 30e3, mss: mss}},
	{"applimited-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, appRate: 3e6 / 8, mss: mss}},
	{"stretch-50mbit-30ms", link{rate: 50e6 / 8, delay: 15 * time.Millisecond, queueBytes: 200e3, ackEvery: 8,
		ackDelay: 5 * time.Millisecond, mss: mss}},
	{"ecn-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 100e3, ceAbove: 6e3, mss: mss}},
	{"onoff-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, burst: 150e3,
		period: 700 * time.Millisecond, mss: mss}},
}

func cellNamed(name string) link {
	for _, c := range cells {
		if c.name == name {
			return c.l
		}
	}
	panic(name)
}

// TestPaths checks the controller's behaviour on the simulated paths: it fills a clean pipe and settles into CRUISE
// without a standing queue, keeps most of the rate at 1 % random loss and some at 3 %, follows the application when
// that is the limit, restarts from idle, never breaks an invariant or paces at 0, and probes min_rtt every 10 s.
func TestPaths(t *testing.T) {
	const dur, warm = 25 * time.Second, 5 * time.Second
	for _, cell := range cells {
		c := newTest()
		st := cell.l.run(c, 1, epoch0, dur, warm, false)
		util := st.delivered / (dur - warm).Seconds() / cell.l.rate
		rtt := st.rttSum / time.Duration(max(st.rttN, 1))
		total := 0
		for _, n := range st.modes {
			total += n
		}
		cruise := float64(st.modes[ProbeBWCruise]) / float64(max(total, 1))
		t.Logf("%s: utilisation %.3f, mean RTT %v, CRUISE %.2f, ProbeRTT %d, idle restarts %d, transitions %d",
			cell.name, util, rtt, cruise, st.probeRTTs, st.idleRestarts, len(st.transitions))
		if st.invariantErr != nil || st.zeroPacing != 0 {
			t.Errorf("%s: %v, %d sends at pacing 0", cell.name, st.invariantErr, st.zeroPacing)
		}
		base := 2 * cell.l.delay
		var minUtil float64
		switch cell.name {
		case "clean-10mbit-40ms":
			minUtil = 0.95
			if rtt > base*5/4 || cruise < 0.4 {
				t.Errorf("%s: mean RTT %v (want ≤ 1.25 × %v), CRUISE %.2f (want ≥ 0.4)", cell.name, rtt, base, cruise)
			}
		case "shallow-20mbit-100ms":
			minUtil = 0.93
		case "stretch-50mbit-30ms":
			minUtil = 0.9
		case "lossy1-10mbit-40ms":
			minUtil = 0.8
		case "lossy3-10mbit-40ms":
			minUtil = 0.3 // BBRv3 is expected to fall below v1 here (DESIGN17 A3b).
		case "ecn-10mbit-40ms":
			minUtil = 0.85
			if rtt > base+20*time.Millisecond {
				t.Errorf("%s: mean RTT %v, want the CE marks to hold the queue near %v", cell.name, rtt, base)
			}
		case "applimited-10mbit-40ms":
			if got := util * cell.l.rate / cell.l.appRate; got < 0.97 || rtt > base*5/4 {
				t.Errorf("%s: %.3f of the offered load at mean RTT %v", cell.name, got, rtt)
			}
		case "onoff-10mbit-40ms":
			if got := st.delivered / st.offered; got < 0.95 || st.idleRestarts < 20 {
				t.Errorf("%s: %.3f of the offered bursts, %d idle restarts", cell.name, got, st.idleRestarts)
			}
		}
		if util < minUtil {
			t.Errorf("%s: utilisation %.3f, want ≥ %.2f", cell.name, util, minUtil)
		}
		if cell.l.appRate == 0 && cell.l.burst == 0 && cell.l.loss == 0 && (st.probeRTTs < 2 || st.probeRTTs > 3) {
			t.Errorf("%s: %d ProbeRTTs in %v, want one per 10 s", cell.name, st.probeRTTs, dur)
		}
	}
}

// legal is the draft's state machine (§5.1.1, §5.3) as recorded traces can show it (no spurious-loss undo).
var legal = map[Mode][]Mode{
	Startup:       {Drain, ProbeRTT},
	Drain:         {ProbeBWDown, ProbeRTT},
	ProbeBWDown:   {ProbeBWCruise, ProbeBWRefill, ProbeRTT},
	ProbeBWCruise: {ProbeBWRefill, ProbeRTT},
	ProbeBWRefill: {ProbeBWUp, ProbeRTT},
	ProbeBWUp:     {ProbeBWDown, ProbeRTT},
	ProbeRTT:      {ProbeBWDown, Startup},
}

// chains are the multi-step transitions one event can make, in the per-ACK order (§5.2.3): Startup ends, Drain
// ends, DOWN finds it is time to cruise; ExitProbeRTT goes through DOWN to CRUISE; excess loss in UP starts DOWN
// before the cycle phase update. ProbeRTT can follow any of them.
var chains = map[[2]Mode]bool{
	{Startup, ProbeBWDown}: true, {Startup, ProbeBWCruise}: true, {Drain, ProbeBWCruise}: true,
	{ProbeRTT, ProbeBWCruise}: true, {ProbeBWUp, ProbeBWCruise}: true,
}

func legalStep(a, b Mode) bool {
	if a == b || b == ProbeRTT || chains[[2]Mode{a, b}] {
		return true
	}
	for _, n := range legal[a] {
		if n == b {
			return true
		}
	}
	return false
}

var gains = map[Mode][2]float64{ // Pacing and cwnd gains per state (§5.3).
	Startup: {startupPacingGain, 2}, Drain: {0.5, 2}, ProbeBWDown: {0.9, 2}, ProbeBWCruise: {1, 2},
	ProbeBWRefill: {1, 2}, ProbeBWUp: {1.25, 2.25}, ProbeRTT: {1, 0.5},
}

// checker holds the draft-07 rules a replay checks after every event, with its own min_rtt filter (§5.5.7) as an
// independent oracle for min_rtt and ProbeRTT entry.
type checker struct {
	minRTT      time.Duration
	minRTTStamp time.Time
	mode        Mode
}

func (k *checker) step(c *Controller, ev traceEvent) error {
	if err := c.Check(); err != nil {
		return err
	}
	m := c.mode
	if !legalStep(k.mode, m) {
		return fmt.Errorf("illegal transition %v → %v", k.mode, m)
	}
	if g := gains[m]; c.pacingGain != g[0] || c.cwndGain != g[1] {
		return fmt.Errorf("%v with gains %v/%v", m, c.pacingGain, c.cwndGain)
	}
	if k.mode == ProbeRTT && m != ProbeRTT {
		k.minRTTStamp = ev.At // CheckProbeRTTDone (§5.3.4.3), on an ACK or on a send after idle.
	}
	if ev.Kind != evAck {
		k.mode = m
		return nil
	}
	expired := !k.minRTTStamp.IsZero() && ev.At.Sub(k.minRTTStamp) > minRTTFilterLen
	if m == ProbeRTT && k.mode != ProbeRTT && !expired {
		return fmt.Errorf("ProbeRTT entered %v after min_rtt's stamp", ev.At.Sub(k.minRTTStamp))
	}
	if ev.RTT > 0 && (k.minRTT == 0 || ev.RTT < k.minRTT || expired) {
		k.minRTT, k.minRTTStamp = ev.RTT, ev.At
	}
	if k.minRTT != 0 && time.Duration(c.minRTT) != k.minRTT {
		return fmt.Errorf("min_rtt %v, the filter says %v", time.Duration(c.minRTT), k.minRTT)
	}
	k.mode = m
	pipe := c.minPipeCwnd()
	if c.cwnd < pipe {
		return fmt.Errorf("cwnd %v below MinPipeCwnd", c.cwnd)
	}
	if m.isProbeBW() && m != ProbeBWCruise && c.cwnd > max(c.inflightLongterm, pipe) {
		return fmt.Errorf("%v: cwnd %v above inflight_longterm %v", m, c.cwnd, c.inflightLongterm)
	}
	if c.cwnd > max(c.inflightShortterm, pipe) {
		return fmt.Errorf("cwnd %v above inflight_shortterm %v", c.cwnd, c.inflightShortterm)
	}
	if m == ProbeRTT && c.cwnd > c.probeRTTCwndValue() {
		return fmt.Errorf("ProbeRTT cwnd %v above %v", c.cwnd, c.probeRTTCwndValue())
	}
	if c.fullBwReached && !c.idleRestart && math.Abs(c.pacingRate-c.pacingGain*c.bw*0.99) > 1e-6*c.pacingRate {
		return fmt.Errorf("pacing %v, want %v·bw·0.99", c.pacingRate, c.pacingGain)
	}
	if c.bw > c.maxBw.get() || c.bw > c.bwShortterm {
		return fmt.Errorf("bw %v above max_bw %v or bw_shortterm %v", c.bw, c.maxBw.get(), c.bwShortterm)
	}
	return nil
}

// trace is a recorded run: the transport events a sender fed the controller, and the digest of every output the
// controller gave (state, window, pacing rate), pinned when recorded.
type trace struct {
	Draft  string
	Events []traceEvent
	Digest string
}

// replay feeds a recorded trace to a fresh controller, checking the draft's rules after every event, and returns
// the digest of its outputs.
func replay(tr *trace) (string, error) {
	c := newTest()
	k := &checker{mode: c.mode}
	states := map[uint64]PacketState{}
	h := sha256.New()
	var b [8]byte
	for i, ev := range tr.Events {
		switch ev.Kind {
		case evSend:
			states[ev.PN] = c.OnPacketSent(ev.At, ev.Size, ev.InFlight)
		case evPTO:
			c.OnPTO(ev.At, ev.InFlight)
		case evAck:
			a := AckEvent{Now: ev.At, RTT: ev.RTT, InFlight: ev.InFlight}
			for _, pn := range ev.Acked {
				a.Acked = append(a.Acked, states[pn])
				delete(states, pn)
			}
			for _, pn := range ev.Lost {
				a.Lost = append(a.Lost, states[pn])
				delete(states, pn)
			}
			a.ECNCE = ev.ECNCE
			c.OnAck(&a)
		}
		if err := k.step(c, ev); err != nil {
			return "", fmt.Errorf("event %d (%v): %w", i, ev.At.Sub(epoch0), err)
		}
		h.Write([]byte{byte(c.mode)})
		binary.BigEndian.PutUint64(b[:], math.Float64bits(c.cwnd))
		h.Write(b[:])
		binary.BigEndian.PutUint64(b[:], math.Float64bits(c.pacingRate))
		h.Write(b[:])
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// TestRecordedTraces replays the recorded ACK traces (DESIGN17 A3b's "differential test against the draft-07 state
// machine on recorded ACK traces"), checks every step against rules taken from the draft rather than from this code
// (legal transitions and chains, the gains of each state, the window bounds, the pacing formula, min_rtt and ProbeRTT
// entry against the checker's own filter), and compares the outputs with the digest pinned when the trace was
// recorded. It is not a comparison with a second implementation: none exists here. The digest pins behaviour; the
// rules check it; the unit tests below pin what neither reaches. -update re-pins the digests on the same
// inputs; -record records the inputs anew.
func TestRecordedTraces(t *testing.T) {
	for _, cell := range cells {
		path := filepath.Join("testdata", cell.name+".json.gz")
		var tr *trace
		if *record {
			st := cell.l.run(newTest(), 1, epoch0, 12*time.Second, 0, true)
			if len(st.events) > 60000 {
				st = cell.l.run(newTest(), 1, epoch0, 4*time.Second, 0, true)
			}
			tr = &trace{Draft: DraftRevision, Events: st.events}
		} else {
			tr = loadTrace(t, cell.name)
		}
		if tr.Draft != DraftRevision {
			t.Fatalf("%s: recorded against %s, the package implements %s", cell.name, tr.Draft, DraftRevision)
		}
		d, err := replay(tr)
		switch {
		case err != nil:
			t.Errorf("%s: %v", cell.name, err)
		case *record || *update:
			tr.Digest = d
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			if err := json.NewEncoder(zw).Encode(tr); err != nil {
				t.Fatal(err)
			}
			zw.Close()
			if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		case d != tr.Digest:
			t.Errorf("%s: outputs changed (digest %s, recorded %s); re-pin with -update only for a deliberate change", cell.name, d, tr.Digest)
		}
	}
}

// TestControllerSize holds DESIGN17's budget: at most 2 KiB per connection.
func TestControllerSize(t *testing.T) {
	if n := unsafe.Sizeof(Controller{}) + unsafe.Sizeof(rand.Rand{}) + unsafe.Sizeof(rand.PCG{}); n > 2048 {
		t.Fatalf("controller %d bytes, want ≤ 2048", n)
	}
	if n := unsafe.Sizeof(PacketState{}); n > 64 {
		t.Fatalf("PacketState %d bytes, want ≤ 64", n)
	}
}

// TestPTOAndSpuriousUndo covers the paths a bulk run rarely takes.
func TestPTOAndSpuriousUndo(t *testing.T) {
	c := newTest()
	now := epoch0
	var sent []PacketState
	for i := range 20 {
		sent = append(sent, c.OnPacketSent(now, mss, i*mss))
	}
	now = now.Add(time.Second)
	c.OnPTO(now, 20*mss)
	if c.Window() != 21*mss {
		t.Fatalf("window after PTO %d, want %d", c.Window(), 21*mss)
	}
	c.OnAck(&AckEvent{Now: now, Lost: sent, InFlight: 0})
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	// A packet sent after the timeout ends recovery and restores the window.
	now = now.Add(time.Millisecond)
	p := c.OnPacketSent(now, mss, 0)
	c.OnAck(&AckEvent{Now: now.Add(50 * time.Millisecond), Acked: []PacketState{p}, RTT: 50 * time.Millisecond})
	if c.inRecovery || c.Window() < 10*mss {
		t.Fatalf("recovery %v, window %d", c.inRecovery, c.Window())
	}
	c.OnSpuriousLoss()
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
}

// FuzzAckEvents feeds arbitrary event sequences (sends of any size, acknowledgements, duplicate acknowledgements,
// losses, CE marks, PTOs, spurious-loss undos, application-limited marks; times that also go backwards; any RTT)
// and requires the invariants to hold: a positive window that fits an int, a positive finite pacing rate.
func FuzzAckEvents(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1, 1, 2, 3, 4, 5, 6})
	f.Add(bytes.Repeat([]byte{0, 10, 0, 20, 1, 200, 2, 3}, 40))
	f.Add(bytes.Repeat([]byte{0, 1, 2, 130, 9, 62, 10, 0, 4, 255}, 30))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := newTest()
		now := epoch0
		var out, acked []PacketState
		inflight := 0
		for i := 0; i+1 < len(data); i += 2 {
			op, arg := data[i]%11, int(data[i+1])
			now = now.Add(time.Duration(int8(arg)) * 397 * time.Microsecond)
			switch op {
			case 0, 1:
				if c.CanSend(inflight) || op == 1 {
					size := 1 + arg*9
					out = append(out, c.OnPacketSent(now, size, inflight))
					inflight += size
				}
			case 2, 3, 4:
				n := min(arg%8, len(out))
				ev := AckEvent{Now: now, RTT: time.Duration(arg) * time.Millisecond}
				ev.Acked = append(ev.Acked, out[:n]...)
				acked = append(acked, out[:n]...)
				out = out[n:]
				if op == 3 && len(out) > 0 {
					ev.Lost, out = out[:1], out[1:]
				}
				if op == 4 {
					ev.ECNCE = arg << (arg % 24)
				}
				for _, p := range append(append([]PacketState{}, ev.Acked...), ev.Lost...) {
					inflight -= p.size
				}
				ev.InFlight = inflight
				c.OnAck(&ev)
			case 5:
				c.OnPTO(now, inflight)
			case 6:
				c.OnSpuriousLoss()
			case 7:
				c.SetAppLimited(inflight)
			case 8:
				if len(acked) > 0 { // A duplicate acknowledgement, against the contract.
					c.OnAck(&AckEvent{Now: now, Acked: acked[len(acked)-1-arg%len(acked):], InFlight: inflight})
				}
			case 9:
				size := 1 << (arg % 63)
				out = append(out, c.OnPacketSent(now, size, inflight))
				inflight = int(min(int64(inflight)+int64(min(size, maxDatagram)), 1<<50))
			case 10:
				now = now.Add(-time.Duration(arg) * time.Second) // A large step back.
			}
			if err := c.Check(); err != nil {
				t.Fatalf("op %d: %v (cwnd %v, pacing %v)", i/2, err, c.cwnd, c.pacingRate)
			}
			if c.Window() <= 0 || !c.CanSend(0) {
				t.Fatalf("op %d: window %d", i/2, c.Window())
			}
		}
	})
}

// TestLossOnlyEventInUpWaits: excess loss reported in an event that acknowledges nothing (a loss timer) ends the
// probe at that event's time: DOWN, then the 2–3 s wait, not an immediate REFILL from a stale stamp.
func TestLossOnlyEventInUpWaits(t *testing.T) {
	c := newTest()
	now := epoch0
	var ps []PacketState
	for i := range 50 {
		ps = append(ps, c.OnPacketSent(now, mss, i*mss))
	}
	now = now.Add(40 * time.Millisecond)
	c.OnAck(&AckEvent{Now: now, Acked: ps[:1], RTT: 40 * time.Millisecond, InFlight: 49 * mss})
	c.fullBwReached = true
	c.maxBw.update(1e6, c.cycleCount)
	c.boundBWForModel()
	c.startProbeBWRefill()
	c.startProbeBWUp(c.clock(now))
	c.checkProbeLoss = true
	now = now.Add(5 * time.Second)
	c.OnAck(&AckEvent{Now: now, Lost: ps[1:20], InFlight: 30 * mss})
	if c.mode != ProbeBWDown || c.cycleStamp != c.clock(now) {
		t.Fatalf("after excess loss in UP: %v, cycle stamp %v before the event", c.mode, time.Duration(c.clock(now)-c.cycleStamp))
	}
}

// TestNilRandDiffers: controllers made without a Rand draw different probe waits, so flows never probe in step.
func TestNilRandDiffers(t *testing.T) {
	a, b := New(Config{MSS: mss}, epoch0), New(Config{MSS: mss}, epoch0)
	same := 0
	for range 4 {
		a.pickProbeWait()
		b.pickProbeWait()
		if a.bwProbeWait == b.bwProbeWait {
			same++
		}
	}
	if same == 4 {
		t.Fatal("two controllers without a Rand draw the same probe waits")
	}
}

// TestWindowedMax: the filter keeps exactly the current unit and len-1 before it, and decays as the count advances
// with no sample (max_bw: two ProbeBW cycles, §2.11).
func TestWindowedMax(t *testing.T) {
	w := windowedMax{len: maxBwFilterLen}
	w.update(100, 0)
	w.update(50, 1)
	if w.get() != 100 {
		t.Fatalf("cycles 0–1: %v", w.get())
	}
	w.update(50, 2)
	if w.get() != 50 {
		t.Fatalf("cycle 0 should have left a 2-cycle window: %v", w.get())
	}
	w.advance(4)
	if w.get() != 0 {
		t.Fatalf("two cycles with no sample: %v", w.get())
	}
	r := windowedMax{len: extraAckedFilterLen}
	r.update(7, 0)
	r.update(3, 9)
	if r.get() != 7 {
		t.Fatalf("rounds 0–9: %v", r.get())
	}
	r.update(3, 10)
	if r.get() != 3 {
		t.Fatalf("round 0 should have left a 10-round window: %v", r.get())
	}
	r.setLen(1)
	r.update(1, 11)
	if r.get() != 1 {
		t.Fatalf("length 1: %v", r.get())
	}
}

// TestPacingNeverZero: with no bandwidth sample after the pipe is judged full (bw 0), the pacing rate keeps its
// last value, and Check would refuse a zero rate.
func TestPacingNeverZero(t *testing.T) {
	c := newTest()
	before := c.pacingRate
	c.fullBwReached, c.bw = true, 0
	c.setPacingRate()
	if c.pacingRate != before || c.Check() != nil {
		t.Fatalf("pacing %v (was %v), check %v", c.pacingRate, before, c.Check())
	}
	c.pacingRate = 0
	if c.Check() == nil {
		t.Fatal("Check accepts a zero pacing rate")
	}
}

// TestHugeSizes: sizes and MSS are bounded, so the window always fits an int.
func TestHugeSizes(t *testing.T) {
	for _, c := range []*Controller{newTest(), New(Config{MSS: 1 << 62, InitialCwnd: 1 << 62}, epoch0)} {
		inflight := 0
		var ps []PacketState
		for range 3 {
			ps = append(ps, c.OnPacketSent(epoch0, 1<<62, inflight))
			inflight += maxDatagram
		}
		c.OnAck(&AckEvent{Now: epoch0.Add(time.Second), Acked: ps, RTT: time.Second})
		if c.Window() <= 0 || c.Check() != nil || c.mss > maxDatagram {
			t.Fatalf("window %d, check %v, mss %v", c.Window(), c.Check(), c.mss)
		}
	}
}

// TestECNCount: a CE count costs one step whatever its size, and counts every mark as a loss event of the round.
func TestECNCount(t *testing.T) {
	c := newTest()
	p := c.OnPacketSent(epoch0, mss, 0)
	start := time.Now()
	c.OnAck(&AckEvent{Now: epoch0.Add(40 * time.Millisecond), Acked: []PacketState{p}, RTT: 40 * time.Millisecond, ECNCE: 1 << 30})
	if d := time.Since(start); d > 5*time.Millisecond || !c.lossInRound {
		t.Fatalf("%v for a large CE count; loss in round %v", d, c.lossInRound)
	}
	c = newTest()
	p = c.OnPacketSent(epoch0, mss, 0)
	c.OnAck(&AckEvent{Now: epoch0.Add(40 * time.Millisecond), Acked: []PacketState{p}, RTT: 40 * time.Millisecond, ECNCE: 5})
	if c.lossEventsInRound != 5 && !c.lossRoundStart {
		t.Fatalf("5 CE marks counted %d", c.lossEventsInRound)
	}
}

// TestRateSample: a multi-packet ACK samples from its newest packet (§4.1.2.3), and a sample over less than the
// connection's min_rtt is discarded.
func TestRateSample(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		c := newTest()
		a := c.OnPacketSent(epoch0, mss, 0)
		b := c.OnPacketSent(epoch0.Add(5*time.Millisecond), mss, mss)
		acked := []PacketState{a, b}
		if reverse {
			acked = []PacketState{b, a}
		}
		c.OnAck(&AckEvent{Now: epoch0.Add(45 * time.Millisecond), Acked: acked, RTT: 40 * time.Millisecond})
		if c.rs.lastEnd != b.sendTime {
			t.Fatalf("reverse %v: sample from send time %v, want %v", reverse, c.rs.lastEnd, b.sendTime)
		}
	}
	c := newTest()
	a := c.OnPacketSent(epoch0, mss, 0)
	c.OnAck(&AckEvent{Now: epoch0.Add(40 * time.Millisecond), Acked: []PacketState{a}, RTT: 40 * time.Millisecond})
	// A sample whose interval (0.5 ms) is shorter than min_rtt (40 ms) gives no rate.
	q := c.OnPacketSent(epoch0.Add(86*time.Millisecond), mss, 0)
	c.OnAck(&AckEvent{Now: epoch0.Add(86500 * time.Microsecond), Acked: []PacketState{q}})
	if c.rs.interval >= c.connMinRTT || c.rs.deliveryRate != 0 {
		t.Fatalf("interval %v below min_rtt %v gave rate %v", time.Duration(c.rs.interval), time.Duration(c.connMinRTT), c.rs.deliveryRate)
	}
}

// TestStartupHighLossExit: six or more loss events in a round, in recovery, with more than 2 % of the inflight
// lost, end Startup (§5.3.1.3) with inflight_longterm set.
func TestStartupHighLossExit(t *testing.T) {
	c := newTest()
	t0 := epoch0
	var ps []PacketState
	for i := range 50 {
		ps = append(ps, c.OnPacketSent(t0, mss, i*mss))
	}
	tA := t0.Add(40 * time.Millisecond)
	c.OnAck(&AckEvent{Now: tA, Acked: ps[:1], Lost: ps[1:8], RTT: 40 * time.Millisecond, InFlight: 42 * mss})
	p := c.OnPacketSent(tA, mss, 42*mss) // Sent as recovery begins: its ACK keeps recovery.
	c.OnAck(&AckEvent{Now: tA.Add(10 * time.Millisecond), Lost: ps[8:12], InFlight: 39 * mss})
	c.OnAck(&AckEvent{Now: tA.Add(41 * time.Millisecond), Acked: []PacketState{p}, RTT: 41 * time.Millisecond, InFlight: 38 * mss})
	if c.mode == Startup || !c.fullBwReached || math.IsInf(c.inflightLongterm, 1) || c.undoMode != Startup {
		t.Fatalf("after heavy loss in Startup: %v, full %v, inflight_longterm %v", c.mode, c.fullBwReached, c.inflightLongterm)
	}
}

// TestLowerBoundsOnLoss: a round with loss outside the probing states lowers bw_shortterm and inflight_shortterm by
// Beta (§5.5.10.3); in a probing state it does not.
func TestLowerBoundsOnLoss(t *testing.T) {
	c := newTest()
	c.maxBw.update(1e6, 0)
	c.cwnd = 100 * mss
	c.mode, c.lossInRound = ProbeBWCruise, true
	c.adaptLowerBoundsFromCongestion()
	if c.bwShortterm != 0.7e6 || c.inflightShortterm != 70*mss {
		t.Fatalf("CRUISE: bw_shortterm %v, inflight_shortterm %v", c.bwShortterm, c.inflightShortterm)
	}
	c.resetShortTermModel()
	c.mode = ProbeBWUp
	c.adaptLowerBoundsFromCongestion()
	if !math.IsInf(c.bwShortterm, 1) {
		t.Fatalf("UP lowered bw_shortterm to %v", c.bwShortterm)
	}
}

// TestRenoCoexistenceInPackets: the round bound is the target inflight in packets, capped at 63 (§5.3.3.8.2).
func TestRenoCoexistenceInPackets(t *testing.T) {
	c := newTest()
	c.minRTT, c.bw, c.cwnd = int64(10*time.Millisecond), 10*mss/0.01, 1e9 // BDP of 10 packets.
	c.roundsSinceProbe = 9
	if c.isRenoCoexistenceProbeTime() {
		t.Fatal("9 rounds with a 10-packet target")
	}
	c.roundsSinceProbe = 10
	if !c.isRenoCoexistenceProbeTime() {
		t.Fatal("10 rounds with a 10-packet target")
	}
	c.bw = 1e12
	c.roundsSinceProbe = 63
	if !c.isRenoCoexistenceProbeTime() {
		t.Fatal("63 rounds with a huge target")
	}
}

// reno is a minimal NewReno for the per-ACK cost comparison: what the fork's sender does per acknowledgement.
type reno struct{ cwnd, ssthresh, acked float64 }

func (r *reno) onAck(n float64) {
	if r.cwnd < r.ssthresh {
		r.cwnd += n
		return
	}
	r.acked += n
	if r.acked >= r.cwnd {
		r.acked -= r.cwnd
		r.cwnd += mss
	}
}

func loadTrace(tb testing.TB, name string) *trace {
	f, err := os.Open(filepath.Join("testdata", name+".json.gz"))
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		tb.Fatal(err)
	}
	var tr trace
	if err := json.NewDecoder(zr).Decode(&tr); err != nil {
		tb.Fatal(err)
	}
	return &tr
}

// benchReplay replays the recorded clean and lossy traces, every send and acknowledgement, through onSend and
// onAck, and reports the time per acknowledgement event: DESIGN17's CPU line is BBRv3 at most 0.05 µs per ACK
// event above NewReno, so BenchmarkReplay's ns/ack minus BenchmarkRenoReplay's is the figure (sends included on
// both sides).
func benchReplay(b *testing.B, onSend func(ev *traceEvent) PacketState, onAck func(ev *AckEvent), reset func()) {
	var evs []traceEvent
	for _, name := range []string{"clean-10mbit-40ms", "lossy1-10mbit-40ms"} {
		evs = append(evs, loadTrace(b, name).Events...)
	}
	acks := 0
	var maxPN uint64
	for _, ev := range evs {
		if ev.Kind == evAck {
			acks++
		}
		maxPN = max(maxPN, ev.PN)
	}
	states := make([]PacketState, maxPN+1)
	ack := &AckEvent{}
	b.ResetTimer()
	for range b.N {
		reset()
		for i := range evs {
			ev := &evs[i]
			switch ev.Kind {
			case evSend:
				states[ev.PN] = onSend(ev)
			case evAck:
				ack.Now, ack.RTT, ack.InFlight = ev.At, ev.RTT, ev.InFlight
				ack.Acked, ack.Lost = ack.Acked[:0], ack.Lost[:0]
				for _, pn := range ev.Acked {
					ack.Acked = append(ack.Acked, states[pn])
				}
				for _, pn := range ev.Lost {
					ack.Lost = append(ack.Lost, states[pn])
				}
				onAck(ack)
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(acks), "ns/ack")
}

func BenchmarkReplay(b *testing.B) {
	var c *Controller
	benchReplay(b, func(ev *traceEvent) PacketState { return c.OnPacketSent(ev.At, ev.Size, ev.InFlight) },
		func(ev *AckEvent) { c.OnAck(ev) }, func() { c = newTest() })
}

func BenchmarkRenoReplay(b *testing.B) {
	var r *reno
	benchReplay(b, func(ev *traceEvent) PacketState { return PacketState{size: ev.Size} },
		func(ev *AckEvent) {
			for i := range ev.Acked {
				r.onAck(float64(ev.Acked[i].size))
			}
			if len(ev.Lost) > 0 {
				r.cwnd = max(r.cwnd/2, 2*mss)
				r.ssthresh = r.cwnd
			}
		}, func() { r = &reno{cwnd: 10 * mss, ssthresh: 1e12} })
}

// TestACKAggregation: data acknowledged faster than bw over the interval counts as extra_acked (§5.5.9), which
// raises max_inflight.
func TestACKAggregation(t *testing.T) {
	c := newTest()
	c.bw, c.cwnd = 1e6, 1e6 // 1 MB/s: 10 KB expected in 10 ms; extra_acked is capped by cwnd.
	// 20 KB at 10 ms starts an interval (nothing was ahead of the expectation); 30 KB more 10 ms later is 50 KB in
	// an interval that expected 10 KB.
	t0 := c.extraAckedStart
	c.rs.newlyAcked = 20e3
	c.updateACKAggregation(t0 + int64(10*time.Millisecond))
	c.rs.newlyAcked = 30e3
	c.updateACKAggregation(t0 + int64(20*time.Millisecond))
	if got := c.extraAcked.get(); got != 40e3 {
		t.Fatalf("extra_acked %v, want 40000", got)
	}
	before := c.quantizationBudget(c.bdpMultiple(c.cwndGain))
	c.setCwnd()
	if c.maxInflight != c.quantizationBudget(c.bdpMultiple(c.cwndGain)+40e3) || c.maxInflight <= before {
		t.Fatalf("max_inflight %v without the aggregation allowance", c.maxInflight)
	}
}

// TestStartupPacing: Startup paces at StartupPacingGain · InitialCwnd / SRTT (§5.6.2), from Config.SRTT, or from
// the first RTT sample when none was given; never at the 1 ms placeholder once an RTT is known.
func TestStartupPacing(t *testing.T) {
	const iw, srtt = 10 * mss, 40 * time.Millisecond
	want := startupPacingGain * iw / srtt.Seconds()
	c := New(Config{MSS: mss, InitialCwnd: iw, SRTT: srtt}, epoch0)
	if math.Abs(c.PacingRate()-want) > 0.01*want {
		t.Fatalf("with SRTT: pacing %v, want %v", c.PacingRate(), want)
	}
	c = New(Config{MSS: mss, InitialCwnd: iw}, epoch0)
	p := c.OnPacketSent(epoch0, mss, 0)
	c.OnAck(&AckEvent{Now: epoch0.Add(srtt), Acked: []PacketState{p}, RTT: srtt})
	if math.Abs(c.PacingRate()-want) > 0.01*want {
		t.Fatalf("after the first RTT sample: pacing %v, want %v", c.PacingRate(), want)
	}
	// On the simulated clean path, Startup never paces far above what the first round trip allows.
	l := cellNamed("clean-10mbit-40ms")
	c = newTest()
	l.run(c, 1, epoch0, 300*time.Millisecond, 0, false)
	if c.mode == Startup && c.PacingRate() > 4*startupPacingGain*l.rate {
		t.Fatalf("Startup pacing %v against a %v B/s link", c.PacingRate(), l.rate)
	}
}

// TestSpuriousUndoEndsRecovery: undoing a spurious loss ends loss recovery (§5.6.4.4).
func TestSpuriousUndoEndsRecovery(t *testing.T) {
	c := newTest()
	var ps []PacketState
	for i := range 10 {
		ps = append(ps, c.OnPacketSent(epoch0, mss, i*mss))
	}
	c.OnAck(&AckEvent{Now: epoch0.Add(40 * time.Millisecond), Acked: ps[:1], Lost: ps[1:2], RTT: 40 * time.Millisecond, InFlight: 8 * mss})
	if !c.inRecovery {
		t.Fatal("no recovery after a loss")
	}
	c.OnSpuriousLoss()
	if c.inRecovery {
		t.Fatal("still in recovery after the undo")
	}
}

// TestBeforeSendRestartsFromIdle: OnBeforeSend after idle restarts at once (ProbeBW: pacing at bw), before the
// packet is scheduled.
func TestBeforeSendRestartsFromIdle(t *testing.T) {
	c := newTest()
	c.fullBwReached = true
	c.maxBw.update(1e6, 0)
	c.boundBWForModel()
	c.startProbeBWDown(0)
	c.startProbeBWCruise()
	c.pacingRate = 5e6
	c.SetAppLimited(0)
	c.OnBeforeSend(epoch0.Add(time.Second), 0)
	if !c.idleRestart || math.Abs(c.pacingRate-0.99e6) > 1 {
		t.Fatalf("idle restart %v, pacing %v", c.idleRestart, c.pacingRate)
	}
}
