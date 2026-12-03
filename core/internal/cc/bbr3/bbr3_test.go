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

// cells are the recorded paths: clean and lossy, short and long, bulk and application-limited.
var cells = []struct {
	name string
	l    link
	dur  time.Duration
}{
	{"clean-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, mss: mss}, 25 * time.Second},
	{"lossy1-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, loss: 0.01, mss: mss}, 25 * time.Second},
	{"lossy3-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, loss: 0.03, mss: mss}, 25 * time.Second},
	{"shallow-20mbit-100ms", link{rate: 20e6 / 8, delay: 50 * time.Millisecond, queueBytes: 30e3, mss: mss}, 25 * time.Second},
	{"applimited-10mbit-40ms", link{rate: 10e6 / 8, delay: 20 * time.Millisecond, queueBytes: 50e3, appRate: 3e6 / 8, mss: mss}, 25 * time.Second},
}

// TestPaths checks the controller's behaviour on the simulated paths: it fills a clean pipe without a standing
// queue, stays usable at 1 % random loss, follows the application when that is the limit, never breaks an
// invariant, and probes min_rtt about every 10 s.
func TestPaths(t *testing.T) {
	for _, cell := range cells {
		c := newTest()
		warm := 5 * time.Second
		st := cell.l.run(c, 1, epoch0, cell.dur, warm, false)
		util := st.delivered / (cell.dur - warm).Seconds() / cell.l.rate
		rtt := st.rttSum / time.Duration(max(st.rttN, 1))
		t.Logf("%s: utilisation %.3f, mean RTT %v, ProbeRTT %d, transitions %d", cell.name, util, rtt, st.probeRTTs, len(st.transitions))
		if st.invariantErr != nil {
			t.Errorf("%s: %v", cell.name, st.invariantErr)
		}
		base := 2 * cell.l.delay
		switch cell.name {
		case "clean-10mbit-40ms", "shallow-20mbit-100ms":
			if util < 0.93 {
				t.Errorf("%s: utilisation %.3f, want ≥ 0.93", cell.name, util)
			}
			if rtt > base*3/2 {
				t.Errorf("%s: mean RTT %v, want ≤ 1.5 × %v", cell.name, rtt, base)
			}
		case "lossy1-10mbit-40ms":
			if util < 0.5 {
				t.Errorf("%s: utilisation %.3f, want ≥ 0.5", cell.name, util)
			}
		case "applimited-10mbit-40ms":
			if got := util * cell.l.rate / cell.l.appRate; got < 0.97 || rtt > base*5/4 {
				t.Errorf("%s: %.3f of the offered load at mean RTT %v", cell.name, got, rtt)
			}
		}
		if cell.l.appRate == 0 && cell.l.loss == 0 && (st.probeRTTs < 2 || st.probeRTTs > 3) {
			t.Errorf("%s: %d ProbeRTTs in %v, want one per 10 s", cell.name, st.probeRTTs, cell.dur)
		}
	}
}

// legal is the draft's state machine (§5.1.1, §5.3, §5.5.11): the transitions one step may take.
var legal = map[Mode][]Mode{
	Startup:       {Drain, ProbeRTT},
	Drain:         {ProbeBWDown, ProbeRTT, Startup},
	ProbeBWDown:   {ProbeBWCruise, ProbeBWRefill, ProbeRTT, Startup},
	ProbeBWCruise: {ProbeBWRefill, ProbeRTT, Startup},
	ProbeBWRefill: {ProbeBWUp, ProbeRTT, Startup},
	ProbeBWUp:     {ProbeBWDown, ProbeBWRefill, ProbeRTT, Startup},
	ProbeRTT:      {ProbeBWDown, Startup},
}

// reachable reports whether b follows a within steps transitions (one event can chain several, as ExitProbeRTT
// goes through DOWN to CRUISE).
func reachable(a, b Mode, steps int) bool {
	if steps == 0 {
		return false
	}
	for _, n := range legal[a] {
		if n == b || reachable(n, b, steps-1) {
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
	if m != k.mode && !reachable(k.mode, m, 3) {
		return fmt.Errorf("illegal transition %v → %v", k.mode, m)
	}
	if g := gains[m]; c.pacingGain != g[0] || c.cwndGain != g[1] {
		return fmt.Errorf("%v with gains %v/%v", m, c.pacingGain, c.cwndGain)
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
	if k.mode == ProbeRTT && m != ProbeRTT {
		k.minRTTStamp = ev.At // CheckProbeRTTDone (§5.3.4.3).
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

// TestRecordedTraces is the differential test against the draft-07 state machine (DESIGN17 A3b): it replays the
// recorded ACK traces, checks every step against the draft's rules (legal transitions, the gains of each state,
// the window bounds, the pacing formula, and min_rtt and ProbeRTT entry against the checker's own filter), and
// compares the outputs with the digest pinned when the trace was recorded. -update re-pins the digests on the same
// inputs; -record records the inputs anew.
func TestRecordedTraces(t *testing.T) {
	for _, cell := range cells {
		path := filepath.Join("testdata", cell.name+".json.gz")
		var tr *trace
		if *record {
			st := cell.l.run(newTest(), 1, epoch0, 12*time.Second, 0, true)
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

// FuzzAckEvents feeds arbitrary event sequences (sends, acknowledgements, losses, CE marks, PTOs, spurious-loss
// undos, application-limited marks, with arbitrary times and RTTs) and requires the invariants to hold.
func FuzzAckEvents(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 1, 1, 2, 3, 4, 5, 6})
	f.Add(bytes.Repeat([]byte{0, 10, 0, 20, 1, 200, 2, 3}, 40))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := newTest()
		now := epoch0
		var out []PacketState
		inflight := 0
		for i := 0; i+1 < len(data); i += 2 {
			op, arg := data[i]%8, int(data[i+1])
			now = now.Add(time.Duration(arg) * 97 * time.Microsecond)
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
				out = out[n:]
				if op == 3 && len(out) > 0 {
					ev.Lost, out = out[:1], out[1:]
				}
				if op == 4 {
					ev.ECNCE = arg % 3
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
			}
			if err := c.Check(); err != nil {
				t.Fatalf("op %d: %v (cwnd %v, pacing %v)", i/2, err, c.cwnd, c.pacingRate)
			}
			if c.Window() <= 0 {
				t.Fatalf("op %d: window %d", i/2, c.Window())
			}
		}
	})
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
