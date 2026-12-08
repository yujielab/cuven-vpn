//go:build fieldlab && advlab && linux

package speed

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// labThrottle applies the Solomon client role's R18 udp-throttle switches (wg/throttle_fast.go) from its
// environment: CUVEN_R18_THROTTLE_ARM=1 arms the throttle windows from TCP 加速's streams, CUVEN_R18_THROTTLE_FAST=1
// turns the fast path on, CUVEN_R18_THROTTLE_TRACE=FILE logs the sampler's slots.
func labThrottle() {
	wg.EnableThrottleStreamArm(os.Getenv("CUVEN_R18_THROTTLE_ARM") == "1")
	wg.EnableFastThrottle(os.Getenv("CUVEN_R18_THROTTLE_FAST") == "1")
	if p := os.Getenv("CUVEN_R18_THROTTLE_TRACE"); p != "" {
		wg.SetThrottleFastTrace(p)
	}
}

// The UDP throttle cells (R18 robustness, udp-throttle): an ISP that shapes UDP to 1–2 Mbit/s with a token-bucket
// policer and leaves TCP alone, on the matrix's 20 Mbit/s 80 ms line. One long download per run; the policer is on
// before the row's client starts ("from the start") or switched on Onset into the download ("mid-transfer"). The
// cells: the time from the onset until goodput is back above ThrottleRecovered of the line rate, the bytes carried
// in the Span after the onset, whether the download's inner TCP connection lasted to the end, and how often the
// row's client moved to TCP. With Bps 0 the same job runs on a control path (no policer), where a move to TCP is a
// false switch.

// ThrottleSpec is one throttle cell: Path with a UDP-only policer of Bps and Burst, one bucket for all UDP both
// ways (Bps 0: none, a control cell).
type ThrottleSpec struct {
	Key   string
	Path  Path
	Bps   int64
	Burst int
	// Onset is how long into the download the policer starts; 0 with FromStart set: before the row's client starts.
	Onset     time.Duration
	FromStart bool
	// Span is how long the download runs after the onset (after its own start for FromStart and for controls).
	Span time.Duration
}

// ThrottleBurst is the policers' bucket: 30 KB, as the matrix's policed class.
const ThrottleBurst = 30_000

// ThrottleRecovered is the share of the line rate a row must carry again to count as recovered, held over
// ThrottleHold.
const (
	ThrottleRecovered = 0.8
	ThrottleHold      = 3 * time.Second
	throttleSlot      = 500 * time.Millisecond
)

// ThrottleSpecs are the brief's cells: UDP policed to 1 and to 2 Mbit/s, from the start and 20 s into the download,
// 120 s measured after the onset.
func ThrottleSpecs() []ThrottleSpec {
	base := func() Path { return symmetric("20 Mbit/s 80 ms", MatrixRTT, MatrixRate, 0, nil) }
	var out []ThrottleSpec
	for _, mb := range []int64{1, 2} {
		p := base()
		p.Name = fmt.Sprintf("UDP policed to %d Mbit/s from the start (TCP untouched), 20 Mbit/s 80 ms", mb)
		out = append(out, ThrottleSpec{Key: fmt.Sprintf("start%d", mb), Path: p, Bps: mb * mbit, Burst: ThrottleBurst, FromStart: true, Span: 120 * time.Second})
		p = base()
		p.Name = fmt.Sprintf("UDP policed to %d Mbit/s 20 s into the download (TCP untouched), 20 Mbit/s 80 ms", mb)
		out = append(out, ThrottleSpec{Key: fmt.Sprintf("mid%d", mb), Path: p, Bps: mb * mbit, Burst: ThrottleBurst, Onset: 20 * time.Second, Span: 120 * time.Second})
	}
	return out
}

// ThrottleControls are the false-switch gate's paths, none of them throttled: clean; 1 % and 3 % random loss; a
// 1 s FIFO; a genuinely slow 2 Mbit/s line (UDP and TCP alike), with the default queue and with a shallow 30 KB
// one, which drops like a policer but for TCP too.
func ThrottleControls() []ThrottleSpec {
	mk := func(key, name string, rate int64, loss float64, queue int) ThrottleSpec {
		p := symmetric(name, MatrixRTT, rate, loss, nil)
		p.Up.QueueBytes, p.Down.QueueBytes = queue, queue
		return ThrottleSpec{Key: key, Path: p, Span: 120 * time.Second}
	}
	return []ThrottleSpec{
		mk("ctl-clean", "control, clean: 20 Mbit/s 80 ms", MatrixRate, 0, 0),
		mk("ctl-loss1", "control, 1 % loss: 20 Mbit/s 80 ms", MatrixRate, 0.01, 0),
		mk("ctl-loss3", "control, 3 % loss: 20 Mbit/s 80 ms", MatrixRate, 0.03, 0),
		mk("ctl-bloat", "control, bloated: 1 s FIFO, 20 Mbit/s 80 ms", MatrixRate, 0, MatrixRate/8),
		mk("ctl-slow2", "control, slow line: 2 Mbit/s 80 ms for UDP and TCP alike", 2*mbit, 0, 0),
		mk("ctl-slow2-shallow", "control, slow line with a shallow 30 KB queue: 2 Mbit/s 80 ms for UDP and TCP alike", 2*mbit, 0, ThrottleBurst),
	}
}

// udpPolicer is a bridge Filter that polices UDP with one token bucket per direction once armed (the emulator's own
// policer, emulate.Link with nothing but the policer, so it drops exactly as a Path policer would).
type udpPolicer struct {
	links   [2]*emulate.Link
	armedAt atomic.Int64 // Unix nanoseconds; 0: not armed
	dropped [2]atomic.Uint64
}

func newUDPPolicer(bps int64, burst int) *udpPolicer {
	cfg := emulate.Config{Policers: []emulate.Policer{{Scope: emulate.ScopeLink, Match: emulate.MatchUDP, Bps: bps, Burst: burst}}}
	return &udpPolicer{links: [2]*emulate.Link{emulate.NewLink(cfg, 1), emulate.NewLink(cfg, 2)}}
}

func (u *udpPolicer) arm() { u.armedAt.CompareAndSwap(0, time.Now().UnixNano()) }

// filter is the Filter: each direction's reader calls it from its own goroutine, so each link has one caller.
func (u *udpPolicer) filter(pkt []byte, up bool, now time.Time) (drop, reset bool) {
	if u.armedAt.Load() == 0 {
		return false, false
	}
	p, ok := packetOf(pkt, up)
	if !ok || p.Flow.Proto != emulate.UDP {
		return false, false
	}
	if _, reason := u.links[dir(up)].Process(now, p); reason != emulate.Delivered {
		u.dropped[dir(up)].Add(1)
		return true, false
	}
	return false, false
}

// throttleRun is what one run of a throttle cell measured.
type throttleRun struct {
	recover    float64 // s from the onset; the span when never
	recovered  bool
	megabytes  float64 // carried in the span after the onset
	reconnects int     // the download's inner TCP connection ended and was redialled this often
	tcpMoves   int     // "carrier=tcp" entries the Solomon client logged
	series     []int64 // bytes per throttleSlot from the download's start
	policed    [2]uint64
}

// ThrottleCells runs spec on every protocol: one download per run. The cells are, in order: recovery time, megabytes
// in the span, inner TCP survival (1: the first connection lasted) and the client's moves to TCP.
func ThrottleCells(spec ThrottleSpec, protocols []Protocol, set Settings) []fieldlab.Cell {
	path := spec.Path
	what := "control (no policer)"
	if spec.Bps > 0 {
		what = fmt.Sprintf("UDP policer %d Mbit/s, %d KB bucket, both ways", spec.Bps/mbit, spec.Burst/1000)
	}
	rec := newCell("throttle recovery, "+path.Name, fmt.Sprintf("time from the onset until goodput holds ≥ %.0f %% of the line rate for %v (%v when never); %s", ThrottleRecovered*100, ThrottleHold, spec.Span, what), "s", false, path, protocols, set)
	mb := newCell("throttle megabytes, "+path.Name, fmt.Sprintf("megabytes downloaded in the %v after the onset; %s", spec.Span, what), "MB", true, path, protocols, set)
	surv := newCell("throttle inner TCP survival, "+path.Name, "1 when the download's inner TCP connection lasted the whole run, 0 when it ended and was redialled", "share", true, path, protocols, set)
	moves := newCell("throttle moves to TCP, "+path.Name, "times the client's carrier became TCP during the run (Solomon rows; a control cell's are false switches)", "moves", false, path, protocols, set)
	cells := []*fieldlab.Cell{&rec, &mb, &surv, &moves}
	notRun := preflight(path, protocols, set)
	for _, c := range cells {
		prepare(c, notRun)
	}
	extra := map[[2]int]throttleRun{}
	errs := map[[2]int]error{}
	runCell(&rec, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var tr throttleRun
		err := throttleSession(spec, protocols[k], set, seed, &tr)
		run := result(tr.recover, err, spec.Span.Seconds())
		if err == nil && !tr.recovered {
			run.Flag = "never recovered"
		}
		run.Intervals = tr.series
		extra[[2]int{k, i}], errs[[2]int{k, i}] = tr, err
		return run
	})
	for n, dst := range []*fieldlab.Cell{&mb, &surv, &moves} {
		runs := map[[2]int]fieldlab.Run{}
		for key, tr := range extra {
			v := [3]float64{tr.megabytes, map[bool]float64{true: 1, false: 0}[tr.reconnects == 0], float64(tr.tcpMoves)}[n]
			runs[key] = result(v, errs[key], 0)
		}
		copyRuns(&rec, dst, runs)
	}
	// The carrier log reaches Run.Session only after the measure returns (withCarrierState), so the moves are
	// counted from it here.
	for k := range rec.Rows {
		for j, r := range rec.Rows[k].Runs {
			if r.Harness == "" && j < len(moves.Rows[k].Runs) {
				moves.Rows[k].Runs[j].Value = float64(carrierMoves(r.Session))
			}
		}
	}
	for _, c := range cells {
		c.Finish()
		judge(c, path)
	}
	return []fieldlab.Cell{rec, mb, surv, moves}
}

// carrierMoves counts the changes to the TCP carrier in a Run.Session log ("+1.0s carrier=https3 … | +80.2s
// carrier=tcp …"): entries naming TCP whose predecessor did not.
func carrierMoves(session string) int {
	n, prev := 0, false
	for _, e := range strings.Split(session, "|") {
		tcp := strings.Contains(e, "carrier=tcp")
		if tcp && !prev {
			n++
		}
		prev = tcp
	}
	return n
}

// throttleSession is withSession with the policer installed before the client starts (FromStart) or armed Onset
// into the download.
func throttleSession(spec ThrottleSpec, p Protocol, set Settings, seed uint64, tr *throttleRun) error {
	bridgeSeq++
	b, err := StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), spec.Path, seed)
	if err != nil {
		return harness(err)
	}
	defer b.Close()
	if _, err := b.SetDefaultSender(set.Sender); err != nil {
		return harness(err)
	}
	var pol *udpPolicer
	if spec.Bps > 0 {
		pol = newUDPPolicer(spec.Bps, spec.Burst)
		b.SetFilter(pol.filter)
		if spec.FromStart {
			pol.arm()
		}
	}
	stop, err := StartOrigin(b, set.Sender)
	if err != nil {
		return harness(err)
	}
	defer stop()
	s, err := p.Start(b)
	if err != nil {
		return local(fmt.Errorf("start %s: %w", p.Name(), err))
	}
	defer s.Stop()
	if err := CheckVia(b, s); err != nil {
		return local(err)
	}
	total := spec.Onset + spec.Span
	job := Job{Kind: "series", Measure: total, Deadline: total + 30*time.Second, Sender: set.Sender}
	if pol != nil && !spec.FromStart {
		t := time.AfterFunc(spec.Onset, pol.arm)
		defer t.Stop()
	}
	before := b.Health()
	began := time.Now()
	r, err := Run(b, s, job)
	// The policer's drops are the cell, not the bridge's own error: Health counts them as Filtered, which voids
	// nothing; lag and overflow still void the run.
	if why := b.Health().Since(before).VoidFor(job.Kind); why != "" {
		return harness(fmt.Errorf("void: %s", why))
	}
	if err != nil {
		return err
	}
	onset := spec.Onset
	if pol != nil && !spec.FromStart {
		// The onset on the download's own clock: the driver started a little after began (its process start).
		armed := time.Unix(0, pol.armedAt.Load())
		start := time.Unix(0, r.End).Add(-time.Duration(r.Seconds * float64(time.Second)))
		if armed.IsZero() || armed.Before(began) {
			return harness(fmt.Errorf("the policer was not armed during the download"))
		}
		onset = armed.Sub(start)
	}
	if pol != nil {
		tr.policed = [2]uint64{pol.dropped[0].Load(), pol.dropped[1].Load()}
	}
	tr.series, tr.reconnects = r.Series, r.Reconnects
	tr.recover, tr.recovered, tr.megabytes = throttleFigures(r.Series, onset, spec.Span, float64(spec.Path.Down.RateBps))
	return nil
}

// throttleFigures reads a download's series (bytes per throttleSlot): the time from onset to the start of the first
// ThrottleHold window whose mean goodput is at least ThrottleRecovered of line (span and false when there is none),
// and the megabytes in the span after onset.
func throttleFigures(series []int64, onset, span time.Duration, line float64) (recover float64, recovered bool, megabytes float64) {
	first := int((onset + throttleSlot - 1) / throttleSlot) // the first whole slot after the onset
	last := min(len(series), int((onset+span)/throttleSlot))
	var sum int64
	for i := first; i < last; i++ {
		sum += series[i]
	}
	megabytes = float64(sum) / 1e6
	hold := int(ThrottleHold / throttleSlot)
	need := ThrottleRecovered * line / 8 * ThrottleHold.Seconds()
	for i := first; i+hold <= last; i++ {
		var w int64
		for _, v := range series[i : i+hold] {
			w += v
		}
		if float64(w) >= need {
			return (time.Duration(i)*throttleSlot - onset).Seconds(), true, megabytes
		}
	}
	return span.Seconds(), false, megabytes
}

// series is the "series" job: a download for Measure, counted in throttleSlot slots from its start. When its
// connection ends early it is dialled again (after 200 ms, until the time is up) and Reconnects counts it: the
// bytes are what an application that retries would have got, and Reconnects 0 means the first inner TCP connection
// lasted.
func series(ctx context.Context, job Job) (Result, error) {
	var count atomic.Int64
	var reconnects atomic.Int64
	begin := time.Now()
	end := begin.Add(job.Measure)
	runCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	firstErr := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for n := 0; runCtx.Err() == nil; n++ {
			if n > 0 {
				reconnects.Add(1)
				select {
				case <-runCtx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
			}
			c, err := dial(runCtx, job, OriginBulk)
			if err != nil {
				if n == 0 {
					firstErr <- err
					return
				}
				reconnects.Add(-1) // counted once per lost connection, not per failed dial
				continue
			}
			if n == 0 {
				firstErr <- nil
			}
			stop := context.AfterFunc(runCtx, func() { _ = c.Close() })
			if _, err := io.WriteString(c, "DOWN\n"); err == nil {
				for {
					m, err := c.Read(buf)
					count.Add(int64(m))
					if err != nil {
						break
					}
				}
			}
			stop()
			_ = c.Close()
		}
	}()
	if err := <-firstErr; err != nil {
		return Result{}, err
	}
	var out []int64
	prev := int64(0)
	tick := time.NewTicker(throttleSlot)
	defer tick.Stop()
	for time.Now().Before(end) {
		<-tick.C
		now := count.Load()
		out = append(out, now-prev)
		prev = now
	}
	done := time.Now()
	window := done.Sub(begin).Seconds()
	// A connection lost in the last slot's close is the run ending, not the path.
	rc := int(reconnects.Load())
	return Result{End: done.UnixNano(), Seconds: window, Bytes: prev, Mbit: float64(prev) * 8 / window / 1e6, Series: out, Reconnects: rc}, nil
}
