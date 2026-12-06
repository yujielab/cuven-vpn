//go:build fieldlab && advlab && linux

package speed

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

const mbit = 1_000_000

// symmetric is a path with the same configuration both ways: RTT split evenly, the same rate and loss.
func symmetric(name string, rtt time.Duration, rate int64, loss float64, ge *emulate.GilbertElliott) Path {
	c := emulate.Config{Delay: rtt / 2, RateBps: rate, Loss: loss, GE: ge}
	return Path{Name: name, Up: c, Down: c}
}

// bursty is the Gilbert-Elliott cell: a 1 % chance per packet of entering a bad state that loses half its packets
// and is left with 25 % per packet (mean burst 4 packets). The stationary loss is 0.01/0.26 × 0.5 ≈ 1.9 %.
var bursty = &emulate.GilbertElliott{PGoodToBad: 0.01, PBadToGood: 0.25, LossBad: 0.5}

// PagePaths are the page-load cells: 20 Mbit/s, clean at 80 and 200 ms, random loss of 1 and 3 % and bursty loss
// at 80 ms (loss in both directions).
func PagePaths() []Path {
	return []Path{
		symmetric("clean 80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
		symmetric("1 % loss, 80 ms", 80*time.Millisecond, 20*mbit, 0.01, nil),
		symmetric("3 % loss, 80 ms", 80*time.Millisecond, 20*mbit, 0.03, nil),
		symmetric("bursty (GE ≈ 1.9 %), 80 ms", 80*time.Millisecond, 20*mbit, 0, bursty),
		narrow(symmetric("clean 80 ms, 1400 B MTU", 80*time.Millisecond, 20*mbit, 0, nil)),
	}
}

// narrow gives p DESIGN19's 1400 B path MTU (COST-C): the client's link is 1400 B, and server packets above it are
// dropped without ICMP (see StartBridge).
func narrow(p Path) Path { p.MTU = 1400; return p }

// ConnectPaths are the connect-time cells: clean 20 Mbit/s at 20, 80 and 200 ms.
func ConnectPaths() []Path {
	return []Path{
		symmetric("20 ms", 20*time.Millisecond, 20*mbit, 0, nil),
		symmetric("80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
	}
}

// BulkPaths are DESIGN18's bulk cells: clean 20 and 100 Mbit/s at 20, 80 and 200 ms; random loss of 1, 3 and 10 %
// at 20 Mbit/s, 80 ms; a 10 Mbit/s token-bucket policer (30 KB burst, everything matched) on a 100 Mbit/s, 80 ms
// line; a 1 s drop-tail FIFO on a 20 Mbit/s, 80 ms line (bloat); and a QUIC-only throttle: a 1 Mbit/s policer on
// QUIC packets only, on a 100 Mbit/s, 80 ms line.
func BulkPaths() []Path {
	policed := symmetric("policer 10 Mbit/s", 80*time.Millisecond, 100*mbit, 0, nil)
	policed.Up.Policers = []emulate.Policer{{Scope: emulate.ScopeLink, Bps: 10 * mbit, Burst: 30_000}}
	policed.Down.Policers = policed.Up.Policers
	bloat := symmetric("bloat 1 s FIFO", 80*time.Millisecond, 20*mbit, 0, nil)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = 20*mbit/8, 20*mbit/8
	quic := symmetric("QUIC-only throttle 1 Mbit/s", 80*time.Millisecond, 100*mbit, 0, nil)
	quic.Up.Policers = []emulate.Policer{{Scope: emulate.ScopeLink, Match: emulate.MatchQUIC, Bps: 1 * mbit, Burst: 30_000}}
	quic.Down.Policers = quic.Up.Policers
	return []Path{
		symmetric("clean 20 Mbit/s 20 ms", 20*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 20 Mbit/s 80 ms", 80*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 20 Mbit/s 200 ms", 200*time.Millisecond, 20*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 20 ms", 20*time.Millisecond, 100*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 80 ms", 80*time.Millisecond, 100*mbit, 0, nil),
		symmetric("clean 100 Mbit/s 200 ms", 200*time.Millisecond, 100*mbit, 0, nil),
		symmetric("1 % loss", 80*time.Millisecond, 20*mbit, 0.01, nil),
		symmetric("3 % loss", 80*time.Millisecond, 20*mbit, 0.03, nil),
		symmetric("10 % loss", 80*time.Millisecond, 20*mbit, 0.10, nil),
		policed, bloat, quic,
		narrow(symmetric("clean 20 Mbit/s 80 ms, 1400 B MTU", 80*time.Millisecond, 20*mbit, 0, nil)),
	}
}

// RPMPaths are the working-latency cells: clean 20 Mbit/s at 80 ms, and the same line with a 1 s FIFO.
func RPMPaths() []Path {
	bloat := symmetric("bloat 1 s FIFO", 80*time.Millisecond, 20*mbit, 0, nil)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = 20*mbit/8, 20*mbit/8
	return []Path{symmetric("clean 20 Mbit/s 80 ms", 80*time.Millisecond, 20*mbit, 0, nil), bloat}
}

// warmFor is the bulk warm-up: at least 20 round trips and 5 s.
func warmFor(p Path) time.Duration { return max(5*time.Second, 20*2*p.Up.Delay) }

// UpMbps and DownMbps are a path's bottleneck rates in Mbit/s (0: unlimited), for rows such as Hysteria 2 Brutal
// that are configured with the line's rate.
func UpMbps(p Path) int   { return int(p.Up.RateBps / mbit) }
func DownMbps(p Path) int { return int(p.Down.RateBps / mbit) }

// Settings are what every cell of a run shares.
type Settings struct {
	// N is the kept runs each comparison needs (fieldlab.MinRuns for a publishable cell); MaxRuns caps the indices
	// (void and harness-failed runs are rerun up to it).
	N, MaxRuns int
	// Sender is the TCP congestion control of the origin's and the driver's sockets (per socket) and, where the
	// kernel allows it, of both namespaces' default (which every row's own TCP sockets use).
	Sender string
	// Measure is the bulk window after warm-up.
	Measure time.Duration
}

// Crosser is a Protocol that says which congestion controller carries its traffic across the lossy path, given the
// inner sender and the namespaces' default.
type Crosser interface {
	Crossing(sender, nsDefault string) string
}

// Versioner is a Protocol that names its version for the scorecard.
type Versioner interface{ Version() string }

// Referencer marks the row the others are compared with (Solomon's headline row).
type Referencer interface{ Reference() bool }

// errHarness marks a failure outside the protocol: the run is rerun and never compared.
type errHarness struct{ error }

func harness(err error) error { return errHarness{err} }

// local is harness(err) unless err is a ConnectError: a row that did not connect across the path failed itself.
func local(err error) error {
	var c ConnectError
	if errors.As(err, &c) {
		return err
	}
	return harness(err)
}

// result is one run's outcome: a value, a protocol failure (kept at the penalty value and flagged) or a harness
// failure (rerun).
func result(value float64, err error, penalty float64) fieldlab.Run {
	var h errHarness
	switch {
	case err == nil:
		return fieldlab.Run{Value: value}
	case errors.As(err, &h):
		return fieldlab.Run{Harness: clip(h.Error())}
	default:
		return fieldlab.Run{Value: penalty, Flag: "failed: " + clip(err.Error())}
	}
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

var bridgeSeq int

// withSession runs f with p up on a fresh bridge for path (seed: the run's, the same for every row at an index),
// the namespaces' default sender set and the origin started. Anything that fails before f is a harness failure.
func withSession(path Path, p Protocol, set Settings, seed uint64, f func(b *Bridge, s Session) error) error {
	bridgeSeq++
	b, err := StartBridge(fmt.Sprintf("r%d", bridgeSeq%10000), path, seed)
	if err != nil {
		return harness(err)
	}
	defer b.Close()
	if _, err := b.SetDefaultSender(set.Sender); err != nil {
		return harness(err)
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
	return f(b, s)
}

// measure runs one job and checks the bridge over it: a run the bridge limited is void, a harness failure.
func measure(b *Bridge, s Session, job Job) (Result, error) {
	before := b.Health()
	r, err := Run(b, s, job)
	if why := b.Health().Since(before).Void(); why != "" {
		return r, harness(fmt.Errorf("void: %s", why))
	}
	return r, err
}

// newCell is a fieldlab.Cell with one row per protocol.
func newCell(name, metric, unit string, higher bool, path Path, protocols []Protocol, set Settings) fieldlab.Cell {
	ns := NamespaceSender(set.Sender)
	c := fieldlab.Cell{Name: fmt.Sprintf("%s [sender set %s]", name, set.Sender), Metric: metric, Unit: unit,
		HigherIsBetter: higher, Path: path.Name,
		PathKind: fmt.Sprintf("two netns joined by TUNs, userspace netem (advlab/emulate) on every packet, kernel TCP; "+
			"sender set %s: harness sockets %s, namespace default %s", set.Sender, set.Sender, ns)}
	for _, p := range protocols {
		row := fieldlab.Row{Key: p.Name(), Protocol: p.Name(), Mode: "sender set " + set.Sender, Config: p.Config()}
		if x, ok := p.(Crosser); ok {
			// Mode is what crosses the lossy path, which is not always the sender set (R5).
			row.Mode = x.Crossing(set.Sender, ns)
		}
		if v, ok := p.(Versioner); ok {
			row.Version = v.Version()
		}
		if r, ok := p.(Referencer); ok && r.Reference() {
			row.Reference = true
		}
		c.Rows = append(c.Rows, row)
	}
	return c
}

func seeds(i int) uint64 { return uint64(0x5eed0000 + i) }

// PageCell is the page-load cell on path: one page per run on a fresh session, after one warm-up load.
func PageCell(path Path, protocols []Protocol, set Settings) fieldlab.Cell {
	c := newCell("page load, "+path.Name, "time to all bytes of a 50-host page (1–200 KB each)", "s", false, path, protocols, set)
	const deadline = 120 * time.Second
	fieldlab.RunCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "page", Seed: 1, Hosts: 50, Deadline: deadline, Sender: set.Sender}
			if _, err := Run(b, s, job); err != nil {
				return fmt.Errorf("warm-up page: %w", err)
			}
			r, err := measure(b, s, job)
			v = r.Seconds
			return err
		})
		return result(v, err, deadline.Seconds())
	})
	return c
}

// ConnectCells are the connect cells on path from one session per run: cold (client launch to the first inner
// response byte, a fresh client with no session state), its wire part (the client's first packet to that byte),
// its launch part (launch to ready), and warm (a new inner connection on the running tunnel).
func ConnectCells(path Path, protocols []Protocol, set Settings) []fieldlab.Cell {
	const deadline = 30 * time.Second
	cold := newCell("connect, cold, "+path.Name, "client launch to the first inner response byte", "ms", false, path, protocols, set)
	type extra struct{ launch, wire, warm fieldlab.Run }
	extras := map[[2]int]extra{}
	fieldlab.RunCell(&cold, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var c, l, w, wm float64
		var warmErr error
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "connect", Deadline: deadline, Sender: set.Sender}
			var d time.Duration
			if s.RestartClient != nil {
				var err error
				if d, err = s.RestartClient(b.ArmFirstUp); err != nil {
					return local(fmt.Errorf("restart client: %w", err))
				}
			} else {
				b.ArmFirstUp()
			}
			r, err := measure(b, s, job)
			if err != nil {
				return err
			}
			c, l = (d.Seconds()+r.Seconds)*1000, d.Seconds()*1000
			if first := b.FirstUp(); !first.IsZero() {
				w = float64(time.Unix(0, r.End).Sub(first)) / float64(time.Millisecond)
			}
			if _, err := Run(b, s, job); err != nil {
				warmErr = fmt.Errorf("warm-up connect: %w", err)
				return nil
			}
			r, warmErr = measure(b, s, job)
			wm = r.Seconds * 1000
			return nil
		})
		run := result(c, err, deadline.Seconds()*1000)
		e := extra{launch: result(l, err, deadline.Seconds()*1000), wire: result(w, err, deadline.Seconds()*1000)}
		if err == nil {
			e.warm = result(wm, warmErr, deadline.Seconds()*1000)
		} else {
			e.warm = result(0, err, deadline.Seconds()*1000)
		}
		extras[[2]int{k, i}] = e
		return run
	})
	launch := newCell("connect, cold, launch to ready, "+path.Name, "client launch to ready (process start; Solomon also its handshake and the engine's 100 ms handshake poll)", "ms", false, path, protocols, set)
	wire := newCell("connect, cold, on the wire, "+path.Name, "the client's first packet to the first inner response byte", "ms", false, path, protocols, set)
	warm := newCell("connect, warm, "+path.Name, "a new inner connection on the running tunnel, to its first response byte", "ms", false, path, protocols, set)
	for k := range cold.Rows {
		for _, r := range cold.Rows[k].Runs {
			e := extras[[2]int{k, r.Index}]
			for _, pair := range []struct {
				c   *fieldlab.Cell
				run fieldlab.Run
			}{{&launch, e.launch}, {&wire, e.wire}, {&warm, e.warm}} {
				run := pair.run
				run.Index, run.Seed = r.Index, r.Seed
				pair.c.Rows[k].Runs = append(pair.c.Rows[k].Runs, run)
			}
		}
	}
	for _, c := range []*fieldlab.Cell{&launch, &wire, &warm} {
		c.Finish()
	}
	return []fieldlab.Cell{cold, wire, launch, warm}
}

// BulkCell is one bulk transfer per run in one direction, on a fresh session, Measure long after the warm-up.
func BulkCell(path Path, protocols []Protocol, up bool, set Settings) fieldlab.Cell {
	dir := map[bool]string{false: "download", true: "upload (counted at the receiver)"}[up]
	c := newCell("bulk "+dir+", "+path.Name, fmt.Sprintf("goodput over %v after a warm-up of max(5 s, 20 RTT)", set.Measure), "Mbit/s", true, path, protocols, set)
	kind := map[bool]string{false: "down", true: "up"}[up]
	fieldlab.RunCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			r, err := measure(b, s, job)
			v = r.Mbit
			return err
		})
		return result(v, err, 0)
	})
	return c
}

// RPMCell is one bulk download per run with 1-byte round trips on a separate idle connection every 100 ms during
// the window. A run counts only while the download kept at least a tenth of the line rate. The figure is
// 60 000 / the run's median probe round trip in ms: application round trips per minute under load (not the IETF
// draft's trimmed mean of handshake and in-flow probes).
func RPMCell(path Path, protocols []Protocol, set Settings) fieldlab.Cell {
	c := newCell("working latency, "+path.Name, "application round trips per minute under a bulk download", "RPM", true, path, protocols, set)
	floor := float64(path.Down.RateBps) / 1e6 / 10
	fieldlab.RunCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "rpm", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			r, err := measure(b, s, job)
			switch {
			case err != nil:
				return err
			case len(r.RTTs) == 0:
				return fmt.Errorf("no probe answered")
			case floor > 0 && r.Mbit < floor:
				return fmt.Errorf("download at %.1f Mbit/s did not load the line", r.Mbit)
			}
			rtts := slices.Clone(r.RTTs)
			slices.Sort(rtts)
			v = 60_000 / rtts[len(rtts)/2]
			return nil
		})
		return result(v, err, 0)
	})
	return c
}

// joinNames lists the protocols, for logs.
func joinNames(ps []Protocol) string {
	var names []string
	for _, p := range ps {
		names = append(names, p.Name())
	}
	return strings.Join(names, ", ")
}
