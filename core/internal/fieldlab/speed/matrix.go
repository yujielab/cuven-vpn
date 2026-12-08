//go:build fieldlab && advlab && linux

package speed

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

// The competitive matrix (DESIGN19 §4 Phase A output): every contender on every path class, with goodput both ways,
// cold, warm and re-connect time, page-load p50 and p95, CPU per GB and memory. The cells below join the existing
// page, connect and bulk cells; core/internal/fieldlab/matrix runs them all and writes one table.

// MatrixPath is one path class of the matrix: Key is its short name on the command line.
type MatrixPath struct {
	Key  string
	Path Path
}

// MatrixBase is the line every class starts from: 20 Mbit/s each way at 80 ms RTT (the existing cells' base, so the
// matrix and the earlier scorecards share their clean and lossy cells).
const (
	MatrixRate = 20 * mbit
	MatrixRTT  = 80 * time.Millisecond
)

// MatrixPaths are the matrix's path classes, in table order: clean; random loss of 1, 3 and 10 % both ways; clean
// at 150 and 300 ms RTT; a 10 Mbit/s token-bucket policer (30 KB burst) on a 50 Mbit/s line; a 1 s drop-tail FIFO
// (bloat); and an allow-list network that drops every UDP packet (TCP passes).
func MatrixPaths() []MatrixPath {
	base := func(name string, rtt time.Duration, loss float64) Path {
		return symmetric(name, rtt, MatrixRate, loss, nil)
	}
	policed := symmetric("policed: 10 Mbit/s policer on 50 Mbit/s, 80 ms", MatrixRTT, 50*mbit, 0, nil)
	policed.Up.Policers = []emulate.Policer{{Scope: emulate.ScopeLink, Bps: 10 * mbit, Burst: 30_000}}
	policed.Down.Policers = policed.Up.Policers
	bloat := base("bloated: 1 s FIFO, 20 Mbit/s 80 ms", MatrixRTT, 0)
	bloat.Up.QueueBytes, bloat.Down.QueueBytes = MatrixRate/8, MatrixRate/8
	udp := base("UDP blocked: 20 Mbit/s 80 ms, every UDP packet dropped", MatrixRTT, 0)
	udp.Up.Block, udp.Up.BlockOn = emulate.MatchUDP, true
	udp.Down.Block, udp.Down.BlockOn = emulate.MatchUDP, true
	return []MatrixPath{
		{"clean", base("clean: 20 Mbit/s 80 ms", MatrixRTT, 0)},
		{"loss1", base("1 % loss: 20 Mbit/s 80 ms", MatrixRTT, 0.01)},
		{"loss3", base("3 % loss: 20 Mbit/s 80 ms", MatrixRTT, 0.03)},
		{"loss10", base("10 % loss: 20 Mbit/s 80 ms", MatrixRTT, 0.10)},
		{"rtt150", base("150 ms RTT: 20 Mbit/s clean", 150*time.Millisecond, 0)},
		{"rtt300", base("300 ms RTT: 20 Mbit/s clean", 300*time.Millisecond, 0)},
		{"policed", policed},
		{"bloated", bloat},
		{"udpblock", udp},
	}
}

// Outage is the reconnect cell's path outage: everything is dropped both ways for this long, as on a network change
// or a tunnel through a dead zone, longer than a QUIC idle probe and shorter than the clients' idle timeouts.
var Outage = 10 * time.Second

// ReconnectCell measures recovery from a path outage on a running tunnel: after one connect proves the tunnel up,
// the bridge drops every packet for Outage, then lets them pass again; the figure is the time from the path's return
// to the first response byte of a new inner connection. A new attempt starts every 100 ms (each a new connection
// with max(1 s, 4 RTT) to answer, overlapping), so the inner TCP's SYN back-off does not set the figure; the
// per-attempt driver start (≈ 10 ms) is in it for every row alike.
func ReconnectCell(path Path, protocols []Protocol, set Settings) fieldlab.Cell {
	c := newCell("reconnect after a "+Outage.String()+" outage, "+path.Name,
		"path back to the first response byte of a new inner connection", "ms", false, path, protocols, set)
	deadline := 60 * time.Second
	attempt := max(time.Second, 4*(path.Up.Delay+path.Down.Delay))
	prepare(&c, preflight(path, protocols, set))
	runCell(&c, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "connect", Deadline: 30 * time.Second, Sender: set.Sender}
			if _, err := Run(b, s, job); err != nil {
				return fmt.Errorf("connect before the outage: %w", err)
			}
			drop := Filter(func([]byte, bool, time.Time) (bool, bool) { return true, false })
			b.SetFilter(drop)
			time.Sleep(Outage)
			b.SetFilter(nil)
			back := time.Now()
			job.Deadline = attempt
			// A new attempt every 100 ms, overlapping, so the figure's resolution is 100 ms whatever each
			// attempt's own back-off; the earliest answer wins.
			won := make(chan time.Time, 1)
			stop := make(chan struct{})
			var wg sync.WaitGroup
			tick := time.NewTicker(100 * time.Millisecond)
			timeout := time.After(deadline)
			defer func() { close(stop); tick.Stop(); wg.Wait() }()
			for { // each attempt ends within its deadline: at most attempt/100 ms run at once
				wg.Add(1)
				go func() {
					defer wg.Done()
					if r, err := Run(b, s, job); err == nil {
						select {
						case won <- time.Unix(0, r.End):
						default:
						}
					}
				}()
				select {
				case end := <-won:
					v = float64(end.Sub(back)) / float64(time.Millisecond)
					return nil
				case <-timeout:
					return ConnectError{fmt.Errorf("no inner connection within %v of the path's return", deadline)}
				case <-tick.C:
				}
			}
		})
		return result(v, err, deadline.Seconds()*1000)
	})
	judge(&c, path)
	return c
}

// PageLoads is how many different pages one page-distribution run loads (seeds 1..PageLoads).
var PageLoads = 10

// PageDistCells load PageLoads different 50-host pages per run on one session (after one warm-up page) and give
// two cells: the run's median and its 95th percentile (nearest rank) page time. The interval is over runs.
func PageDistCells(path Path, protocols []Protocol, set Settings) []fieldlab.Cell {
	const deadline = 120 * time.Second
	p50 := newCell("page load p50, "+path.Name, fmt.Sprintf("median of %d page loads (50 hosts, 1–200 KB each) per run", PageLoads), "s", false, path, protocols, set)
	p95 := newCell("page load p95, "+path.Name, fmt.Sprintf("95th percentile (nearest rank) of %d page loads per run", PageLoads), "s", false, path, protocols, set)
	notRun := preflight(path, protocols, set)
	prepare(&p50, notRun)
	prepare(&p95, notRun)
	tails := map[[2]int]fieldlab.Run{}
	runCell(&p50, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var times []float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			if _, err := Run(b, s, Job{Kind: "page", Seed: 1000, Hosts: 50, Deadline: deadline, Sender: set.Sender}); err != nil {
				return fmt.Errorf("warm-up page: %w", err)
			}
			for j := 1; j <= PageLoads; j++ {
				r, err := measure(b, s, Job{Kind: "page", Seed: uint64(j), Hosts: 50, Deadline: deadline, Sender: set.Sender})
				if err != nil {
					return err
				}
				times = append(times, r.Seconds)
			}
			return nil
		})
		mid, tail := Quantile(times, 0.5), Quantile(times, 0.95)
		tails[[2]int{k, i}] = result(tail, err, deadline.Seconds())
		return result(mid, err, deadline.Seconds())
	})
	copyRuns(&p50, &p95, tails)
	judge(&p50, path)
	judge(&p95, path)
	return []fieldlab.Cell{p50, p95}
}

// Quantile is the nearest-rank q-quantile of xs (0 for none).
func Quantile(xs []float64, q float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	s := slices.Clone(xs)
	slices.Sort(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[min(max(i, 0), len(s)-1)]
}

// copyRuns gives dst, a cell with src's rows, the runs extra holds for src's run indices.
func copyRuns(src, dst *fieldlab.Cell, extra map[[2]int]fieldlab.Run) {
	for k := range src.Rows {
		for _, r := range src.Rows[k].Runs {
			run := extra[[2]int{k, r.Index}]
			run.Index, run.Seed, run.Session = r.Index, r.Seed, r.Session
			if r.Harness != "" { // a rerun index stays a rerun in every derived cell
				run = fieldlab.Run{Index: r.Index, Seed: r.Seed, Harness: r.Harness}
			}
			dst.Rows[k].Runs = append(dst.Rows[k].Runs, run)
		}
	}
	dst.Finish()
}

// CostCells are one bulk download per run (the bulk cell's method) that also reads, from /proc, the CPU time and
// peak resident memory of the row's own processes: every process in the client namespace (its client) and in the
// server namespace (its server, relay and WireGuard), the harness's origin and driver excluded. The bridge runs in
// the root namespace and is never counted. Cells: goodput, client CPU seconds per GB of goodput, server CPU seconds
// per GB, client peak RSS and server peak RSS (MiB). CPU is read at the job's start, at the end of its warm-up and
// after it, and interpolated to the measured window's ends, so the warm-up and the connect are not in it.
func CostCells(path Path, protocols []Protocol, set Settings) []fieldlab.Cell {
	good := newCell("bulk download, "+path.Name, fmt.Sprintf("goodput over %v after a warm-up of max(5 s, 20 RTT)", set.Measure), "Mbit/s", true, path, protocols, set)
	cpuC := newCell("client CPU per GB, "+path.Name, "client processes' user+system CPU per GB of download goodput", "CPU-s/GB", false, path, protocols, set)
	cpuS := newCell("server CPU per GB, "+path.Name, "server-side processes' user+system CPU per GB of download goodput", "CPU-s/GB", false, path, protocols, set)
	memC := newCell("client peak memory, "+path.Name, "sum of the client processes' peak RSS (VmHWM) after a bulk download", "MiB", false, path, protocols, set)
	memS := newCell("server peak memory, "+path.Name, "sum of the server-side processes' peak RSS (VmHWM) after a bulk download", "MiB", false, path, protocols, set)
	notRun := preflight(path, protocols, set)
	for _, c := range []*fieldlab.Cell{&good, &cpuC, &cpuS, &memC, &memS} {
		prepare(c, notRun)
	}
	type cost struct{ cpuC, cpuS, memC, memS fieldlab.Run }
	costs := map[[2]int]cost{}
	runCell(&good, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var v float64
		var c [4]float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: "down", Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			smp := startSampler(b, 0, job.Warm)
			r, err := measure(b, s, job)
			samples := smp.stop()
			if err != nil {
				return err
			}
			v = r.Mbit
			end := time.Unix(0, r.End)
			begin := end.Add(-time.Duration(r.Seconds * float64(time.Second)))
			gb := float64(r.Bytes) / 1e9
			if gb <= 0 {
				return fmt.Errorf("no goodput to divide by")
			}
			cc, cs := cpuBetween(samples, begin, end)
			last := samples[len(samples)-1]
			c = [4]float64{cc / gb, cs / gb, float64(last.hwmClient) / 1024, float64(last.hwmServer) / 1024}
			return nil
		})
		costs[[2]int{k, i}] = cost{result(c[0], err, 0), result(c[1], err, 0), result(c[2], err, 0), result(c[3], err, 0)}
		return result(v, err, 0)
	})
	for n, dst := range []*fieldlab.Cell{&cpuC, &cpuS, &memC, &memS} {
		extra := map[[2]int]fieldlab.Run{}
		for key, c := range costs {
			run := [4]fieldlab.Run{c.cpuC, c.cpuS, c.memC, c.memS}[n]
			if run.Flag != "" { // a failed transfer has no cost: leave it out rather than charge 0
				run = fieldlab.Run{Harness: "no cost: " + run.Flag}
			}
			extra[key] = run
		}
		copyRuns(&good, dst, extra)
	}
	for _, c := range []*fieldlab.Cell{&good, &cpuC, &cpuS, &memC, &memS} {
		c.Finish()
		judge(c, path)
	}
	return []fieldlab.Cell{good, cpuC, cpuS, memC, memS}
}

// procSample is the row's processes' cumulative CPU (seconds, by side) and peak RSS (KiB, by side) at one time.
type procSample struct {
	at                   time.Time
	cpuClient, cpuServer float64
	hwmClient, hwmServer int64
}

type sampler struct {
	b     *Bridge
	stopc chan struct{}
	done  chan struct{}
	mu    sync.Mutex
	out   []procSample
}

// startSampler reads the row's processes at each offset from now and once more at stop: a few reads per run, so the
// sampling (in the bridge's own process) does not disturb the bridge's timing.
func startSampler(b *Bridge, offsets ...time.Duration) *sampler {
	s := &sampler{b: b, stopc: make(chan struct{}), done: make(chan struct{})}
	start := time.Now()
	go func() {
		defer close(s.done)
		for _, off := range offsets {
			select {
			case <-s.stopc:
				return
			case <-time.After(time.Until(start.Add(off))):
				s.take()
			}
		}
	}()
	return s
}

func (s *sampler) take() {
	smp := procSample{at: time.Now()}
	smp.cpuClient, smp.hwmClient = nsUsage(s.b.ClientNS)
	smp.cpuServer, smp.hwmServer = nsUsage(s.b.ServerNS)
	s.mu.Lock()
	s.out = append(s.out, smp)
	s.mu.Unlock()
}

func (s *sampler) stop() []procSample {
	close(s.stopc)
	<-s.done
	s.take()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out
}

// cpuBetween interpolates the cumulative CPU of both sides at a and b and returns the difference.
func cpuBetween(ss []procSample, a, b time.Time) (client, server float64) {
	at := func(t time.Time) (float64, float64) {
		if len(ss) == 0 {
			return 0, 0
		}
		if !t.After(ss[0].at) {
			return ss[0].cpuClient, ss[0].cpuServer
		}
		for i := 1; i < len(ss); i++ {
			if !t.After(ss[i].at) {
				p, q := ss[i-1], ss[i]
				f := float64(t.Sub(p.at)) / float64(max(q.at.Sub(p.at), 1))
				return p.cpuClient + f*(q.cpuClient-p.cpuClient), p.cpuServer + f*(q.cpuServer-p.cpuServer)
			}
		}
		l := ss[len(ss)-1]
		return l.cpuClient, l.cpuServer
	}
	c1, s1 := at(a)
	c2, s2 := at(b)
	return max(c2-c1, 0), max(s2-s1, 0)
}

// clockTicks is USER_HZ, the unit of /proc/<pid>/stat's CPU times.
var clockTicks = func() float64 {
	out, err := exec.Command("getconf", "CLK_TCK").Output()
	if v, e := strconv.Atoi(strings.TrimSpace(string(out))); err == nil && e == nil && v > 0 {
		return float64(v)
	}
	return 100
}()

// nsUsage is the summed CPU seconds (user+system, the process's own and its reaped children's) and peak RSS (KiB)
// of the row's processes in ns: every process whose network namespace is ns, except the harness's origin and driver.
func nsUsage(ns string) (cpu float64, hwm int64) {
	fi, err := os.Stat("/run/netns/" + ns)
	if err != nil {
		return 0, 0
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0
	}
	want := fmt.Sprintf("net:[%d]", st.Ino)
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return 0, 0
	}
	for _, e := range ents {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		if l, err := os.Readlink("/proc/" + pid + "/ns/net"); err != nil || l != want || harnessRole(pid) {
			continue
		}
		cpu += procCPU(pid)
		hwm += procHWM(pid)
	}
	return cpu, hwm
}

// harnessRole reports whether pid is one of the harness's own processes (origin, driver, site).
func harnessRole(pid string) bool {
	env, err := os.ReadFile("/proc/" + pid + "/environ")
	if err != nil {
		return false
	}
	for _, kv := range bytes.Split(env, []byte{0}) {
		if v, ok := bytes.CutPrefix(kv, []byte(roleEnv+"=")); ok {
			return string(v) == "origin" || string(v) == "driver" || string(v) == "site"
		}
	}
	return false
}

func procCPU(pid string) float64 {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return 0
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(string(b[i+1:]))
	// After the comm: state(0) ... utime(11) stime(12) cutime(13) cstime(14).
	if len(f) < 15 {
		return 0
	}
	var t float64
	for _, k := range []int{11, 12, 13, 14} {
		v, _ := strconv.ParseFloat(f[k], 64)
		t += v
	}
	return t / clockTicks
}

func procHWM(pid string) int64 {
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "VmHWM:"); ok {
			n, _ := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
			return n
		}
	}
	return 0
}

// Judge re-applies the cell checks (void rates against the reference, the 100 Mbit/s host rule) to a cell assembled
// from separate runs, e.g. the matrix's per-row checkpoints, after clearing any verdict of the parts.
func Judge(c *fieldlab.Cell, path Path) {
	if i := strings.Index(c.Note, NotComparable); i >= 0 {
		c.Note = strings.TrimSpace(c.Note[:i])
	}
	c.Finish()
	judge(c, path)
}

// RetryInPlace makes every cell retry a run the harness voided (or that failed outside the protocol) up to k times
// at the same index and seed before moving on, so rows run in separate cells (the matrix's per-row checkpoints) keep
// the same run indices and still pair with the reference. k = 0 restores the default (a void run is rerun at the
// next index).
func RetryInPlace(k int) {
	if k <= 0 {
		runCell = fieldlab.RunCell
		return
	}
	runCell = func(c *fieldlab.Cell, n, maxRuns int, seed func(int) uint64, m fieldlab.Measure) {
		fieldlab.RunCell(c, n, maxRuns, seed, func(row, i int, s uint64) fieldlab.Run {
			run := withCarrierState(func() fieldlab.Run { return m(row, i, s) })
			for try := 0; try < k && run.Harness != ""; try++ {
				run = withCarrierState(func() fieldlab.Run { return m(row, i, s) })
			}
			return run
		})
	}
}

// ResumeAfter is how long the resume cells watch the transfer after the path returns.
var ResumeAfter = 10 * time.Second

// ResumeCells measure a running bulk transfer across a path outage (R18 throughput research): the transfer warms up,
// the bridge drops every packet both ways for Outage, then lets them pass again. Two cells per direction: the stall
// after the path returns (path back to the receiver's first new byte, ms; ResumeAfter when it never resumes) and
// the goodput over the first 5 s after the return. Unlike ReconnectCell, both ends hold unacknowledged data when
// the outage begins, as a download or a call does on a network that drops out.
func ResumeCells(path Path, protocols []Protocol, up bool, set Settings) []fieldlab.Cell {
	dir, kind := "download", "resume-down"
	if up {
		dir, kind = "upload", "resume-up"
	}
	stall := newCell(fmt.Sprintf("%s stall after a %v outage, %s", dir, Outage, path.Name),
		"path back to the receiver's first new byte of a running bulk "+dir, "ms", false, path, protocols, set)
	good := newCell(fmt.Sprintf("%s goodput in the 5 s after a %v outage, %s", dir, Outage, path.Name),
		"receiver's bytes over the 5 s after the path returns, running bulk "+dir, "Mbit/s", true, path, protocols, set)
	notRun := preflight(path, protocols, set)
	prepare(&stall, notRun)
	prepare(&good, notRun)
	extra := map[[2]int]fieldlab.Run{}
	penalty := float64(ResumeAfter / time.Millisecond)
	runCell(&stall, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var ms, mbit float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			warm := warmFor(path)
			job := Job{Kind: kind, Warm: warm, Measure: Outage + ResumeAfter, Deadline: warm + Outage + ResumeAfter + 30*time.Second, Sender: set.Sender}
			type out struct {
				r   Result
				err error
			}
			ch := make(chan out, 1)
			started := time.Now()
			go func() {
				r, err := Run(b, s, job)
				ch <- out{r, err}
			}()
			time.Sleep(warm)
			b.SetFilter(Filter(func([]byte, bool, time.Time) (bool, bool) { return true, false }))
			gone := time.Now()
			time.Sleep(Outage)
			b.SetFilter(nil)
			back := time.Now()
			o := <-ch
			series := o.r.Series
			if len(series) == 0 {
				if o.err != nil {
					return o.err
				}
				return fmt.Errorf("no series from the driver")
			}
			at := func(t time.Time) int64 { // the receiver's count at t (the last sample not after it)
				var v int64
				for _, p := range series {
					if p[0] > t.UnixNano() {
						break
					}
					v = p[1]
				}
				return v
			}
			before := at(gone) - at(started.Add(warm/2))
			if rate := float64(before) * 8 / (warm.Seconds() / 2) / 1e6; rate < float64(path.Down.RateBps)/1e6/10 {
				return fmt.Errorf("bulk %s at %.1f Mbit/s before the outage did not load the line", dir, rate)
			}
			held := at(back)
			ms, mbit = penalty, 0
			for _, p := range series {
				if p[0] > back.UnixNano() && p[1] > held {
					ms = float64(p[0]-back.UnixNano()) / 1e6
					break
				}
			}
			mbit = float64(at(back.Add(5*time.Second))-held) * 8 / 5 / 1e6
			return nil // a transfer that ended instead of resuming keeps the penalty stall and its goodput
		})
		extra[[2]int{k, i}] = result(mbit, err, 0)
		return result(ms, err, penalty)
	})
	copyRuns(&stall, &good, extra)
	judge(&stall, path)
	judge(&good, path)
	return []fieldlab.Cell{stall, good}
}

// ResearchPaths are extra path classes for R18's throughput research. They are never part of a default run: the
// matrix adds one only when -paths names it.
//
//	loss20, loss30  random loss of 20 and 30 % both ways (past BBRv1's ~20 % tolerance)
//	ge              the page cells' Gilbert-Elliott bursts (mean burst 4 packets at 50 %, about 1.9 % stationary)
//	geheavy         long bursts: mean 20 packets at 80 % loss, about 7 % stationary (a fading radio link)
func ResearchPaths() []MatrixPath {
	base := func(name string, loss float64, ge *emulate.GilbertElliott) Path {
		return symmetric(name, MatrixRTT, MatrixRate, loss, ge)
	}
	heavy := &emulate.GilbertElliott{PGoodToBad: 0.005, PBadToGood: 0.05, LossBad: 0.8}
	return []MatrixPath{
		{"loss20", base("20 % loss: 20 Mbit/s 80 ms", 0.20, nil)},
		{"loss30", base("30 % loss: 20 Mbit/s 80 ms", 0.30, nil)},
		{"ge", base("bursty loss (GE, mean burst 4, ~1.9 %): 20 Mbit/s 80 ms", 0, bursty)},
		{"geheavy", base("long bursts (GE, mean burst 20 at 80 %, ~7 %): 20 Mbit/s 80 ms", 0, heavy)},
	}
}

// PathsNamed is MatrixPaths plus the ResearchPaths that names lists.
func PathsNamed(names []string) []MatrixPath {
	out := MatrixPaths()
	for _, r := range ResearchPaths() {
		if slices.Contains(names, r.Key) {
			out = append(out, r)
		}
	}
	return out
}

// ShareCells measure a row's bulk transfer beside one competing kernel-TCP flow (the set sender, cubic by default)
// that crosses the same bottleneck outside the row (R18 throughput research: does a controller that keeps a short
// queue starve beside a loss-based flow that fills it?). Two cells: the row's goodput and its share of the two
// flows' total, in percent (50 is an even split).
func ShareCells(path Path, protocols []Protocol, up bool, set Settings) []fieldlab.Cell {
	dir, kind := "download", "down"
	if up {
		dir, kind = "upload", "up"
	}
	good := newCell(fmt.Sprintf("bulk %s beside one direct %s flow, %s", dir, set.Sender, path.Name),
		"the row's goodput while a kernel-TCP flow shares the bottleneck", "Mbit/s", true, path, protocols, set)
	share := newCell(fmt.Sprintf("share of the bottleneck beside one direct %s flow (%s), %s", set.Sender, dir, path.Name),
		"the row's goodput over the sum of both flows'", "%", true, path, protocols, set)
	notRun := preflight(path, protocols, set)
	prepare(&good, notRun)
	prepare(&share, notRun)
	extra := map[[2]int]fieldlab.Run{}
	runCell(&good, set.N, set.MaxRuns, seeds, func(k, i int, seed uint64) fieldlab.Run {
		var mine, pct float64
		err := withSession(path, protocols[k], set, seed, func(b *Bridge, s Session) error {
			job := Job{Kind: kind, Warm: warmFor(path), Measure: set.Measure, Deadline: warmFor(path) + set.Measure + time.Minute, Sender: set.Sender}
			type out struct {
				r   Result
				err error
			}
			other := make(chan out, 1)
			direct, _ := Direct{}.Start(b)
			go func() {
				r, err := Run(b, direct, job)
				other <- out{r, err}
			}()
			r, err := measure(b, s, job)
			o := <-other
			if err != nil {
				return err
			}
			if o.err != nil {
				return harness(fmt.Errorf("the competing flow: %w", o.err))
			}
			mine = r.Mbit
			if sum := r.Mbit + o.r.Mbit; sum > 0 {
				pct = 100 * r.Mbit / sum
			}
			return nil
		})
		extra[[2]int{k, i}] = result(pct, err, 0)
		return result(mine, err, 0)
	})
	copyRuns(&good, &share, extra)
	judge(&good, path)
	judge(&share, path)
	return []fieldlab.Cell{good, share}
}
