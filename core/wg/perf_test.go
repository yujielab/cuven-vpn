package wg

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// The scenarios of the performance harness (BENCH7); perf_helpers_test.go
// has the machinery. Each test is skipped unless CUVEN_PERF=1. Every
// scenario runs CUVEN_PERF_RUNS times (default 3), each time on a new
// tunnel, and records one JSON line per run (CUVEN_PERF_OUT).
//
//	TestPerfRaw     W1 (1280-byte and mixed-size floods) and W3 (latency
//	                probes, idle and behind a W1 flood) in both directions.
//	TestPerfBulk    W2: one inner gVisor TCP connection, both directions,
//	                with latency probes beside it.
//	TestPerfSweep   W1 paced at 50 to 800 Mbit/s with W3 probes beside it:
//	                loss and queueing delay against offered load.
//	TestPerfMatrix  W2 and W3 behind an emulated path: round trip, random
//	                loss and a rate limit, for HTTPS/3, TCP and the inner TCP
//	                alone (no tunnel).
//	TestPerfProfile the saturating HTTPS/3 scenarios once, for
//	                -cpuprofile and -memprofile.
//	TestPerfAllocs  allocations per packet of the hot paths (and the
//	                BenchmarkPerf* benchmarks in perf_bench_test.go).
//
// Selection, all optional, comma-separated:
//
//	CUVEN_PERF_CARRIERS  https3,tcp,udp,wg (wg: bare wireguard-go over UDP)
//	CUVEN_PERF_LEVELS    off,balanced,strong
//	CUVEN_PERF_DIRS      up,down
//	CUVEN_PERF_CELLS     substrings of matrix cell names, e.g. rtt200
//	CUVEN_PERF_INNER_CC  the inner gVisor TCP's congestion control: cubic
//	                     (gVisor's default, with HyStart) or reno
//	CUVEN_PERF_MATRIX_LEVEL  the obfuscation level of TestPerfMatrix's
//	                     tunnels: off (default), balanced or strong
//
// Example, the whole baseline (about an hour on 4 cores):
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_OUT=/tmp/perf.jsonl \
//	  go test ./wg -run '^TestPerf(Raw|Bulk|Matrix)$' -count=1 -timeout 0 -v
//
// and a profile of the saturating HTTPS/3 scenarios:
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestPerfProfile$' -count=1 -timeout 0 \
//	  -cpuprofile cpu.out -memprofile mem.out -o wg.test
//	go tool pprof -top -nodecount 30 wg.test cpu.out             # flat
//	go tool pprof -top -cum -nodecount 30 wg.test cpu.out        # cumulative
//	go tool pprof -tags wg.test cpu.out                          # CPU per role
//	go tool pprof -sample_index=alloc_space -top wg.test mem.out

func perfSelected(variable, value string) bool {
	list := os.Getenv(variable)
	if list == "" {
		return true
	}
	return slices.Contains(strings.Split(list, ","), value)
}

type perfTunnelCase struct {
	carrier Carrier
	level   cover.Level
}

// perfTunnelCases are the tunnels of TestPerfRaw and TestPerfBulk: both
// carriers at every obfuscation level, the raw UDP carrier and bare
// wireguard-go as references.
func perfTunnelCases() []perfTunnelCase {
	var cases []perfTunnelCase
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP} {
		for _, level := range []cover.Level{cover.Off, cover.Balanced, cover.Strong} {
			cases = append(cases, perfTunnelCase{carrier, level})
		}
	}
	cases = append(cases, perfTunnelCase{CarrierUDP, cover.Off}, perfTunnelCase{CarrierNone, cover.Off})
	var selected []perfTunnelCase
	for _, c := range cases {
		if perfSelected("CUVEN_PERF_CARRIERS", perfPath{carrier: c.carrier}.name()) &&
			perfSelected("CUVEN_PERF_LEVELS", perfLevelName(c.level)) {
			selected = append(selected, c)
		}
	}
	return selected
}

func perfDirections() []bool {
	var dirs []bool
	for _, up := range []bool{true, false} {
		if perfSelected("CUVEN_PERF_DIRS", map[bool]string{true: "up", false: "down"}[up]) {
			dirs = append(dirs, up)
		}
	}
	return dirs
}

// perfRunTunnel runs one repetition on a new tunnel; it is a subtest so the
// tunnel is gone before the next one starts.
func perfRunTunnel(t *testing.T, name string, path perfPath, body func(t *testing.T, env *perfEnv)) {
	t.Run(name, func(t *testing.T) {
		env := perfStart(t, path)
		body(t, env)
		if !env.alive() {
			t.Logf("the tunnel ended on carrier %q: %v", env.client.Carrier(), env.client.failed())
		}
	})
}

func TestPerfRaw(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(4 * time.Second)
	for _, c := range perfTunnelCases() {
		path := perfPath{carrier: c.carrier, level: c.level}
		t.Run(path.name()+"/"+perfLevelName(c.level), func(t *testing.T) {
			for run := range perfRuns() {
				perfRunTunnel(t, fmt.Sprintf("run%d", run+1), path, func(t *testing.T, env *perfEnv) {
					for _, up := range perfDirections() {
						for _, w := range []perfRaw{
							{up: up, probes: true, warm: 500 * time.Millisecond, measure: measure},
							{up: up, flood: true, size: 1280, warm: time.Second, measure: measure},
							{up: up, flood: true, warm: time.Second, measure: measure},
							{up: up, flood: true, size: 1280, probes: true, warm: time.Second, measure: measure},
						} {
							if !env.alive() {
								t.Errorf("%s: the tunnel is down", w.name())
								return
							}
							r := perfRunRaw(t, env, w)
							r["run"] = run + 1
							perfRecord(t, r)
						}
					}
				})
			}
		})
	}
}

func TestPerfBulk(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(6 * time.Second)
	for _, c := range perfTunnelCases() {
		path := perfPath{carrier: c.carrier, level: c.level}
		t.Run(path.name()+"/"+perfLevelName(c.level), func(t *testing.T) {
			for run := range perfRuns() {
				perfRunTunnel(t, fmt.Sprintf("run%d", run+1), path, func(t *testing.T, env *perfEnv) {
					link := perfConnect(t, env)
					for _, up := range perfDirections() {
						if !env.alive() {
							t.Error("the tunnel is down")
							return
						}
						r := perfRunBulk(t, link, perfBulk{up: up, warm: time.Second, measure: measure, limit: 256 << 20, probes: true})
						r["run"] = run + 1
						perfRecord(t, r)
					}
				})
			}
		})
	}
}

// perfMatrixRate is the rate limit of the matrix and perfMatrixQueue the
// bottleneck buffer in front of it.
const (
	perfMatrixRate  = 20_000_000
	perfMatrixQueue = 50 * time.Millisecond
)

type perfCell struct {
	rtt  time.Duration
	loss float64
	rate int
}

func (c perfCell) name() string {
	rate := "unlimited"
	if c.rate > 0 {
		rate = fmt.Sprintf("%dmbit", c.rate/1_000_000)
	}
	return fmt.Sprintf("rtt%d-loss%g-%s", c.rtt.Milliseconds(), c.loss*100, rate)
}

func (c perfCell) path(carrier Carrier) perfPath {
	queue := time.Duration(0)
	if c.rate > 0 {
		queue = perfMatrixQueue
	}
	level := cover.Off
	switch os.Getenv("CUVEN_PERF_MATRIX_LEVEL") {
	case "balanced":
		level = cover.Balanced
	case "strong":
		level = cover.Strong
	}
	return perfSymmetric(carrier, level, c.rtt, c.loss, c.rate, queue)
}

func perfCells() []perfCell {
	var cells []perfCell
	for _, rtt := range []time.Duration{40 * time.Millisecond, 200 * time.Millisecond} {
		for _, loss := range []float64{0, 0.01, 0.05} {
			for _, rate := range []int{0, perfMatrixRate} {
				cell := perfCell{rtt, loss, rate}
				list := os.Getenv("CUVEN_PERF_CELLS")
				if list != "" && !slices.ContainsFunc(strings.Split(list, ","), func(s string) bool { return strings.Contains(cell.name(), s) }) {
					continue
				}
				cells = append(cells, cell)
			}
		}
	}
	return cells
}

// TestPerfMatrix measures, downstream and behind an emulated path, per tunnel:
// W2 started at once after Open ("w2-fresh": the carrier's first seconds,
// as after a carrier swap), idle W3, then W2 again on the warmed-up carrier
// (warm-up max(1 s, 10 RTT) before the window). The inner TCP alone gets the
// same two W2 runs. Loss cells run on HTTPS/3 and on the inner TCP alone:
// the TCP proxy cannot lose packets.
func TestPerfMatrix(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(6 * time.Second)
	fresh := perfBulk{warm: 10 * time.Millisecond, measure: measure, limit: 256 << 20, probes: true}
	for _, cell := range perfCells() {
		t.Run(cell.name(), func(t *testing.T) {
			steady := perfBulk{warm: max(time.Second, 10*cell.rtt), measure: measure, limit: 256 << 20, probes: true}
			record := func(t *testing.T, r perfResult, workload string, run int) {
				r["cell"], r["run"] = cell.name(), run+1
				if workload != "" {
					r["workload"] = workload
				}
				perfRecord(t, r)
			}
			for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP, CarrierNone} {
				name := map[Carrier]string{CarrierHTTPS3: "https3", CarrierTCP: "tcp", CarrierNone: "direct"}[carrier]
				if !perfSelected("CUVEN_PERF_CARRIERS", name) || carrier == CarrierTCP && cell.loss > 0 {
					continue
				}
				t.Run(name, func(t *testing.T) {
					for run := range perfRuns() {
						if carrier == CarrierNone {
							t.Run(fmt.Sprintf("run%d", run+1), func(t *testing.T) {
								link := perfDirect(t, cell.path(CarrierNone))
								record(t, perfRunBulk(t, link, fresh), "w2-fresh", run)
								record(t, perfRunBulk(t, link, steady), "w2", run)
							})
							continue
						}
						perfRunTunnel(t, fmt.Sprintf("run%d", run+1), cell.path(carrier), func(t *testing.T, env *perfEnv) {
							link := perfConnect(t, env)
							record(t, perfRunBulk(t, link, fresh), "w2-fresh", run)
							record(t, perfRunLinkProbes(t, link, 500*time.Millisecond, 3*time.Second), "", run)
							record(t, perfRunBulk(t, link, steady), "w2", run)
						})
					}
				})
			}
		})
	}
}

// TestPerfSweep offers 1280-byte packets at fixed rates instead of as fast as
// the TUN accepts them, to find the load at which each carrier starts to drop
// and to queue (W1 at a paced rate, with W3 probes beside it).
func TestPerfSweep(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(3 * time.Second)
	for _, c := range perfTunnelCases() {
		if c.level != cover.Off {
			continue
		}
		path := perfPath{carrier: c.carrier, level: c.level}
		t.Run(path.name(), func(t *testing.T) {
			for run := range perfRuns() {
				perfRunTunnel(t, fmt.Sprintf("run%d", run+1), path, func(t *testing.T, env *perfEnv) {
					for _, up := range perfDirections() {
						for _, mbit := range []int{50, 100, 200, 400, 600, 800} {
							if !env.alive() {
								t.Errorf("%d Mbit/s: the tunnel is down", mbit)
								return
							}
							r := perfRunRaw(t, env, perfRaw{up: up, flood: true, size: 1280, rate: mbit * 1_000_000,
								probes: true, warm: 500 * time.Millisecond, measure: measure})
							r["run"] = run + 1
							perfRecord(t, r)
						}
					}
				})
			}
		})
	}
}

// TestPerfCeiling measures the harness itself: W2 between the two gVisor
// stacks with nothing in between, so a tunnel result close to it is limited
// by the harness, not by the tunnel.
func TestPerfCeiling(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(6 * time.Second)
	for run := range perfRuns() {
		for _, up := range perfDirections() {
			t.Run(fmt.Sprintf("run%d", run+1), func(t *testing.T) {
				link := perfDirect(t, perfPath{carrier: CarrierNone})
				r := perfRunBulk(t, link, perfBulk{up: up, warm: time.Second, measure: measure, limit: 256 << 20, probes: true})
				r["run"] = run + 1
				perfRecord(t, r)
			})
		}
	}
}

// TestPerfProfile runs the saturating scenarios of one carrier (HTTPS/3 at
// 关闭 unless CUVEN_PERF_CARRIERS and CUVEN_PERF_LEVELS say otherwise) once,
// for go test -cpuprofile and -memprofile.
func TestPerfProfile(t *testing.T) {
	perfRequire(t)
	measure := perfSeconds(6 * time.Second)
	carrier, level := CarrierHTTPS3, cover.Off
	if cases := perfTunnelCases(); os.Getenv("CUVEN_PERF_CARRIERS") != "" && len(cases) > 0 {
		carrier, level = cases[0].carrier, cases[0].level
	}
	path := perfPath{carrier: carrier, level: level}
	env := perfStart(t, path)
	for _, up := range []bool{true, false} {
		r := perfRunRaw(t, env, perfRaw{up: up, flood: true, size: 1280, warm: time.Second, measure: measure})
		perfRecord(t, r)
	}
	link := perfConnect(t, env)
	for _, up := range []bool{false, true} {
		r := perfRunBulk(t, link, perfBulk{up: up, warm: time.Second, measure: measure, limit: 1 << 40})
		perfRecord(t, r)
	}
}
