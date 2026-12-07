package wg

import (
	"bytes"
	"math"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// TestPerfCostCell is the paced cost cell: CPU seconds per GB of delivered inner traffic, for the relay and the
// client separately, at a fixed offered load below saturation, so that a few-percent CPU change is visible (a
// saturating flood varies about ±10 % run to run because the box, not the code, sets the rate).
//
// Phase 1 calibrates: a short flood per path and direction measures what the box sustains, and the offered rates
// are fractions (CUVEN_COST_LOADS, default 50,80 %) of the slowest path's sustained rate in that direction, so every
// path carries the same load and their CPU per GB compares directly. CUVEN_COST_MBIT=up:down (e.g. 400:300) fixes
// the 100 % rates instead and skips calibration.
//
// Phase 2 measures: n = CUVEN_PERF_RUNS (default 10) runs, each visiting every path in turn (interleaved, so drift
// in the box hits all paths alike), one CPU profile per run split by the pprof role label. A cell is one path,
// direction and load; its JSON line (CUVEN_PERF_OUT) carries the mean and the 95 % confidence half-width (Student t)
// of CPU-s/GB per role (relay, client, wgserver, all) and of the delivered rate and loss.
//
// Paths: https3, tcp (Solomon, envelope v4 as the relay's default) and wg (bare wireguard-go client to the same
// wireguard-go server, the userspace WireGuard reference; its "relay" is empty). CUVEN_PERF_CARRIERS selects.
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestPerfCostCell$' -count=1 -v -timeout 60m
func TestPerfCostCell(t *testing.T) {
	perfRequire(t)
	var paths []perfPath
	for _, carrier := range []Carrier{CarrierHTTPS3, CarrierTCP, CarrierNone} {
		p := perfPath{carrier: carrier, level: cover.Off}
		if perfSelected("CUVEN_PERF_CARRIERS", p.name()) {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		t.Skip("no path selected")
	}
	runs := 10
	if n, err := strconv.Atoi(os.Getenv(perfRunsEnv)); err == nil && n > 1 {
		runs = n
	}
	measure := perfSeconds(5 * time.Second)
	const warm = time.Second
	loads := []int{50, 80}
	if s := os.Getenv("CUVEN_COST_LOADS"); s != "" {
		loads = nil
		for f := range strings.SplitSeq(s, ",") {
			if v, err := strconv.Atoi(f); err == nil && v > 0 {
				loads = append(loads, v)
			}
		}
	}

	envs := make([]*perfEnv, len(paths))
	for i, p := range paths {
		envs[i] = perfStart(t, p)
	}
	dirs := []bool{true, false}
	full := map[bool]float64{} // the 100 % rate per direction, Mbit/s of inner traffic
	if s := os.Getenv("CUVEN_COST_MBIT"); s != "" {
		up, down, _ := strings.Cut(s, ":")
		u, _ := strconv.ParseFloat(up, 64)
		d, _ := strconv.ParseFloat(down, 64)
		full[true], full[false] = u, d
	} else {
		for _, up := range dirs {
			slowest := math.Inf(1)
			for i, p := range paths {
				r := perfRunRaw(t, envs[i], perfRaw{up: up, flood: true, size: 1280, warm: warm, measure: 3 * time.Second})
				mbit, _ := r["mbit"].(float64)
				t.Logf("calibrate %s %s: %.0f Mbit/s", p.name(), dirName(up), mbit)
				slowest = min(slowest, mbit)
			}
			full[up] = slowest
		}
	}

	type key struct {
		path int
		up   bool
		load int
	}
	type sampleSet struct{ relay, client, wgserver, all, mbit, loss []float64 }
	samples := map[key]*sampleSet{}
	for run := range runs {
		for _, up := range dirs {
			for _, load := range loads {
				rate := int(full[up] * float64(load) / 100 * 1e6)
				for i := range paths {
					var profile bytes.Buffer
					// 1 kHz instead of 100 Hz: at 100 Hz a 4 s window holds a few hundred relay samples, and their
					// counting noise alone was about 7 %. The runtime warns that the rate is already set; harmless.
					runtime.SetCPUProfileRate(costProfileHz)
					if err := pprof.StartCPUProfile(&profile); err != nil {
						t.Skipf("CPU profile: %v", err)
					}
					before := processCPU()
					r := perfRunRaw(t, envs[i], perfRaw{up: up, flood: true, size: 1280, rate: rate, warm: warm, measure: measure})
					spent := processCPU() - before
					pprof.StopCPUProfile()
					runtime.SetCPUProfileRate(0)
					roles, err := profileRoleCPU(profile.Bytes())
					if err != nil {
						t.Fatal(err)
					}
					// The profile gives each role's share; the process's exact CPU time (getrusage) scales it.
					var sampled time.Duration
					for _, d := range roles {
						sampled += d
					}
					if sampled > 0 {
						for role, d := range roles {
							roles[role] = time.Duration(float64(spent) * float64(d) / float64(sampled))
						}
					}
					seconds, _ := r["seconds"].(float64)
					mbit, _ := r["mbit"].(float64)
					gb := mbit * seconds / 8 / 1000
					if gb <= 0 {
						t.Fatalf("%s %s %d%%: nothing delivered", paths[i].name(), dirName(up), load)
					}
					share := seconds / (seconds + warm.Seconds()) // the profile spans the warm-up too
					perGB := func(d time.Duration) float64 { return d.Seconds() * share / gb }
					var all time.Duration
					for _, d := range roles {
						all += d
					}
					k := key{i, up, load}
					s := samples[k]
					if s == nil {
						s = &sampleSet{}
						samples[k] = s
					}
					s.relay = append(s.relay, perGB(roles["relay"]))
					s.client = append(s.client, perGB(roles["client"]+roles["gvisor"]))
					s.wgserver = append(s.wgserver, perGB(roles["wgserver"]))
					s.all = append(s.all, perGB(all))
					s.mbit = append(s.mbit, mbit)
					loss, _ := r["flood_loss_pct"].(float64)
					s.loss = append(s.loss, loss)
				}
			}
		}
		t.Logf("run %d/%d done", run+1, runs)
	}

	for i, p := range paths {
		for _, up := range dirs {
			for _, load := range loads {
				s := samples[key{i, up, load}]
				r := perfResult{
					"cell":         "cost",
					"carrier":      p.name(),
					"dir":          dirName(up),
					"load_pct":     load,
					"offered_mbit": perfRound(full[up]*float64(load)/100, 1),
					"runs":         len(s.all),
					"seconds":      measure.Seconds(),
					"size":         1280,
				}
				for name, v := range map[string][]float64{
					"relay_cpu_s_per_gb": s.relay, "client_cpu_s_per_gb": s.client,
					"wgserver_cpu_s_per_gb": s.wgserver, "all_cpu_s_per_gb": s.all,
					"mbit": s.mbit, "loss_pct": s.loss,
				} {
					mean, half := meanCI95(v)
					r[name] = perfRound(mean, 4)
					r[name+"_ci95"] = perfRound(half, 4)
				}
				t.Logf("%-6s %-4s %3d%%: relay %.3f±%.3f client %.3f±%.3f all %.3f±%.3f CPU-s/GB, %.0f Mbit/s, loss %.2f%%",
					p.name(), dirName(up), load, r["relay_cpu_s_per_gb"], r["relay_cpu_s_per_gb_ci95"],
					r["client_cpu_s_per_gb"], r["client_cpu_s_per_gb_ci95"], r["all_cpu_s_per_gb"],
					r["all_cpu_s_per_gb_ci95"], r["mbit"], r["loss_pct"])
				perfRecord(t, r)
			}
		}
	}
}

const costProfileHz = 1000

// processCPU is the process's user plus system CPU time so far.
func processCPU() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func dirName(up bool) string {
	if up {
		return "up"
	}
	return "down"
}

// meanCI95 is the sample mean and the half-width of its two-sided 95 % confidence interval (Student t).
func meanCI95(v []float64) (mean, half float64) {
	n := len(v)
	if n == 0 {
		return 0, 0
	}
	for _, x := range v {
		mean += x
	}
	mean /= float64(n)
	if n < 2 {
		return mean, 0
	}
	var ss float64
	for _, x := range v {
		ss += (x - mean) * (x - mean)
	}
	sd := math.Sqrt(ss / float64(n-1))
	return mean, studentT975(n-1) * sd / math.Sqrt(float64(n))
}

// studentT975 is the 0.975 quantile of Student's t with df degrees of freedom.
func studentT975(df int) float64 {
	table := []float64{12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
		2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
		2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042}
	if df >= 1 && df <= len(table) {
		return table[df-1]
	}
	return 1.960 + 2.4/float64(df) // close enough beyond 30
}
