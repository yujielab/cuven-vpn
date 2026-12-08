package wg

import (
	"bytes"
	"fmt"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestPerfAckDecimationAB is the A/B of quic-go patch 28's ACK decimation on Solomon's HTTPS/3 carrier, client and
// relay (SetQUICAckDecimation / HTTPS3Options.AckDecimation): two tunnels per path, decimation off and on, otherwise
// the same — 自动 as dev starts an unseen network (the loss-tolerant uploader, BBRv1 downlink: TunnelCCLossTol) and
// 隧道丢包修复 (LossRepair, relay offers fec). Paths as shield's UDP cells: 20 Mbit/s, 80 ms RTT, random loss
// 0/1/3/10 % both ways (CUVEN_ACKDEC_LOSS, percent, comma-separated). Each run, interleaved across the two arms,
// measures an inner gVisor TCP bulk transfer in each direction with in-flow latency probes every 10 ms: goodput,
// the probes' loss and p99 − min (jitter as shield's cells read it), and CPU seconds per GB for the relay and the
// client (role shares of a 1 kHz profile scaled by getrusage, as TestPerfCostCell). n = CUVEN_PERF_RUNS (default 5).
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestPerfAckDecimationAB$' -count=1 -v -timeout 90m
func TestPerfAckDecimationAB(t *testing.T) {
	perfRequire(t)
	if os.Getenv("CUVEN_COST_GSO") != "1" {
		t.Setenv("QUIC_GO_DISABLE_GSO", "true") // iOS has no UDP GSO
	}
	runs := 5
	if n, err := strconv.Atoi(os.Getenv(perfRunsEnv)); err == nil && n > 1 {
		runs = n
	}
	losses := []float64{0, 1, 3, 10}
	if s := os.Getenv("CUVEN_ACKDEC_LOSS"); s != "" {
		losses = nil
		for f := range strings.SplitSeq(s, ",") {
			if v, err := strconv.ParseFloat(f, 64); err == nil {
				losses = append(losses, v)
			}
		}
	}
	rate := 20_000_000 // CUVEN_ACKDEC_MBIT: the path's rate both ways
	if v, err := strconv.Atoi(os.Getenv("CUVEN_ACKDEC_MBIT")); err == nil && v > 0 {
		rate = v * 1_000_000
	}
	measure := perfSeconds(10 * time.Second)
	const warm = 3 * time.Second
	arms := []bool{false, true}
	for _, loss := range losses {
		t.Run(fmt.Sprintf("loss%g", loss), func(t *testing.T) {
			links := map[bool]*perfLink{}
			for _, on := range arms {
				p := perfSymmetric(CarrierHTTPS3, cover.Off, 80*time.Millisecond, loss/100, rate, 80*time.Millisecond)
				p.configure = func(cfg *Config, relay *cuventransport.RelayConfig) {
					cfg.TunnelCC, cfg.LossRepair, cfg.QUICAckDecimation = TunnelCCLossTol, true, on
					relay.Negotiation.Offer = relay.Negotiation.Offer.With(cuventransport.NegBB1).With(cuventransport.NegFEC)
				}
				p.relayOptions = func(o *cuventransport.HTTPS3Options) { o.AckDecimation = on }
				env := perfStart(t, p)
				t.Logf("ackdec=%v: relay granted %v", on, env.client.RelayGranted())
				links[on] = perfConnect(t, env)
			}
			type key struct{ on, up bool }
			samples := map[key]map[string][]float64{}
			for run := range runs {
				for _, up := range []bool{false, true} {
					for i := range arms {
						on := arms[(run+i)%2] // alternate which arm goes first
						var profile bytes.Buffer
						runtime.SetCPUProfileRate(costProfileHz)
						if err := pprof.StartCPUProfile(&profile); err != nil {
							t.Skipf("CPU profile: %v", err)
						}
						before := processCPU()
						r := perfRunBulk(t, links[on], perfBulk{up: up, warm: warm, measure: measure, probes: true})
						spent := processCPU() - before
						pprof.StopCPUProfile()
						runtime.SetCPUProfileRate(0)
						roles, err := profileRoleCPU(profile.Bytes())
						if err != nil {
							t.Fatal(err)
						}
						var sampled time.Duration
						for _, d := range roles {
							sampled += d
						}
						seconds, _ := r["seconds"].(float64)
						gb := toFloat(r["bytes"]) / 1e9
						share := seconds / (seconds + warm.Seconds())
						perGB := func(role string) float64 {
							if sampled <= 0 || gb <= 0 {
								return 0
							}
							return spent.Seconds() * float64(roles[role]) / float64(sampled) * share / gb
						}
						k := key{on, up}
						if samples[k] == nil {
							samples[k] = map[string][]float64{}
						}
						m := samples[k]
						goodput, _ := r["goodput_mbit"].(float64)
						probeLoss, _ := r["probe_loss_pct"].(float64)
						p99, _ := r["probe_p99_ms"].(float64)
						pmin, _ := r["probe_min_ms"].(float64)
						m["goodput_mbit"] = append(m["goodput_mbit"], goodput)
						m["relay_cpu_s_per_gb"] = append(m["relay_cpu_s_per_gb"], perGB("relay"))
						m["client_cpu_s_per_gb"] = append(m["client_cpu_s_per_gb"], perGB("client"))
						m["probe_loss_pct"] = append(m["probe_loss_pct"], probeLoss)
						m["probe_jitter_ms"] = append(m["probe_jitter_ms"], p99-pmin)
						m["tcp_timeouts"] = append(m["tcp_timeouts"], toFloat(r["tcp_timeouts"]))
					}
				}
				t.Logf("loss %g %%: run %d/%d done", loss, run+1, runs)
			}
			for _, up := range []bool{false, true} {
				for _, on := range arms {
					m := samples[key{on, up}]
					r := perfResult{"cell": "ackdec", "loss_pct_path": loss, "path_mbit": rate / 1_000_000, "dir": dirName(up), "ackdec": on, "runs": len(m["goodput_mbit"])}
					line := fmt.Sprintf("loss %4g%% %-4s ackdec=%-5v", loss, dirName(up), on)
					for _, name := range []string{"goodput_mbit", "relay_cpu_s_per_gb", "client_cpu_s_per_gb", "probe_loss_pct", "probe_jitter_ms", "tcp_timeouts"} {
						mean, half := meanCI95(m[name])
						r[name], r[name+"_ci95"] = perfRound(mean, 3), perfRound(half, 3)
						line += fmt.Sprintf(" %s %.2f±%.2f", name, mean, half)
					}
					// Paired ratio on/off of the CPU figures, run by run.
					if on {
						off := samples[key{false, up}]
						for _, name := range []string{"relay_cpu_s_per_gb", "client_cpu_s_per_gb", "goodput_mbit"} {
							var ratios []float64
							for i := range min(len(m[name]), len(off[name])) {
								if off[name][i] > 0 {
									ratios = append(ratios, m[name][i]/off[name][i])
								}
							}
							mean, half := meanCI95(ratios)
							r[name+"_ratio"], r[name+"_ratio_ci95"] = perfRound(mean, 3), perfRound(half, 3)
							line += fmt.Sprintf(" | %s on/off %.3f [%.3f, %.3f]", name, mean, mean-half, mean+half)
						}
					}
					t.Log(line)
					perfRecord(t, r)
				}
			}
		})
	}
}
