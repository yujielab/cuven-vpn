//go:build advlab

package wg

import (
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/internal/cc/bbr3"
)

// TestCCLab is DESIGN17 E6 (A7a/A7b for the control engine): every tunnel congestion controller in both directions
// over advlab/emulate paths, on the HTTPS/3 carrier (the only one with an outer controller). It measures goodput and
// probe p99 per cell, Jain fairness against a CUBIC flow on a shared bottleneck (beside bare WireGuard's), and the
// FOCI 2025 loss-response check. Its table sets decide's L (E5) and goes in docs/roadmap/handoff/wire.md.
//
// A controller whose code has not landed is reported as pending, never measured by a stand-in. Download is the
// relay's sender; upload the client's. Skipped unless CUVEN_PERF=1 (and the advlab tag). CUVEN_CCLAB_SHORT=1 runs
// CI's short cells; CUVEN_CCLAB_TABLE names a file for the Markdown table; CUVEN_PERF_SECONDS sets the window.
//
//	cd core && CUVEN_PERF=1 go test -tags advlab ./wg -run '^TestCCLab$' -count=1 -timeout 0 -v
func TestCCLab(t *testing.T) {
	perfRequire(t)
	saved, savedBBR3 := cuventransport.DownlinkSwitch, newBBR3 // the bbr3 row installs BBRv3 for upload
	cuventransport.DownlinkSwitch = ccDownlinkSwitch
	t.Cleanup(func() { cuventransport.DownlinkSwitch, newBBR3 = saved, savedBBR3 })
	short := os.Getenv("CUVEN_CCLAB_SHORT") == "1"
	measure := perfSeconds(6 * time.Second)
	if short {
		measure = perfSeconds(3 * time.Second)
	}
	cells := ccCells()
	if short {
		cells = []ccCell{cells[1], cells[3]} // clean 80 ms, 1 % loss at 200 ms
	}
	table := &ccTable{}
	for _, controller := range ccControllers() {
		if short && controller.name != "newreno" {
			continue
		}
		for _, up := range []bool{false, true} {
			dir := map[bool]string{false: "down", true: "up"}[up]
			pending := controller.pending(up)
			for _, cell := range cells {
				name := controller.name + "/" + dir + "/" + cell.name
				if !ccLabSelected(controller.name, cell.name) {
					continue
				}
				if pending != "" {
					table.add(ccRow{controller: controller.name, dir: dir, cell: cell.name, pending: pending})
					continue
				}
				t.Run(name, func(t *testing.T) {
					r := ccRun(t, controller, cell, up, measure)
					perfRecord(t, r)
					table.add(ccRow{controller: controller.name, dir: dir, cell: cell.name,
						goodput: toFloat(r["goodput_mbit"]), probeP99: toFloat(r["probe_p99_ms"])})
				})
			}
			if pending != "" && !short {
				table.add(ccRow{controller: controller.name, dir: dir, cell: "fairness", pending: pending})
				table.add(ccRow{controller: controller.name, dir: dir, cell: "foci", pending: pending})
				continue
			}
			if pending != "" || (short && up) || os.Getenv("CUVEN_CCLAB_CELLS") != "" { // a quick A/B: cells only
				continue
			}
			if !short {
				t.Run(controller.name+"/"+dir+"/fairness", func(t *testing.T) {
					jain, tunnel, cubic := ccFairness(t, controller, up, measure)
					table.add(ccRow{controller: controller.name, dir: dir, cell: "fairness", jain: jain, goodput: tunnel,
						note: fmt.Sprintf("CUBIC %.1f Mbit/s", cubic)})
				})
			}
			t.Run(controller.name+"/"+dir+"/foci", func(t *testing.T) {
				responsive, ratio := ccFOCI(t, controller, up)
				table.add(ccRow{controller: controller.name, dir: dir, cell: "foci", responsive: &responsive,
					note: fmt.Sprintf("rate in loss episode %.2f of before", ratio)})
				if controller.name == "newreno" && !responsive {
					t.Errorf("NewReno labelled unresponsive (ratio %.2f): the outer controller or the check is broken", ratio)
				}
			})
		}
	}
	// The negative control: without an outer controller the check must say unresponsive, or it cannot tell
	// anything apart. It runs in the short cells too.
	t.Run("bare/foci", func(t *testing.T) {
		responsive, ratio := ccFOCI(t, ccController{name: "bare"}, false)
		table.add(ccRow{controller: "bare WireGuard", dir: "down", cell: "foci", responsive: &responsive,
			note: fmt.Sprintf("rate in loss episode %.2f of before (negative control)", ratio)})
		if responsive {
			t.Errorf("bare WireGuard under a fixed-rate flood labelled responsive (ratio %.2f): the check has no power", ratio)
		}
	})
	if !short {
		t.Run("bare/fairness", func(t *testing.T) {
			jain, tunnel, cubic := ccFairness(t, ccController{name: "bare"}, false, measure)
			table.add(ccRow{controller: "bare WireGuard", dir: "down", cell: "fairness", jain: jain, goodput: tunnel,
				note: fmt.Sprintf("CUBIC %.1f Mbit/s", cubic)})
		})
	}
	md := table.markdown()
	t.Log("\n" + md)
	if path := os.Getenv("CUVEN_CCLAB_TABLE"); path != "" {
		if err := os.WriteFile(path, []byte(md), 0o644); err != nil {
			t.Error(err)
		}
	}
	if short {
		for _, row := range table.rows {
			if row.pending == "" && strings.HasPrefix(row.cell, "clean") && row.goodput <= 0 {
				t.Errorf("%s %s %s: no goodput", row.controller, row.dir, row.cell)
			}
		}
	}
}

// ccController is one tunnel controller. relay sets it on the relay (download); client is whether the client can
// select it for upload. pendingDown and pendingUp say what has not landed yet.
type ccController struct {
	name  string
	relay func(*cuventransport.HTTPS3Options)
	// configure sets a per-session controller: the client's TunnelCC (upload) and the relay's NEG offer, which
	// the relay applies through DownlinkSwitch (download).
	configure              func(*Config, *cuventransport.RelayConfig)
	pendingDown, pendingUp string
}

func (c ccController) pending(up bool) string {
	if up {
		return c.pendingUp
	}
	return c.pendingDown
}

// ccControllers lists E6's controllers. Rows fill in as their code lands: patch 15 (断路器, I14), agile's bbr3 (E3)
// and decide's 自动 (E5), and the client option hs threads (E7) for upload.
func ccControllers() []ccController {
	return []ccController{
		{name: "newreno"},
		// Solomon push: BBRv1 per session, as shipped: the client uploads with it (TunnelCCBBR1) and the relay runs
		// it for the session once granted bb1 (ccDownlinkSwitch).
		{name: "bbr1", configure: func(cfg *Config, relay *cuventransport.RelayConfig) {
			cfg.TunnelCC = TunnelCCBBR1
			relay.Negotiation.Offer = relay.Negotiation.Offer.With(cuventransport.NegBB1)
		}},
		{name: "breaker", pendingDown: "patch 15 (I14) not landed", pendingUp: "patch 15 (I14) not landed"},
		// agile's BBRv3 (E3): the client uploads with it, and the relay runs it for the session once granted bb3
		// (ccDownlinkSwitch). A lab relay offers bb3 directly; the shipped relay offers it only once
		// bbr3.GatePassed, which these cells decide. The shipped client, gated the same way, does not install it,
		// so the lab does.
		{name: "bbr3", configure: func(cfg *Config, relay *cuventransport.RelayConfig) {
			newBBR3 = bbr3.NewQUIC
			cfg.TunnelCC = TunnelCCBBR3
			relay.Negotiation.Offer = relay.Negotiation.Offer.With(cuventransport.NegBB3)
		}},
		{name: "auto", pendingDown: "ccauto (decide, E5) not landed", pendingUp: "ccauto (decide, E5) not landed"},
	}
}

// ccCell is one path: up is client to relay, down the reverse. appLimited replaces the bulk transfer with a paced
// 2 Mbit/s flow and probes.
type ccCell struct {
	name       string
	up, down   emulate.Config
	appLimited bool
}

func ccSymmetric(rtt time.Duration, rate int64, loss float64) emulate.Config {
	return emulate.Config{Delay: rtt / 2, RateBps: rate, Loss: loss}
}

// ccCells are E6's cells. The policer is a token-bucket policer at 20 Mbit/s with a 30 KB burst on a 100 Mbit/s
// line (drops what exceeds it); the token bucket is a 20 Mbit/s shaper with a BDP queue; bloat a 20 Mbit/s
// bottleneck with a 2 s queue; jitter 0-30 ms per packet without reordering.
func ccCells() []ccCell {
	const mbit = 1_000_000
	both := func(name string, c emulate.Config) ccCell { return ccCell{name: name, up: c, down: c} }
	policed := ccSymmetric(80*time.Millisecond, 100*mbit, 0)
	policed.Policers = []emulate.Policer{{Scope: emulate.ScopeFlow, Bps: 20 * mbit, Burst: 30_000}}
	bloat := ccSymmetric(80*time.Millisecond, 20*mbit, 0)
	bloat.QueueBytes = 20 * mbit / 8 * 2
	jitter := ccSymmetric(80*time.Millisecond, 50*mbit, 0)
	jitter.Jitter = 30 * time.Millisecond
	return []ccCell{
		both("clean_20ms", ccSymmetric(20*time.Millisecond, 50*mbit, 0)),
		both("clean_80ms", ccSymmetric(80*time.Millisecond, 50*mbit, 0)),
		both("clean_200ms", ccSymmetric(200*time.Millisecond, 50*mbit, 0)),
		both("loss1_200ms", ccSymmetric(200*time.Millisecond, 50*mbit, 0.01)),
		both("loss3_80ms", ccSymmetric(80*time.Millisecond, 50*mbit, 0.03)),
		both("loss3_200ms", ccSymmetric(200*time.Millisecond, 50*mbit, 0.03)),
		both("policer_20mbit", policed),
		both("tokenbucket_20mbit", ccSymmetric(80*time.Millisecond, 20*mbit, 0)),
		both("bloat_2s", bloat),
		both("jitter_30ms", jitter),
		{name: "applimited_2mbit", up: ccSymmetric(80*time.Millisecond, 50*mbit, 0),
			down: ccSymmetric(80*time.Millisecond, 50*mbit, 0), appLimited: true},
	}
}

// ccRun measures one controller, direction and cell on a fresh tunnel.
func ccRun(t *testing.T, c ccController, cell ccCell, up bool, measure time.Duration) perfResult {
	upLink, downLink := emulate.NewLink(cell.up, 1), emulate.NewLink(cell.down, 2)
	env := perfStart(t, ccPath(c, upLink, downLink, nil))
	var r perfResult
	if cell.appLimited {
		r = perfRunRaw(t, env, perfRaw{up: up, flood: true, size: 1280, rate: 2_000_000, probes: true,
			warm: 2 * time.Second, measure: measure})
		r["goodput_mbit"] = r["mbit"]
	} else {
		r = perfRunBulk(t, perfConnect(t, env), perfBulk{up: up, warm: 2 * time.Second, measure: measure, probes: true})
	}
	r["controller"], r["cell"] = c.name, cell.name
	return r
}

// ccPath is the perf harness's HTTPS/3 path (or bare WireGuard for the controller "bare") over two emulate links.
func ccPath(c ccController, up, down *emulate.Link, meter *ccMeter) perfPath {
	carrier := CarrierHTTPS3
	if c.name == "bare" {
		carrier = CarrierNone
	}
	return perfPath{carrier: carrier, level: cover.Off, impaired: true, relayOptions: c.relay, configure: c.configure,
		udpPath: func(t *testing.T, front *net.UDPConn, relay netip.AddrPort) {
			ccForward(t, front, relay, up, down, meter)
		}}
}

// ccForward relays UDP between front and relay through the links: up for what clients send, down for the replies.
// meter, when set, counts the bytes each side offers to its link.
func ccForward(t *testing.T, front *net.UDPConn, relay netip.AddrPort, up, down *emulate.Link, meter *ccMeter) {
	t.Helper()
	toClients := &emulate.PacketConn{PacketConn: front, Link: down, Classify: emulate.QUICClassifier}
	relayAddr := net.UDPAddrFromAddrPort(relay)
	var mu sync.Mutex
	flows := map[netip.AddrPort]*emulate.PacketConn{}
	var workers sync.WaitGroup
	closed := false
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		for _, f := range flows {
			f.Close()
		}
		mu.Unlock()
		toClients.Close()
		workers.Wait()
	})
	flow := func(client netip.AddrPort) *emulate.PacketConn {
		mu.Lock()
		defer mu.Unlock()
		if f := flows[client]; f != nil || closed {
			return f
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil
		}
		_ = socket.SetReadBuffer(4 << 20)
		f := &emulate.PacketConn{PacketConn: socket, Link: up, Classify: emulate.QUICClassifier}
		flows[client] = f
		clientAddr := net.UDPAddrFromAddrPort(client)
		perfGo(&workers, "netem", func() {
			buf := make([]byte, 64<<10)
			for {
				n, _, err := socket.ReadFrom(buf)
				if errors.Is(err, net.ErrClosed) {
					return
				}
				if err != nil {
					continue
				}
				meter.add(false, n)
				_, _ = toClients.WriteTo(buf[:n], clientAddr)
			}
		})
		return f
	}
	_ = front.SetReadBuffer(4 << 20)
	perfGo(&workers, "netem", func() {
		buf := make([]byte, 64<<10)
		for {
			n, client, err := front.ReadFromUDPAddrPort(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				continue
			}
			if f := flow(client); f != nil {
				meter.add(true, n)
				_, _ = f.WriteTo(buf[:n], relayAddr)
			}
		}
	})
}

// ccMeter counts the bytes offered to each link per 100 ms since start: the senders' rates, before any loss.
type ccMeter struct {
	start  time.Time
	up     [600]atomic.Int64
	down   [600]atomic.Int64
	active bool
}

const ccBin = 100 * time.Millisecond

func (m *ccMeter) add(up bool, n int) {
	if m == nil || !m.active {
		return
	}
	i := int(time.Since(m.start) / ccBin)
	if i < 0 || i >= len(m.up) {
		return
	}
	if up {
		m.up[i].Add(int64(n))
	} else {
		m.down[i].Add(int64(n))
	}
}

// rate returns the mean rate in Mbit/s offered in one direction over [from, to).
func (m *ccMeter) rate(up bool, from, to time.Duration) float64 {
	bins := &m.down
	if up {
		bins = &m.up
	}
	var bytes int64
	for i := int(from / ccBin); i < int(to/ccBin) && i < len(bins); i++ {
		bytes += bins[i].Load()
	}
	return float64(bytes) * 8 / (to - from).Seconds() / 1e6
}

// ccFairness runs the controller's tunnel and a bare WireGuard tunnel, both carrying gVisor CUBIC, over one shared
// 20 Mbit/s bottleneck at 40 ms, and returns Jain's index of their goodputs and the goodputs.
func ccFairness(t *testing.T, c ccController, up bool, measure time.Duration) (jain, tunnel, cubic float64) {
	t.Setenv("CUVEN_PERF_INNER_CC", "cubic")
	cfg := ccSymmetric(40*time.Millisecond, 20_000_000, 0)
	upLink, downLink := emulate.NewLink(cfg, 3), emulate.NewLink(cfg, 4)
	// The contender is always bare WireGuard carrying CUBIC; for c "bare" that is the reference pair.
	contender := ccController{name: "bare"}
	links := [2]*perfLink{
		perfConnect(t, perfStart(t, ccPath(c, upLink, downLink, nil))),
		perfConnect(t, perfStart(t, ccPath(contender, upLink, downLink, nil))),
	}
	var results [2]perfResult
	// Parallel subtests of one group run together and may fail on their own T.
	t.Run("pair", func(t *testing.T) {
		for i := range links {
			t.Run(fmt.Sprint(i), func(t *testing.T) {
				t.Parallel()
				results[i] = perfRunBulk(t, links[i], perfBulk{up: up, warm: 3 * time.Second, measure: measure})
			})
		}
	})
	tunnel, cubic = toFloat(results[0]["goodput_mbit"]), toFloat(results[1]["goodput_mbit"])
	if tunnel+cubic == 0 {
		return 0, 0, 0
	}
	jain = (tunnel + cubic) * (tunnel + cubic) / (2 * (tunnel*tunnel + cubic*cubic))
	return perfRound(jain, 3), tunnel, cubic
}

// The FOCI 2025 loss-response check: a loss episode of ccFOCILoss on the sender's link from ccFOCIAt for
// ccFOCIFor, under an unresponsive inner flood. A responsive outer sender (one that is congestion controlled)
// offers at most ccFOCIResponsive of its rate before the episode during it; a fixed-rate sender (Brutal, or bare
// WireGuard carrying a flood) keeps its rate and is detectable.
const (
	ccFOCIAt         = 12 * time.Second
	ccFOCIFor        = 2 * time.Second
	ccFOCILoss       = 0.10
	ccFOCIResponsive = 0.7
	// ccFOCIRate is the inner flood: three quarters of the 20 Mbit/s link, so the link itself never drops it.
	ccFOCIRate = 15_000_000
)

func ccFOCI(t *testing.T, c ccController, up bool) (responsive bool, ratio float64) {
	start := time.Now()
	cfg := ccSymmetric(80*time.Millisecond, 20_000_000, 0)
	cfg.Epoch = start
	sender := cfg
	sender.LossWindows = []emulate.LossWindow{{Window: emulate.Window{From: ccFOCIAt, To: ccFOCIAt + ccFOCIFor}, Loss: ccFOCILoss}}
	upCfg, downCfg := cfg, sender
	if up {
		upCfg, downCfg = sender, cfg
	}
	meter := &ccMeter{start: start, active: true}
	env := perfStart(t, ccPath(c, emulate.NewLink(upCfg, 5), emulate.NewLink(downCfg, 6), meter))
	if setup := time.Since(start); setup > ccFOCIAt-6*time.Second {
		t.Skipf("setup took %v; the loss episode would start too early", setup)
	}
	// The inner traffic is a fixed-rate flood, which never backs off by itself: whatever response the sender's
	// link shows is the outer controller's. Bare WireGuard has none, so it is the check's negative control.
	remaining := ccFOCIAt + ccFOCIFor + time.Second - time.Since(start)
	perfRunRaw(t, env, perfRaw{up: up, flood: true, size: 1280, rate: ccFOCIRate, warm: time.Second,
		measure: remaining - time.Second})
	before := meter.rate(up, ccFOCIAt-4*time.Second, ccFOCIAt)
	during := meter.rate(up, ccFOCIAt+500*time.Millisecond, ccFOCIAt+ccFOCIFor)
	if before <= 0 {
		t.Fatalf("no traffic before the loss episode")
	}
	ratio = perfRound(during/before, 2)
	return ratio <= ccFOCIResponsive, ratio
}

// ccTable collects the lab's rows for the handoff.
type ccTable struct {
	mu   sync.Mutex
	rows []ccRow
}

type ccRow struct {
	controller, dir, cell string
	goodput, probeP99     float64
	jain                  float64
	responsive            *bool
	pending, note         string
}

func (t *ccTable) add(r ccRow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rows = append(t.rows, r)
}

func (t *ccTable) markdown() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var b strings.Builder
	b.WriteString("| Controller | Dir | Cell | Goodput Mbit/s | Probe p99 ms | Jain vs CUBIC | FOCI | Note |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	num := func(v float64) string {
		if v == 0 || math.IsNaN(v) {
			return "—"
		}
		return fmt.Sprintf("%.1f", v)
	}
	listed := map[string]bool{}
	for _, r := range t.rows {
		if r.pending != "" {
			// One row per controller and direction: every cell waits on the same code.
			if key := r.controller + "/" + r.dir; !listed[key] {
				listed[key] = true
				fmt.Fprintf(&b, "| %s | %s | every cell | pending | | | | %s |\n", r.controller, r.dir, r.pending)
			}
			continue
		}
		jain, foci := "", ""
		if r.jain > 0 {
			jain = fmt.Sprintf("%.3f", r.jain)
		}
		if r.responsive != nil {
			foci = map[bool]string{true: "responsive", false: "unresponsive"}[*r.responsive]
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", r.controller, r.dir, r.cell,
			num(r.goodput), num(r.probeP99), jain, foci, r.note)
	}
	return b.String()
}

// ccDownlinkSwitch stands in for edge's relay hook: a session granted bb3 runs agile's BBRv3, through patch 19.
// (tcc, 断路器, waits for patch 15.)
func ccDownlinkSwitch(conn *quic.Conn, controller cuventransport.NegBit) error {
	switch controller {
	case cuventransport.NegBB3:
		return conn.SetCongestionControl(bbr3.NewQUIC())
	case cuventransport.NegBB1:
		return conn.SetCongestionControl(congestion.BBRv1())
	}
	return errors.New("cc lab: no downlink controller for " + controller.String())
}

// ccLabSelected applies CUVEN_CCLAB_ONLY (controllers) and CUVEN_CCLAB_CELLS (cells), comma-separated, for quick
// A/B runs; unset selects everything.
func ccLabSelected(controller, cell string) bool {
	in := func(env, v string) bool {
		list := os.Getenv(env)
		return list == "" || slices.Contains(strings.Split(list, ","), v)
	}
	return in("CUVEN_CCLAB_ONLY", controller) && in("CUVEN_CCLAB_CELLS", cell)
}
