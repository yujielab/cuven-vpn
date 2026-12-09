//go:build fieldlab && advlab && linux

// Package matrix is the final competitive matrix: Solomon in each app mode against Hysteria 2, TUIC v5, WireGuard,
// NaiveProxy and VLESS+REALITY on every path class of speed.MatrixPaths, with goodput both ways, cold, warm and
// re-connect time, page-load p50 and p95, CPU per GB and memory, n runs per cell with Student-t 95 % intervals, and
// one Markdown table at the end. It only assembles what fieldlab already has: dns's speed cells and bridge
// (core/internal/fieldlab/speed), tlab's rival configurations (configs, configs/speedrows) and the pinned versions
// (versions.txt).
//
// Run it with scripts/lab/matrix.sh (builds the pinned rivals, then the command below as root):
//
//	cd core && go run -tags 'fieldlab advlab' ./internal/fieldlab/cmd/cuven-matrix -bin DIR -out OUT
package matrix

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/cc/romecc"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/configs/speedrows"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// DefaultSolomon is the Solomon rows: every app default the final build can ship, one row each. The reference row
// (标准, the app's defaults) is the one every rival is compared with. Format: Label=key:value,... with keys obf
// (0 off, 1 平衡, 2 强), transport (0 自动, 1 优先 TCP, 2 仅 HTTPS/3), cc (0 NewReno, 1 断路器, 2 BBRv3, 3 自动),
// hs (高安全: 1), fq (公平排队: 1), losstol (client wg.LossTolerantCC 0|1; unset: the build's default), shaping, ref (1: the reference), relay (one cuven-wg-relay flag, -flag=value; repeatable) and env
// (KEY=VALUE for the client engine and the relay; repeatable). Rows are separated by ";". relay and env make every
// track's switch selectable per row, e.g. "A=obf:1,ref:1;B=obf:1,relay:-split-envelopes,env:CUVEN_X=1".
const DefaultSolomon = "标准=obf:1,transport:0,cc:0,ref:1;" +
	"高安全=obf:1,transport:0,hs:1;" +
	"强混淆=obf:2,transport:0;" +
	"优先TCP=obf:1,transport:1;" +
	"自动CC=obf:1,transport:0,cc:3"

// DefaultRivals are the rivals' configs names (versions.txt pins their builds): Hysteria 2 with Brutal stating the
// line rate and with BBR, TUIC v5, WireGuard (the pinned wireguard-go), NaiveProxy and VLESS+REALITY+Vision.
var DefaultRivals = []string{string(configs.Hysteria2Brutal), string(configs.Hysteria2BBR), string(configs.TUIC),
	string(configs.WireGuard), string(configs.Naive), string(configs.VLESSReality)}

// Measures are the matrix's measure groups, in table order.
var Measures = []string{"down", "up", "connect", "reconnect", "page", "cost"}

// OptionalMeasures run only when -measures names them: rpm and rpm-up (speed.RPMCell and RPMUpCell: working latency
// under a bulk download and under a bulk upload; the paths clean and bloated are speed.RPMPaths' lines), h3
// (speed.H3DownCell: an inner HTTP/3 download through the row) and realtime (speed.RealtimeCells: a 2 Mbit/s
// constant-rate UDP flow's loss and jitter). The UDP measures run a tunnel row's UDP from its TUN device and a proxy
// row's through SOCKS5 UDP ASSOCIATE; a row that carries no UDP is not run.
var OptionalMeasures = []string{"rpm", "rpm-up", "h3", "realtime", "block"}

// Options is one matrix run.
type Options struct {
	// Bin is the directory of the pinned rival binaries (scripts/lab/build-rivals.sh).
	Bin string
	// Out is where each path's scorecard (Markdown and JSON) and MATRIX.md go.
	Out string
	// Solomon is the Solomon rows (DefaultSolomon's format); Rivals the rival names; Paths and Measures the keys to
	// run (speed.MatrixPaths keys; Measures).
	Solomon string
	// Rome is the Cuven Rome rows (ParseRome's format); they come first in the tables.
	Rome     string
	Rivals   []string
	Paths    []string
	Measures []string
	// N is the kept runs per cell (≥ fieldlab.MinRuns to publish); MaxRuns caps reruns (0: 3N).
	N, MaxRuns int
	// Sender is the inner TCP's congestion control (the harness sockets): cubic by default.
	Sender string
	// Measure is the bulk window; Outage the reconnect outage; PageLoads the pages per page-distribution run.
	Measure, Outage time.Duration
	PageLoads       int
	// Relay is a prebuilt cuven-wg-relay (empty: built from this checkout into a temporary directory).
	Relay string
	// Extra are scorecard JSON files from other harnesses (fieldlab.Scorecard, e.g. core/wg's paced CPU-per-GB cost
	// cell) rendered in MATRIX.md after the matrix's own paths, one section per cell path.
	Extra []string
	// ClientCPUs, when above 0, runs the cost measure with every row's client processes on that many CPUs and
	// GOMAXPROCS (speed.ClientCPUs): the fair cost cell, the same budget for every row (rome-final).
	ClientCPUs int
	// Adaptive, when set, gives the own rows a copy bar judges an adaptive n against the rivals' saved runs
	// (adaptive.go). Nil: every cell runs to N.
	Adaptive *Adaptive
	// StopAfter, when set, ends the run cleanly at the first row boundary after this long (checkpointed; the same
	// command resumes it): a session whose jobs are capped runs the matrix as fresh jobs that each end in time.
	StopAfter time.Duration
	// Log receives progress lines.
	Log func(format string, args ...any)
}

func (o *Options) defaults() {
	if o.Solomon == "" {
		o.Solomon = DefaultSolomon
	}
	if o.Rivals == nil {
		o.Rivals = DefaultRivals
	}
	if len(o.Measures) == 0 {
		o.Measures = Measures
	}
	if o.N <= 0 {
		o.N = fieldlab.MinRuns
	}
	if o.MaxRuns <= 0 {
		o.MaxRuns = 3 * o.N
	}
	if o.Sender == "" {
		o.Sender = "cubic"
	}
	if o.Measure <= 0 {
		o.Measure = 20 * time.Second
	}
	if o.Log == nil {
		o.Log = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }
	}
}

// Every Solomon row also makes the app's 实验性功能 call (mobile.ExperimentalSet) as the app does at each start, so
// its DefaultOn features run (TCP 加速 in 标准 over HTTPS/3); app:0 skips it, exp:<id> adds a saved id (no-tcp-term).
//
// InstallerRelayArgs are the relay flags a new install of scripts/vps/cuven-install.sh adds by default that change
// what a session gets (03c51d21: TCP termination, 0-RTT early data and flow duplication on; the TCP decoy as the
// unit runs it). Every Solomon row gets them unless it says installer:0, so the matrix measures what users run. The
// relay-wide controller stays NewReno and no -tunnel-cc-allow is set, as in a default install.
var InstallerRelayArgs = []string{"-tcp-decoy=true", "-tcp-termination", "-early-data", "-flow-duplication"}

// ParseSolomon parses DefaultSolomon's format.
func ParseSolomon(spec, relay string) ([]speed.Protocol, error) {
	var out []speed.Protocol
	if strings.TrimSpace(spec) == "none" { // rival rows only (joined by -merge with another host's Solomon rows)
		return nil, nil
	}
	for _, item := range strings.Split(spec, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		label, kv, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("solomon row %q: want Label=key:value,...", item)
		}
		m := &speed.SolomonMode{Label: label}
		installer, appExp := true, true
		smart := smartRow(kv)
		for _, f := range strings.Split(kv, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(f), ":")
			if smart {
				if why := SmartRefuses(k, v); why != "" {
					fmt.Fprintf(os.Stderr, "matrix: Solomon %s (智能) leaves out %s:%s: %s\n", label, k, v, why)
					continue
				}
			}
			switch k {
			case "installer": // installer:0 leaves out InstallerRelayArgs (the bare relay)
				installer = v != "0"
				continue
			case "app": // app:0 skips the app's ExperimentalSet call (its DefaultOn features stay off)
				appExp = v != "0"
				continue
			case "exp": // a saved 实验性功能 id for ExperimentalSet, e.g. exp:no-tcp-term (repeatable)
				m.ExperimentsSaved = strings.Trim(m.ExperimentsSaved+","+v, ",")
				continue
			case "relay": // one relay flag per key, -flag=value form
				m.RelayArgs = append(m.RelayArgs, v)
				continue
			case "env": // KEY=VALUE for the client engine and the relay
				if !strings.Contains(v, "=") {
					return nil, fmt.Errorf("solomon row %q: env:%s wants KEY=VALUE", label, v)
				}
				m.Env = append(m.Env, v)
				continue
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("solomon row %q: %s: %v", label, k, err)
			}
			switch k {
			case "obf":
				m.Obfuscation = n
			case "transport":
				m.Transport = n
			case "cc":
				m.TunnelCC = n
			case "hs":
				m.HighSecurity = n != 0
			case "fq":
				m.FairQueue = n != 0
			case "losstol":
				on := n != 0
				m.LossTolerantCC = &on
			case "shaping":
				m.Shaping = n
			case "ref":
				m.Reference = n != 0
			case "smart":
				// 智能模式 as the app starts it (smart.go in this package says what the lab cannot reproduce).
				m.Smart = n != 0
			default:
				return nil, fmt.Errorf("solomon row %q: unknown key %q", label, k)
			}
		}
		if installer {
			m.RelayArgs = append(slices.Clone(InstallerRelayArgs), m.RelayArgs...)
		}
		m.AppExperiments = appExp
		m.Note = "Solomon mode " + label
		out = append(out, speed.Solomon{Carrier: "mode", Relay: relay, Mode: m})
	}
	return out, nil
}

// ParseRome parses the Cuven Rome rows: Label=key:value,... separated by ";", every key optional. The rows run from
// bin: cuven-rome-relay (cmd/cuven-wg-relay with -tags fieldlab) and the client, cuven-romecore-labclient (the
// product client: the app's mobile.Engine fed from a TUN device) or cuven-rome-labclient (impl:lab).
//
//	impl      product (default) or lab (the lab client behind SOCKS5; not the product)
//	carrier   auto (default: carrier Q first, T the fallback), t (product: T first, Q the fallback; lab: T only),
//	          q (Q only)
//	cc        the relay's -rome-quic-cc (the downlink sender): bbrq (default), bbr1, newreno
//	turbo     0 (default), a rate in Mbit/s, or xK for K times the path's rate. The relay then offers turbo to the
//	          user up to that rate; only the lab client asks for it (downlink and its own uplink). The product
//	          client sends no ROME_CC, so a product row with turbo stays in default mode.
//	relay     one cuven-wg-relay flag, -flag=value (repeatable)
//	relayenv  KEY=VALUE for the relay process (repeatable)
//	env       KEY=VALUE for the client process (repeatable); the clients start with QUIC_GO_DISABLE_GSO=true
//	client    one argument of the client's command line (repeatable): for the product client -tickets=FILE (keep the
//	          resumption state across a client restart: a 0-RTT cold connect), -exp=app or -exp=<saved ids> (the
//	          app's 实验性功能 call), -dial-first, -high-security, -block-lan; for the lab client its own flags
//	          (-cc=bbrq|bbr|newreno the uplink sender, -0rtt with -state=FILE, -padding=N, -resume=false, …)
//	exp       one Cuven Rome experiment switch (core/rome/exp), name or name=value (repeatable): the joined list is the
//	          relay's -rome-exp and the product client's CUVEN_ROME_EXP (mobile.SetRomeExperiments)
//	rexp      as exp, for the relay only; cexp: for the client only
//	ref       1: the reference row of the paired verdicts
//	0rtt      1: the client keeps its resumption state across a restart (product: -tickets in the run's directory)
func ParseRome(spec, bin, keep string) ([]speed.Protocol, error) {
	var out []speed.Protocol
	for _, item := range strings.Split(spec, ";") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		label, kv, _ := strings.Cut(item, "=")
		r := romelab.Rome{Bin: bin, Label: strings.TrimSpace(label), Product: true, LogDir: keep}
		if r.Label == "" {
			return nil, fmt.Errorf("rome row %q: want Label=key:value,...", item)
		}
		for _, f := range strings.Split(kv, ",") {
			k, v, _ := strings.Cut(strings.TrimSpace(f), ":")
			bad := func() error { return fmt.Errorf("rome row %q: %s:%s", r.Label, k, v) }
			switch k {
			case "":
			case "impl":
				if v != "product" && v != "lab" {
					return nil, bad()
				}
				r.Product = v == "product"
			case "carrier":
				if v != "q" && v != "t" && v != "auto" {
					return nil, bad()
				}
				r.Carrier = v
			case "cc":
				if !romecc.Valid(v) { // bbrq, bbr1, newreno or losstol (-rome-quic-cc)
					return nil, bad()
				}
				r.RomeCC = v
			case "turbo":
				scale, isScale := strings.CutPrefix(v, "x")
				n, err := strconv.Atoi(scale)
				if err != nil || n < 0 {
					return nil, bad()
				}
				r.Turbo = n > 0
				if isScale {
					r.TurboScale = n
				} else {
					r.TurboMbps = n
				}
			case "relay":
				r.RelayArgs = append(r.RelayArgs, v)
			case "client":
				r.ClientArgs = append(r.ClientArgs, v)
			case "env", "relayenv":
				if !strings.Contains(v, "=") {
					return nil, fmt.Errorf("rome row %q: %s:%s wants KEY=VALUE", r.Label, k, v)
				}
				if k == "env" {
					r.ClientEnv = append(r.ClientEnv, v)
				} else {
					r.RelayEnv = append(r.RelayEnv, v)
				}
			case "exp", "rexp", "cexp":
				if v == "" {
					return nil, bad()
				}
				if k != "cexp" {
					r.RelayExp = append(r.RelayExp, v)
				}
				if k != "rexp" {
					r.ClientExp = append(r.ClientExp, v)
				}
			case "ref":
				r.Ref = v != "0"
			case "0rtt":
				r.ZeroRTT = v != "0"
			default:
				return nil, fmt.Errorf("rome row %q: unknown key %q", r.Label, k)
			}
		}
		if !r.Product {
			// The lab client as romelab's rome-bbr and rome-turbo rows run it: its own uplink sender is bbrq (BBRv1 with PROBE_RTT at 0.75 of the BDP),
			// turbo both ways; and no client-side GSO, as every row's client.
			r.ClientBBR, r.TurboUp = true, r.Turbo
			if r.Carrier == "" {
				r.Carrier = "auto"
			}
			r.ClientEnv = append([]string{"QUIC_GO_DISABLE_GSO=true"}, r.ClientEnv...)
		}
		for _, need := range romeBinaries(r) {
			if _, err := os.Stat(filepath.Join(bin, need)); err != nil {
				return nil, fmt.Errorf("rome row %q: %s is not in %s (scripts/lab/matrix.sh builds it)", r.Label, need, bin)
			}
		}
		out = append(out, r)
	}
	return out, nil
}

func romeBinaries(r romelab.Rome) []string {
	if r.Product {
		return []string{"cuven-rome-relay", "cuven-romecore-labclient"}
	}
	return []string{"cuven-rome-relay", "cuven-rome-labclient"}
}

// Contenders are the Rome rows, the Solomon rows, then the rivals whose binaries are in bin (a missing one is logged and left out:
// the table says "not built").
func Contenders(o Options) ([]speed.Protocol, []string, error) {
	rome, err := ParseRome(o.Rome, o.Bin, os.Getenv("MATRIX_KEEP"))
	if err != nil {
		return nil, nil, err
	}
	relay := o.Relay
	if relay == "" && strings.TrimSpace(o.Solomon) != "none" {
		dir, err := os.MkdirTemp("", "matrix-relay-")
		if err != nil {
			return nil, nil, err
		}
		if relay, err = speed.BuildRelay(dir); err != nil {
			return nil, nil, err
		}
	}
	rows, err := ParseSolomon(o.Solomon, relay)
	if err != nil {
		return nil, nil, err
	}
	rows = append(rome, rows...)
	refs := 0
	for _, r := range rows {
		if x, ok := r.(speed.Referencer); ok && x.Reference() {
			refs++
		}
	}
	if refs > 1 {
		return nil, nil, fmt.Errorf("%d rows are marked ref: the paired verdicts need one reference", refs)
	}
	var missing []string
	for _, name := range o.Rivals {
		p, scale := name, 1
		if base, s, ok := strings.Cut(name, "*"); ok {
			p = base
			scale, _ = strconv.Atoi(s)
		}
		if err := speedrows.Available(configs.Protocol(p), o.Bin); err != nil {
			missing = append(missing, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		rows = append(rows, speedrows.Rival{Protocol: configs.Protocol(p), Bin: o.Bin, Scale: scale})
	}
	return rows, missing, nil
}

// Run runs the matrix and writes one scorecard per path class and MATRIX.md (the table) to o.Out.
func Run(o Options) error {
	o.defaults()
	if o.Outage > 0 {
		speed.Outage = o.Outage
	}
	if o.PageLoads > 0 {
		speed.PageLoads = o.PageLoads
	}
	o.Outage, o.PageLoads = speed.Outage, speed.PageLoads
	speed.RetryInPlace(3) // rows run one at a time (checkpoints) keep their run indices aligned
	began := time.Now()
	rows, missing, err := Contenders(o)
	if err != nil {
		return err
	}
	for _, m := range missing {
		o.Log("rival not run: %s", m)
	}
	if err := os.MkdirAll(o.Out, 0o755); err != nil {
		return err
	}
	set := speed.Settings{N: o.N, MaxRuns: o.MaxRuns, Sender: o.Sender, Measure: o.Measure}
	var names []string
	for _, r := range rows {
		names = append(names, r.Name())
	}
	o.Log("contenders: %s", strings.Join(names, ", "))
	// Resume: a run into an OUT directory that already holds this run's settings keeps every finished path
	// (matrix-<path>.json) and every finished measure of an unfinished path (matrix-<path>.partial.json), so a
	// container reclaimed mid-run loses at most the measure it was on. Other settings in OUT are refused.
	if prev, err := os.ReadFile(filepath.Join(o.Out, "settings.json")); err == nil {
		var p settings
		if json.Unmarshal(prev, &p) != nil || fmt.Sprint(p) != fmt.Sprint(currentSettings(o)) {
			return fmt.Errorf("%s holds a run with other settings (%s); use a new OUT directory", o.Out, strings.TrimSpace(string(prev)))
		}
		o.Log("resuming in %s", o.Out)
	}
	if err := writeSettings(o); err != nil {
		return err
	}
	var cards []*fieldlab.Scorecard
	extra, err := readExtra(o.Extra)
	if err != nil {
		return err
	}
	writeTable := func() error {
		t := Table(append(slices.Clone(cards), extra...), contenders(rows), o)
		if o.Adaptive != nil {
			t += SequentialTable(cards)
		}
		return os.WriteFile(filepath.Join(o.Out, "MATRIX.md"), []byte(t), 0o644)
	}
	for _, mp := range speed.MatrixPaths() {
		if len(o.Paths) > 0 && !slices.Contains(o.Paths, mp.Key) {
			continue
		}
		if sc, err := readCard(filepath.Join(o.Out, "matrix-"+mp.Key+".json")); err == nil {
			o.Log("%s: already measured, kept", mp.Key)
			cards = append(cards, sc)
			continue
		}
		sc := newScorecard(o, missing)
		partial := filepath.Join(o.Out, "matrix-"+mp.Key+".partial.json")
		var done []string
		if prev, err := readCard(partial); err == nil {
			sc = prev
			done = slices.Clone(sc.Diagnostics[len(sc.Diagnostics)-1:])
			done = strings.Split(strings.TrimPrefix(done[0], partialMark), ",")
			sc.Diagnostics = sc.Diagnostics[:len(sc.Diagnostics)-1]
			o.Log("%s: resuming after %s", mp.Key, strings.Join(done, ", "))
		}
		configs.ResetExecuted()
		checkpoint := func() error {
			cp := *sc
			cp.Diagnostics = append(slices.Clone(sc.Diagnostics), partialMark+strings.Join(done, ","))
			return cp.WriteJSON(partial)
		}
		for _, m := range o.Measures {
			var cells func(ps []speed.Protocol) []fieldlab.Cell
			switch m {
			case "down":
				if !slices.Contains(o.Measures, "cost") { // cost carries the download goodput itself
					cells = func(ps []speed.Protocol) []fieldlab.Cell {
						return []fieldlab.Cell{speed.BulkCell(mp.Path, ps, false, set)}
					}
				}
			case "up":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					return []fieldlab.Cell{speed.BulkCell(mp.Path, ps, true, set)}
				}
			case "connect":
				cells = func(ps []speed.Protocol) []fieldlab.Cell { return speed.ConnectCells(mp.Path, ps, set) }
			case "reconnect":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					return []fieldlab.Cell{speed.ReconnectCell(mp.Path, ps, set)}
				}
			case "block":
				cells = func(ps []speed.Protocol) []fieldlab.Cell { return speed.BlockCells(mp.Path, ps, set) }
			case "page":
				cells = func(ps []speed.Protocol) []fieldlab.Cell { return speed.PageDistCells(mp.Path, ps, set) }
			case "cost":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					speed.ClientCPUs = o.ClientCPUs // the fair cost cell: the clients' budget, for this measure only
					defer func() { speed.ClientCPUs = 0 }()
					cs := speed.CostCells(mp.Path, ps, set)
					if o.ClientCPUs > 0 {
						for i := range cs {
							cs[i].Note = strings.TrimSpace(cs[i].Note + fmt.Sprintf(" Every row's client processes ran on %d CPUs (taskset) with GOMAXPROCS=%d.", o.ClientCPUs, o.ClientCPUs))
						}
					}
					return cs
				}
			case "rpm":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					return []fieldlab.Cell{speed.RPMCell(mp.Path, ps, set)}
				}
			case "rpm-up":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					return []fieldlab.Cell{speed.RPMUpCell(mp.Path, ps, set)}
				}
			case "h3":
				cells = func(ps []speed.Protocol) []fieldlab.Cell {
					return []fieldlab.Cell{speed.H3DownCell(mp.Path, ps, set)}
				}
			case "realtime":
				cells = func(ps []speed.Protocol) []fieldlab.Cell { return speed.RealtimeCells(mp.Path, ps, set) }
			default:
				return fmt.Errorf("unknown measure %q (want %s; optional: %s)", m, strings.Join(Measures, ", "), strings.Join(OptionalMeasures, ", "))
			}
			if cells == nil || slices.Contains(done, m) {
				continue
			}
			// One row at a time, checkpointed after each: an interrupted run loses at most one row of one measure.
			// Rows pair by run index and seed (common random numbers), so separately run rows compare as in one
			// cell; the cell checks are re-applied once every row is in.
			start := time.Now()
			var names []string
			for _, row := range rows {
				key := m + "/" + row.Name()
				if slices.Contains(done, key) {
					continue
				}
				if o.StopAfter > 0 && time.Since(began) > o.StopAfter {
					o.Log("stopping after %v at %s / %s (checkpointed): run the same command to continue", o.StopAfter, mp.Key, key)
					return ErrStopped
				}
				got := func() ([]fieldlab.Cell, error) { return cells([]speed.Protocol{row}), nil }
				if d, ok := o.Adaptive.design(m, mp.Key, row.Name()); ok {
					got = func() ([]fieldlab.Cell, error) { return o.Adaptive.run(o, mp, m, row, d, cells) }
				}
				cs, err := got()
				if err != nil {
					return err
				}
				for _, c := range cs {
					for _, r := range c.Rows {
						o.Log("%s | %s: mean %.3f [%.3f, %.3f] n=%d %s", c.Name, r.Protocol, r.Summary.Mean, r.Summary.Lo, r.Summary.Hi, r.Summary.N, r.NotRun)
					}
					if err := joinCell(sc, c); err != nil {
						return err
					}
				}
				done = append(done, key)
				if err := checkpoint(); err != nil {
					return err
				}
			}
			for i := range sc.Cells {
				if strings.Contains(sc.Cells[i].Name, mp.Path.Name) && cellOf(m, sc.Cells[i].Name) {
					speed.Judge(&sc.Cells[i], mp.Path)
					names = append(names, sc.Cells[i].Name)
				}
			}
			o.Log("%s / %s done in %v (%d cells)", mp.Key, m, time.Since(start).Round(time.Second), len(names))
			done = append(done, m)
			if err := checkpoint(); err != nil {
				return err
			}
		}
		sc.Machine.EndLoad()
		stamp(sc, rows)
		if err := write(o.Out, "matrix-"+mp.Key, sc); err != nil {
			return err
		}
		_ = os.Remove(partial)
		cards = append(cards, sc)
		// The table is rewritten after every path, so an interrupted run keeps what it measured.
		if err := writeTable(); err != nil {
			return err
		}
	}
	return writeTable()
}

// readExtra reads other harnesses' scorecards, split into one card per cell path so each renders as its own table.
func readExtra(files []string) ([]*fieldlab.Scorecard, error) {
	var extra []*fieldlab.Scorecard
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var sc fieldlab.Scorecard
		if err := json.Unmarshal(data, &sc); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		byPath := map[string]*fieldlab.Scorecard{}
		for _, c := range sc.Cells {
			if byPath[c.Path] == nil {
				cp := sc
				cp.Cells = nil
				byPath[c.Path] = &cp
				extra = append(extra, byPath[c.Path])
			}
			c.Finish()
			byPath[c.Path].Cells = append(byPath[c.Path].Cells, c)
		}
	}
	return extra, nil
}

// settings is what a run's table header states, saved as OUT/settings.json for Merge.
type settings struct {
	N, MaxRuns, PageLoads int
	Sender                string
	Measure, Outage       time.Duration
	Solomon               string
	Rivals                []string
	Rome                  string `json:",omitempty"`
	ClientCPUs            int    `json:",omitempty"`
	// Adaptive is the adaptive-n design (Adaptive.String), empty for a fixed-n run. Merge accepts directories that
	// differ in it (the rivals' fixed-n run and the own rows' adaptive one) and says so above the table.
	Adaptive string `json:",omitempty"`
}

// cellOf reports whether the cell named name belongs to measure m.
func cellOf(m, name string) bool {
	prefix := map[string][]string{
		"down": {"bulk download"}, "up": {"bulk upload"}, "connect": {"connect, "}, "reconnect": {"reconnect "},
		"page": {"page load "}, "cost": {"bulk download", "client CPU", "server CPU", "client peak", "server peak"},
		"rpm": {"working latency, "}, "rpm-up": {"working latency (upload), "}, "h3": {"inner QUIC "}, "realtime": {"real-time UDP "},
		"block": {"recover after a mid-session "},
	}[m]
	for _, p := range prefix {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// joinCell adds c to sc: a new cell is appended; a cell sc already has gains c's rows. A row that did not run on one
// side gives way to the side where it ran; a row that ran on both is refused (two measurements of one cell).
func joinCell(sc *fieldlab.Scorecard, c fieldlab.Cell) error {
	return joinCellMode(sc, c, false)
}

// Supersede makes -merge take a row that ran in two directories from the later one (a Solomon re-run on a fixed
// build replacing the first pass's Solomon rows) instead of refusing it.
var Supersede bool

func joinCellMode(sc *fieldlab.Scorecard, c fieldlab.Cell, supersede bool) error {
	i := slices.IndexFunc(sc.Cells, func(p fieldlab.Cell) bool { return p.Name == c.Name })
	if i < 0 {
		sc.Cells = append(sc.Cells, c)
		return nil
	}
	p := &sc.Cells[i]
	for _, r := range c.Rows {
		j := slices.IndexFunc(p.Rows, func(q fieldlab.Row) bool { return q.Protocol == r.Protocol })
		switch {
		case j < 0:
			p.Rows = append(p.Rows, r)
		case p.Rows[j].NotRun != "":
			p.Rows[j] = r
		case r.NotRun != "":
		case supersede:
			p.Rows[j] = r
		default:
			return fmt.Errorf("cell %q: row %s ran in more than one directory", c.Name, r.Protocol)
		}
	}
	p.Finish()
	return nil
}

// ErrStopped is Run ending at StopAfter with work left (checkpointed).
var ErrStopped = errors.New("stopped at -stop-after; run the same command to continue")

// partialMark starts the diagnostic a partial scorecard records its finished measures in.
const partialMark = "partial; measures done: "

func readCard(path string) (*fieldlab.Scorecard, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sc fieldlab.Scorecard
	if err := json.Unmarshal(data, &sc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if strings.HasSuffix(path, ".partial.json") && (len(sc.Diagnostics) == 0 || !strings.HasPrefix(sc.Diagnostics[len(sc.Diagnostics)-1], partialMark)) {
		return nil, fmt.Errorf("%s: no finished-measures mark", path)
	}
	return &sc, nil
}

func currentSettings(o Options) settings {
	return settings{o.N, o.MaxRuns, o.PageLoads, o.Sender, o.Measure, o.Outage, o.Solomon, o.Rivals, o.Rome, o.ClientCPUs, o.Adaptive.String()}
}

func writeSettings(o Options) error {
	data, _ := json.MarshalIndent(currentSettings(o), "", "  ")
	return os.WriteFile(filepath.Join(o.Out, "settings.json"), data, 0o644)
}

// Merge combines the OUT directories of runs split by -paths (one lab per host) into one MATRIX.md in out: every
// matrix-<path>.json in path-class order, then each directory's cost-cell.json and any extra files. The runs must
// share their measurement settings; rows may differ. A path in two directories (an added measure, or rows run on
// another host) is joined cell by cell, and rows line up by name.
func Merge(dirs []string, out string, extraFiles []string) error {
	var first *settings
	byKey := map[string]*fieldlab.Scorecard{}
	joined := map[string]bool{}
	var adaptive []string
	var rows []Contender
	for _, d := range dirs {
		data, err := os.ReadFile(filepath.Join(d, "settings.json"))
		if err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
		var s settings
		if err := json.Unmarshal(data, &s); err != nil {
			return fmt.Errorf("%s/settings.json: %w", d, err)
		}
		// Hosts may add rows (a guard row on the lossy paths only); the measurement settings must match. An adaptive
		// run's n design may differ: how a run is measured does not.
		if s.Adaptive != "" && !slices.Contains(adaptive, s.Adaptive) {
			adaptive = append(adaptive, s.Adaptive)
		}
		s.Solomon, s.Rivals, s.Rome, s.Adaptive = "", nil, "", ""
		if first == nil {
			first = &s
		} else if fmt.Sprint(s) != fmt.Sprint(*first) {
			return fmt.Errorf("%s ran with other settings (%+v) than %s (%+v)", d, s, dirs[0], *first)
		}
		for _, mp := range speed.MatrixPaths() {
			data, err := os.ReadFile(filepath.Join(d, "matrix-"+mp.Key+".json"))
			if errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return err
			}
			var sc fieldlab.Scorecard
			if err := json.Unmarshal(data, &sc); err != nil {
				return fmt.Errorf("%s/matrix-%s.json: %w", d, mp.Key, err)
			}
			for _, c := range sc.Cells {
				for _, r := range c.Rows {
					if !slices.ContainsFunc(rows, func(c Contender) bool { return c.Name == r.Protocol }) {
						rows = append(rows, Contender{Name: r.Protocol, Version: r.Version})
					}
				}
			}
			// A path measured in two directories (an added measure, or rows run on another host) joins cell by
			// cell; the same cell with the same row twice is refused.
			if prev := byKey[mp.Key]; prev != nil {
				joined[mp.Key] = true
				for _, c := range sc.Cells {
					if err := joinCellMode(prev, c, Supersede); err != nil {
						return fmt.Errorf("path %s: %w", mp.Key, err)
					}
				}
				prev.Diagnostics = append(prev.Diagnostics, sc.Diagnostics...)
				if sc.Commit != prev.Commit {
					prev.Diagnostics = append(prev.Diagnostics, "joined from commit "+sc.Commit+" ("+d+")")
				}
				continue
			}
			byKey[mp.Key] = &sc
		}
		if _, err := os.Stat(filepath.Join(d, "cost-cell.json")); err == nil {
			extraFiles = append(extraFiles, filepath.Join(d, "cost-cell.json"))
		}
	}
	if first == nil {
		return fmt.Errorf("no directories to merge")
	}
	// A path joined from several directories (rows run apart: plan's (path, row) jobs, or the rivals' run and the
	// own rows' run) gets the cell checks a single run applies once every row is in: the void rates against the
	// reference row, which no single directory could compare. Nothing measured changes; a cell may gain the
	// not-comparable note.
	for _, mp := range speed.MatrixPaths() {
		if sc := byKey[mp.Key]; sc != nil && joined[mp.Key] {
			for i := range sc.Cells {
				speed.Judge(&sc.Cells[i], mp.Path)
			}
		}
	}
	// Rows in a fixed order, whatever order the directories came in: Rome, Solomon, the rivals as DefaultRivals
	// lists them, then any other row; within a group as first seen.
	rank := func(name string) int {
		switch {
		case strings.HasPrefix(name, "Rome"):
			return 0
		case strings.HasPrefix(name, "Solomon"):
			return 1
		}
		if i := slices.Index(DefaultRivals, name); i >= 0 {
			return 2 + i
		}
		return 2 + len(DefaultRivals)
	}
	slices.SortStableFunc(rows, func(a, b Contender) int { return rank(a.Name) - rank(b.Name) })
	var cards []*fieldlab.Scorecard
	var missing, commits []string
	for _, mp := range speed.MatrixPaths() {
		if sc := byKey[mp.Key]; sc != nil {
			cards = append(cards, sc)
			if !slices.Contains(commits, sc.Commit) {
				commits = append(commits, sc.Commit)
			}
			for _, dg := range sc.Diagnostics {
				if c, ok := strings.CutPrefix(dg, "joined from commit "); ok {
					if c, _, _ = strings.Cut(c, " "); !slices.Contains(commits, c) {
						commits = append(commits, c)
					}
				}
			}
		} else {
			missing = append(missing, mp.Key)
		}
	}
	extra, err := readExtra(extraFiles)
	if err != nil {
		return err
	}
	o := Options{N: first.N, MaxRuns: first.MaxRuns, PageLoads: first.PageLoads, Sender: first.Sender,
		Measure: first.Measure, Outage: first.Outage}
	table := Table(append(cards, extra...), rows, o)
	if len(commits) > 1 {
		table = fmt.Sprintf("**The merged runs measured different commits (%s): not one build's matrix.**\n\n", strings.Join(commits, ", ")) + table
	}
	if len(missing) > 0 {
		table = fmt.Sprintf("**Path classes not measured: %s.**\n\n", strings.Join(missing, ", ")) + table
	}
	if len(adaptive) > 0 {
		table = fmt.Sprintf("**Adaptive n (%s): own rows a copy bar judges stopped by a group-sequential design; the copy-bar verdicts are the design's, listed under \"Sequential decisions\".**\n\n", strings.Join(adaptive, " | ")) + table + SequentialTable(cards)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	// The merged scorecards too, one per path, and the shared settings: a merged OUT reads as one run's (the copy-bar
	// summary, cuven-copybar, takes it).
	for _, mp := range speed.MatrixPaths() {
		if sc := byKey[mp.Key]; sc != nil {
			if err := sc.WriteJSON(filepath.Join(out, "matrix-"+mp.Key+".json")); err != nil {
				return err
			}
		}
	}
	// core/wg's paced cost cell, from the one directory that ran it, for the copy-bar summary (cuven-copybar).
	for _, f := range extraFiles {
		if filepath.Base(f) == "cost-cell.json" && filepath.Dir(f) != filepath.Clean(out) {
			if data, err := os.ReadFile(f); err == nil {
				if err := os.WriteFile(filepath.Join(out, "cost-cell.json"), data, 0o644); err != nil {
					return err
				}
				break
			}
		}
	}
	if data, err := json.MarshalIndent(first, "", "  "); err == nil {
		if err := os.WriteFile(filepath.Join(out, "settings.json"), data, 0o644); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(out, "MATRIX.md"), []byte(table), 0o644)
}

func newScorecard(o Options, missing []string) *fieldlab.Scorecard {
	commit, _ := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	sc := &fieldlab.Scorecard{Label: fieldlab.Label, Commit: strings.TrimSpace(string(commit)), When: time.Now(),
		Machine: fieldlab.ThisMachine(), Method: Method}
	if o.N < fieldlab.MinRuns {
		sc.Diagnostics = append(sc.Diagnostics, fmt.Sprintf("n=%d < %d: smoke run, not for publication", o.N, fieldlab.MinRuns))
	}
	for _, m := range missing {
		sc.Diagnostics = append(sc.Diagnostics, "rival not run: "+m)
	}
	return sc
}

// Method is the matrix's method statement, before the speed cells' own (each scorecard carries both).
const Method = "Competitive matrix (core/internal/fieldlab/matrix). Every contender runs on the same bridge (two network " +
	"namespaces joined by TUNs, userspace netem on every packet, so TCP and UDP rows cross the same loss, delay, rate, " +
	"policer, queue and UDP block), one fresh bridge, origin and session per run, rows paired by run index and seed. " +
	"Solomon rows are the app's engine (mobile.Engine) against cuven-wg-relay from this checkout, one row per app mode; " +
	"Cuven Rome rows (-rome) are the same engine on a Rome session (StartRome) fed from a kernel TUN device, against the same relay with -rome-users; " +
	"rivals are tlab's configurations as their documentation recommends, built from the source pins in versions.txt. " +
	"Goodput: one bulk transfer per run, the window after a warm-up of max(5 s, 20 RTT). Connect: client launch to the " +
	"first inner response byte with no session state (cold), and a new inner connection on a running tunnel (warm). " +
	"Reconnect: a running tunnel, then every packet dropped both ways for the outage, then the time from the path's " +
	"return to the first response byte of a new inner connection (a new attempt every 100 ms, each with max(1 s, 4 RTT) to answer; the earliest answer counts). Page load: " +
	"per run, a warm-up page and then K different 50-host pages (1–200 KB objects, each host its own connection); the " +
	"run's median and 95th percentile are the p50 and p95 figures. CPU per GB: user+system CPU of the row's processes " +
	"in each namespace (the harness's origin and driver excluded, the bridge never counted), read at the job's start, " +
	"the end of its warm-up and its end and interpolated to the download window, per GB of goodput. Memory: the sum of those processes' peak RSS (VmHWM) after " +
	"the download. Intervals are Student-t 95 % over runs; a lead or loss is the paired verdict against the reference " +
	"row (标准, or the row marked ref) with at least 10 pairs, a paired interval excluding zero and ≥ 5 % effect, in both the clean-only and the " +
	"all-runs analyses. A row that fails on a path (UDP blocked for a UDP-only protocol) is kept at the penalty value " +
	"and flagged, never dropped. Nothing here is a claim until a full run at n ≥ 10 says so."

// stamp fills each row's Harness and Binary hashes (as speedrows' tables do) and appends the executed rival hashes.
func stamp(sc *fieldlab.Scorecard, rows []speed.Protocol) {
	self, _ := os.Executable()
	h := hashFile(self)
	bins := map[string]string{}
	for _, p := range rows {
		if r, ok := p.(interface{ Binary() string }); ok { // speedrows.Rival, romelab.Rome
			bins[p.Name()] = r.Binary()
		}
	}
	for i := range sc.Cells {
		for j := range sc.Cells[i].Rows {
			row := &sc.Cells[i].Rows[j]
			row.Harness = h
			if b, ok := bins[row.Protocol]; ok {
				row.Binary = b
			} else {
				row.Binary = h
			}
		}
		if k := strings.Index(sc.Cells[i].Note, speed.NotComparable); k >= 0 {
			sc.Diagnostics = append(sc.Diagnostics, sc.Cells[i].Name+": "+sc.Cells[i].Note[k:])
		}
	}
	sc.Method += " Executed rival binaries (SHA-256): " + strings.Join(configs.HashLines(configs.ExecutedHashes()), "; ") + "."
}

func write(dir, name string, sc *fieldlab.Scorecard) error {
	if err := os.WriteFile(filepath.Join(dir, name+".md"), []byte(sc.Markdown()), 0o644); err != nil {
		return err
	}
	return sc.WriteJSON(filepath.Join(dir, name+".json"))
}
