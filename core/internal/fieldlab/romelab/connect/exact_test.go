//go:build fieldlab && advlab && linux

package connect

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/romelab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// ExactRun is one run of the exact connect cell, times in milliseconds.
type ExactRun struct {
	Row, Path string
	Run       int
	Seed      uint64
	// Cold: client launch to the first response byte, the probe waiting at the port. Ready: launch to the port
	// accepting. Wire: the client's first packet on the bridge to the first response byte. Warm: a second probe on
	// the running tunnel, port accepted to first response byte.
	ColdMs, ReadyMs, WireMs, WarmMs float64
	// Attach is the restarted Rome client's attach event (the lab client's own clock: dial to session answer).
	Ticket, Early, Used0RTT bool
	AttachMs                int64
	Err                     string `json:",omitempty"`
	Void                    string `json:",omitempty"`
}

var exactSeq int

func exactRun(path speed.Path, p speed.Protocol, set romelab.Settings, run int, lastFiles func() *romelab.Files) (out ExactRun) {
	out = ExactRun{Row: p.Name(), Path: path.Name, Run: run, Seed: uint64(2000 + run)}
	fail := func(err error) ExactRun { out.Err = err.Error(); return out }
	exactSeq++
	b, err := speed.StartBridge(fmt.Sprintf("x%d", exactSeq%10000), path, out.Seed)
	if err != nil {
		return fail(err)
	}
	defer b.Close()
	stop, err := speed.StartOrigin(b, set.Sender)
	if err != nil {
		return fail(err)
	}
	defer stop()
	s, err := p.Start(b)
	if err != nil {
		return fail(err)
	}
	defer s.Stop()
	if err := speed.CheckVia(b, s); err != nil {
		return fail(err)
	}
	before := b.Health()
	var wait func() (ProbeResult, error)
	var launch time.Time
	var perr error
	if _, err := s.RestartClient(func() {
		b.ArmFirstUp()
		wait, perr = startProbe(b, s)
		launch = time.Now()
	}); err != nil {
		return fail(fmt.Errorf("restart client: %w", err))
	}
	if perr != nil {
		return fail(perr)
	}
	r, err := wait()
	if err != nil {
		return fail(err)
	}
	first := time.Unix(0, r.First)
	out.ColdMs = first.Sub(launch).Seconds() * 1000
	out.ReadyMs = time.Unix(0, r.Ready).Sub(launch).Seconds() * 1000
	if up := b.FirstUp(); !up.IsZero() {
		out.WireMs = first.Sub(up).Seconds() * 1000
	}
	// Warm: the tunnel is up and has carried one connection.
	wait, err = startProbe(b, s)
	if err != nil {
		return fail(err)
	}
	w, err := wait()
	if err != nil {
		return fail(fmt.Errorf("warm: %w", err))
	}
	out.WarmMs = float64(w.First-w.Ready) / 1e6
	out.Void = b.Health().Since(before).Void()
	if f := lastFiles(); f != nil {
		if as, _ := attaches(f.Events); len(as) >= 2 {
			a := as[1]
			out.Ticket, out.Early, out.Used0RTT, out.AttachMs = a.Ticket, a.Early, a.Used, a.Ms
		}
	}
	return out
}

// TestConnectExact measures the cold connect with an application that is already waiting at the client's port, so
// no poll interval is in the figure, and keeps every run's values (ROMELAB_OUT.json).
func TestConnectExact(t *testing.T) {
	bin := os.Getenv("FIELDLAB_BIN")
	if os.Getenv("CUVEN_FIELDLAB") != "1" || bin == "" || os.Geteuid() != 0 {
		t.Skip("set CUVEN_FIELDLAB=1 and FIELDLAB_BIN and run as root")
	}
	keep := os.Getenv("FIELDLAB_KEEP")
	if keep == "" {
		var err error
		if keep, err = os.MkdirTemp("", "romelab-connect-"); err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(keep)
	}
	names := rowNames
	if v := os.Getenv("ROMELAB_ROWS"); v != "" {
		names = strings.Split(v, ",")
	}
	stock := romelab.Rows(bin, keep)
	var mu sync.Mutex
	var last *romelab.Files
	var protocols []speed.Protocol
	for _, n := range names {
		var p speed.Protocol
		if n == "hysteria2-bbr-fastopen" {
			p = HyFastOpen{Bin: bin, LogDir: keep}
		} else if s, ok := stock[n]; ok {
			p = s
		} else if base, ok := stock[strings.TrimSuffix(n, "-wait")].(romelab.Rome); ok {
			// The lab client as it was before -pipeline: it listens only once the session is answered.
			base.Label, base.ClientArgs = n, append(slices.Clone(base.ClientArgs), "-pipeline=false")
			p = base
		} else {
			t.Fatalf("unknown row %q", n)
		}
		if r, ok := p.(romelab.Rome); ok {
			r.Started = func(f romelab.Files) { mu.Lock(); last = &f; mu.Unlock() }
			p = r
		}
		protocols = append(protocols, p)
	}
	set := romelab.SettingsFromEnv()[0]
	paths := romelab.KeepPaths(speed.ConnectPaths())
	var runs []ExactRun
	type key = [2]string
	cold, ready, wire, warm := map[key]romelab.Cell{}, map[key]romelab.Cell{}, map[key]romelab.Cell{}, map[key]romelab.Cell{}
	var text strings.Builder
	text.WriteString(romelab.Header(bin, protocols, set))
	var mult, zero strings.Builder
	mult.WriteString("Medians as multiples of the path's round trip time (p50 / RTT), exact cell\n\n| Protocol | Path | RTT ms | cold | launch to port open | cold on the wire | warm | Rome: restart attach p50 ms (× RTT) |\n|---|---|---|---|---|---|---|---|\n")
	zero.WriteString("0-RTT check per run: the restarted client's attach event in events.jsonl\n\n| Row | Path | runs | ticket offered | sent in early data | `used_0rtt: true` |\n|---|---|---|---|---|---|\n")
	write := func() {
		file := os.Getenv("ROMELAB_OUT")
		if file == "" {
			return
		}
		data, _ := json.MarshalIndent(map[string]any{"commit": romelab.Commit(), "binaries": romelab.Hashes(bin), "settings": set, "seeds": "2000 + run", "runs": runs}, "", "  ")
		_ = os.WriteFile(file+".json", append(data, '\n'), 0o644)
	}
	for _, path := range paths {
		rtt := (path.Up.Delay + path.Down.Delay).Seconds() * 1000
		for _, p := range protocols {
			k := key{p.Name(), path.Name}
			var c, rd, wi, wa, at []float64
			failed, void, ticket, early, used, n := 0, 0, 0, 0, 0, 0
			cell := romelab.Cell{Protocol: p.Name(), Path: path.Name}
			for run := range set.Runs {
				mu.Lock()
				last = nil
				mu.Unlock()
				r := exactRun(path, p, set, run, func() *romelab.Files { mu.Lock(); defer mu.Unlock(); return last })
				runs = append(runs, r)
				write()
				n++
				if r.Ticket {
					ticket++
				}
				if r.Early {
					early++
				}
				if r.Used0RTT {
					used++
				}
				switch {
				case r.Err != "":
					failed++
					if !slices.Contains(cell.Errs, r.Err) {
						cell.Errs = append(cell.Errs, r.Err)
					}
				case r.Void != "":
					failed++
					void++
					if !slices.Contains(cell.Errs, "void: "+r.Void) {
						cell.Errs = append(cell.Errs, "void: "+r.Void)
					}
				default:
					c, rd, wi, wa = append(c, r.ColdMs/1000), append(rd, r.ReadyMs/1000), append(wi, r.WireMs/1000), append(wa, r.WarmMs/1000)
					if r.AttachMs > 0 {
						at = append(at, float64(r.AttachMs))
					}
				}
			}
			cell.Void = void
			mk := func(v []float64) romelab.Cell {
				x := cell
				x.Summary = romelab.Summarize(v, failed, "s", false)
				return x
			}
			cold[k], ready[k], wire[k], warm[k] = mk(c), mk(rd), mk(wi), mk(wa)
			t.Logf("exact %s / %s: cold %s ready %s wire %s warm %s %v", p.Name(), path.Name, cold[k].Summary.Fmt(1000, 0),
				ready[k].Summary.Fmt(1000, 0), wire[k].Summary.Fmt(1000, 0), warm[k].Summary.Fmt(1000, 0), cell.Errs)
			x := func(v []float64) string {
				if len(v) == 0 {
					return "—"
				}
				return fmt.Sprintf("%.2f", median(v)*1000/rtt)
			}
			attach := "—"
			if _, ok := p.(romelab.Rome); ok {
				attach = fmt.Sprintf("%.0f (%.2f)", median(at), median(at)/rtt)
				fmt.Fprintf(&zero, "| %s | %s | %d | %d | %d | %d |\n", p.Name(), path.Name, n, ticket, early, used)
			}
			fmt.Fprintf(&mult, "| %s | %s | %.0f | %s | %s | %s | %s | %s |\n", p.Name(), path.Name, rtt, x(c), x(rd), x(wi), x(wa), attach)
		}
	}
	tbl := func(title string, cells map[key]romelab.Cell) {
		text.WriteString(romelab.Table(title, protocols, paths, cells, 1000, "ms", 0) + "\n")
	}
	tbl("Connect, cold (exact): client launch to the first inner response byte, the application waiting at the port", cold)
	tbl("Connect, cold, launch part (exact): client launch to the SOCKS5 port accepting", ready)
	tbl("Connect, cold, on the wire (exact): the client's first packet to the first inner response byte", wire)
	tbl("Connect, warm (exact): a new inner connection on the running tunnel", warm)
	text.WriteString(mult.String() + "\n" + zero.String() + "\n")
	if file := os.Getenv("ROMELAB_OUT"); file != "" {
		if err := os.WriteFile(file, []byte(text.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write()
	t.Log("\n" + text.String())
}
