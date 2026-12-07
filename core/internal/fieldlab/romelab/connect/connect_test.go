//go:build fieldlab && advlab && linux

package connect

import (
	"bufio"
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

func TestMain(m *testing.M) {
	RunProbeRole()
	speed.RunRole()
	os.Exit(m.Run())
}

// rowNames are package B's connect rows, in table order.
// The Rome rows are the lab client's default, -pipeline (flow requests follow the session request, ROME-v1 §5.4); the
// -wait rows are the same with -pipeline=false (the client listens once the session is answered).
var rowNames = []string{"rome-bbr", "rome-bbr-0rtt", "rome-bbr-t", "rome-bbr-wait", "rome-bbr-0rtt-wait", "rome-bbr-t-wait",
	"hysteria2-bbr", "hysteria2-bbr-fastopen"}

// attach is one "attach" line of the lab client's events.jsonl.
type attach struct {
	Event   string `json:"event"`
	Carrier string `json:"carrier"`
	Ticket  bool   `json:"ticket"`
	Early   bool   `json:"early"`
	Used    bool   `json:"used_0rtt"`
	Resumed bool   `json:"resumed"`
	Ms      int64  `json:"ms"`
}

// attaches reads a run's attach events in order, and counts the attach_failed lines.
func attaches(path string) (out []attach, failed int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var a attach
		if json.Unmarshal(sc.Bytes(), &a) != nil {
			continue
		}
		switch a.Event {
		case "attach":
			out = append(out, a)
		case "attach_failed":
			failed++
		}
	}
	return out, failed
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// TestConnect runs the stock connect cells over package B's rows and writes ROMELAB_OUT (Markdown, .json beside).
func TestConnect(t *testing.T) {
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
	var files []romelab.Files // of the cell that is running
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
			r.Started = func(f romelab.Files) { mu.Lock(); files = append(files, f); mu.Unlock() }
			p = r
		}
		protocols = append(protocols, p)
	}
	set := romelab.SettingsFromEnv()[0]
	rec := romelab.NewRecorder(bin, "")
	if err := rec.Note(romelab.Header(bin, protocols, set)); err != nil {
		t.Fatal(err)
	}
	paths := romelab.KeepPaths(speed.ConnectPaths())
	type key = [2]string
	cold, launch, wire, warm := map[key]romelab.Cell{}, map[key]romelab.Cell{}, map[key]romelab.Cell{}, map[key]romelab.Cell{}
	var zero, attachMs strings.Builder
	zero.WriteString("0-RTT check, per run, from the lab client's events.jsonl: the restarted client's attach (the one the cold connect measures)\n\n" +
		"| Row | Path | runs with a restart attach | sent the ticket in early data (`early`) | `used_0rtt: true` | failed attaches | restart attach, p50 ms (× RTT) | first attach (no state), p50 ms (× RTT) |\n|---|---|---|---|---|---|---|---|\n")
	for _, path := range paths {
		rtt := (path.Up.Delay + path.Down.Delay).Seconds() * 1000
		for _, p := range protocols {
			mu.Lock()
			files = nil
			mu.Unlock()
			r := romelab.ConnectCells(path, p, set)
			k := key{p.Name(), path.Name}
			cold[k], launch[k], wire[k], warm[k] = r.Cold, r.Launch, r.Wire, r.Warm
			t.Logf("connect %s / %s: cold %s launch %s wire %s warm %s %v", p.Name(), path.Name, r.Cold.Summary.Fmt(1000, 0),
				r.Launch.Summary.Fmt(1000, 0), r.Wire.Summary.Fmt(1000, 0), r.Warm.Summary.Fmt(1000, 0), r.Cold.Errs)
			if _, ok := p.(romelab.Rome); !ok {
				continue
			}
			mu.Lock()
			runs := slices.Clone(files)
			mu.Unlock()
			restarts, early, used, failed := 0, 0, 0, 0
			var firstMs, restartMs []float64
			var detail []string
			for i, f := range runs {
				as, bad := attaches(f.Events)
				failed += bad
				if len(as) > 0 {
					firstMs = append(firstMs, float64(as[0].Ms))
				}
				if len(as) < 2 {
					detail = append(detail, fmt.Sprintf("run %d: %d attach events", i, len(as)))
					continue
				}
				a := as[1]
				restarts++
				restartMs = append(restartMs, float64(a.Ms))
				if a.Early {
					early++
				}
				if a.Used {
					used++
				}
				detail = append(detail, fmt.Sprintf("run %d: ticket=%v early=%v used_0rtt=%v %d ms", i, a.Ticket, a.Early, a.Used, a.Ms))
			}
			t.Logf("0-RTT %s / %s: %d sessions, %d restart attaches, early %d, used_0rtt %d, failed attaches %d: %s",
				p.Name(), path.Name, len(runs), restarts, early, used, failed, strings.Join(detail, "; "))
			fmt.Fprintf(&zero, "| %s | %s | %d of %d | %d | %d | %d | %.0f (%.2f) | %.0f (%.2f) |\n", p.Name(), path.Name, restarts, len(runs),
				early, used, failed, median(restartMs), median(restartMs)/rtt, median(firstMs), median(firstMs)/rtt)
		}
	}
	_ = attachMs
	add := func(title, text string, cells map[key]romelab.Cell) {
		if err := rec.Add(title, romelab.Table(text, protocols, paths, cells, 1000, "ms", 0), set, 2000, cells); err != nil {
			t.Fatal(err)
		}
	}
	add("Connect, cold", "Connect, cold: client launch to the first inner response byte", cold)
	add("Connect, cold, launch part", "Connect, cold, launch part: client launch to ready (the port listens; 50 ms poll)", launch)
	add("Connect, cold, on the wire", "Connect, cold, on the wire: the client's first packet to the first inner response byte", wire)
	add("Connect, warm", "Connect, warm: a new inner connection on the running tunnel", warm)

	// The same medians as multiples of the path's round trip time.
	var m strings.Builder
	m.WriteString("Medians as multiples of the path's round trip time (p50 / RTT)\n\n| Protocol | Path | RTT ms | cold | launch part | cold on the wire | warm |\n|---|---|---|---|---|---|---|\n")
	for _, p := range protocols {
		for _, path := range paths {
			rtt := (path.Up.Delay + path.Down.Delay).Seconds()
			k := key{p.Name(), path.Name}
			x := func(c romelab.Cell) string {
				if c.Summary.N == 0 {
					return "—"
				}
				return fmt.Sprintf("%.2f", c.Summary.P50/rtt)
			}
			fmt.Fprintf(&m, "| %s | %s | %.0f | %s | %s | %s | %s |\n", p.Name(), path.Name, rtt*1000, x(cold[k]), x(launch[k]), x(wire[k]), x(warm[k]))
		}
	}
	if err := rec.Note(m.String()); err != nil {
		t.Fatal(err)
	}
	if err := rec.Note(zero.String()); err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + rec.Text())
	_ = time.Second
}
