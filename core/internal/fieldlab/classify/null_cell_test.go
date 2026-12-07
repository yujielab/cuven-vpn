//go:build advlab && sim && fieldlabcw

package classify

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The null cell calibrates the controls (R2). Two identical Solomon arms are captured alternately, in an order
// shuffled per round, so what the classifier reads between them is this harness's null for an interleaved
// comparison. It runs in two steps, because a closed wg.Tunnel is never collected (about 200–330 KB of heap per
// capture, reported to the lead) and a long run would drift with its own heap:
//   - TestNullCapture captures one block of rounds in a fresh process and writes its traces and per-capture series
//     (live heap after a GC, trace duration) to CUVEN_FIELDLAB_DIR; a driver runs it once per block;
//   - TestNullAnalyse reads every block and reports the rows: the interleaved null (arm A against arm B), the
//     interleaved split (A's even rounds against its odd rounds), and the drift control (A's first half against its
//     second half, what the halves controls measured), with the series' correlation with the capture index.
//
// CUVEN_FIELDLAB=1 runs them; CUVEN_FIELDLAB_BLOCK is the block number and CUVEN_FIELDLAB_ROUNDS its rounds (default
// 10); CUVEN_FIELDLAB_CARRIER=tcp for the TCP carrier; CUVEN_FIELDLAB_OUT receives the rows as JSON.

// nullCapture is one capture's place in the run and the process's state before it.
type nullCapture struct {
	Arm      string
	Block    int
	Round    int
	Heap     uint64 // live heap after a GC before the capture, bytes
	Duration time.Duration
}

func nullCarrier() (wg.Carrier, string, string) {
	if os.Getenv("CUVEN_FIELDLAB_CARRIER") == "tcp" {
		return wg.CarrierTCP, "TCP", "solomon-tcp-off"
	}
	return wg.CarrierHTTPS3, "HTTPS/3", "solomon-h3-off"
}

func TestNullCapture(t *testing.T) {
	dir := os.Getenv("CUVEN_FIELDLAB_DIR")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" {
		t.Skip("CUVEN_FIELDLAB=1 and CUVEN_FIELDLAB_DIR run the real stack")
	}
	block, rounds := 0, 10
	fmt.Sscan(os.Getenv("CUVEN_FIELDLAB_BLOCK"), &block)
	if v := os.Getenv("CUVEN_FIELDLAB_ROUNDS"); v != "" {
		fmt.Sscan(v, &rounds)
	}
	carrier, _, prefix := nullCarrier()
	rng := rand.New(rand.NewPCG(CellSeed, uint64(block)))
	var series []nullCapture
	for i := range rounds {
		order := []string{"a", "b"}
		rng.Shuffle(len(order), func(x, y int) { order[x], order[y] = order[y], order[x] })
		for _, a := range order {
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			label := prefix + "-" + a
			round := block*rounds + i
			name := fmt.Sprintf("%s/%04d", label, round)
			tr, _, err := solomonCapture(name, label, carrier, cover.Off, cellDelay, false)
			if err != nil {
				t.Fatal(err)
			}
			f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s-%04d.jsonl", label, round)))
			if err != nil {
				t.Fatal(err)
			}
			if err := trace.Write(f, tr); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			series = append(series, nullCapture{Arm: a, Block: block, Round: round, Heap: ms.HeapAlloc, Duration: tr.Duration()})
		}
	}
	data, _ := json.Marshal(series)
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("series-%04d.json", block)), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestNullAnalyse(t *testing.T) {
	dir := os.Getenv("CUVEN_FIELDLAB_DIR")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" {
		t.Skip("CUVEN_FIELDLAB=1 and CUVEN_FIELDLAB_DIR analyse a captured run")
	}
	_, carrierName, prefix := nullCarrier()
	arms := map[string][]*trace.Trace{}
	names, _ := filepath.Glob(filepath.Join(dir, prefix+"-*.jsonl"))
	slices.Sort(names) // by arm, then round
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		tr, err := trace.Read(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		arm := strings.TrimPrefix(tr.Meta.Label, prefix+"-")
		arms[arm] = append(arms[arm], tr)
	}
	var series []nullCapture
	files, _ := filepath.Glob(filepath.Join(dir, "series-*.json"))
	slices.Sort(files)
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		var block []nullCapture
		if err := json.Unmarshal(data, &block); err != nil {
			t.Fatal(err)
		}
		series = append(series, block...)
	}
	if len(arms["a"]) < 4*Folds || len(arms["b"]) < 4*Folds {
		t.Fatalf("%d and %d traces: too few for the split controls", len(arms["a"]), len(arms["b"]))
	}
	idx, heap, dur := make([]float64, len(series)), make([]float64, len(series)), make([]float64, len(series))
	for k, c := range series {
		idx[k], heap[k], dur[k] = float64(k), float64(c.Heap), c.Duration.Seconds()
	}
	drift := fmt.Sprintf("%d blocks of %d captures, a fresh process each; heap before a capture %.1f–%.1f MB, r(index, heap) %.2f; "+
		"r(index, duration) %.2f", len(files), len(series)/max(1, len(files)), slices.Min(heap)/1e6, slices.Max(heap)/1e6,
		pearson(idx, heap), pearson(idx, dur))
	t.Log(drift)
	method := methodNote(carrierName, "(no browser in this cell)") + "; " + drift
	var even, odd []*trace.Trace
	for k, tr := range arms["a"] {
		if k%2 == 0 {
			even = append(even, tr)
		} else {
			odd = append(odd, tr)
		}
	}
	half := len(arms["a"]) / 2
	var rows []Row
	for _, c := range []struct {
		pos, neg []*trace.Trace
		notes    string
	}{
		{arms["a"], arms["b"], "interleaved null: two identical arms, shuffled per round"},
		{relabel(even, prefix+"-a-even"), relabel(odd, prefix+"-a-odd"), "interleaved split: one arm's even rounds against its odd rounds"},
		{relabel(arms["a"][:half], prefix+"-a-first"), relabel(arms["a"][half:], prefix+"-a-second"), "drift: one arm's first half against its second half"},
	} {
		got, err := Cells(c.pos, c.neg, method, c.notes)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, got...)
	}
	for _, r := range rows {
		t.Log(r)
	}
	if path := os.Getenv("CUVEN_FIELDLAB_OUT"); path != "" {
		data, _ := json.MarshalIndent(rows, "", "  ")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// pearson is the correlation of x and y.
func pearson(x, y []float64) float64 {
	var mx, my float64
	for i := range x {
		mx += x[i]
		my += y[i]
	}
	mx /= float64(len(x))
	my /= float64(len(y))
	var sxy, sxx, syy float64
	for i := range x {
		sxy += (x[i] - mx) * (y[i] - my)
		sxx += (x[i] - mx) * (x[i] - mx)
		syy += (y[i] - my) * (y[i] - my)
	}
	return sxy / math.Sqrt(sxx*syy)
}
