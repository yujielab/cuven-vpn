//go:build advlab && sim

package classify

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestOpeningCoalescingCell is DESIGN18 §2.2's first cell, for agile's 握手合并 decision: Solomon's HTTPS/3 opening,
// uncoalesced (real captures) and coalesced (modelled from them, I2b is not wired), each against Chromium's HTTP/3
// page load, and against each other, over the same emulated path (20 ms each way). CUVEN_FIELDLAB=1 runs it;
// CUVEN_FIELDLAB_N sets the traces per class (default 200); CUVEN_FIELDLAB_OUT receives the rows as JSON.
func TestOpeningCoalescingCell(t *testing.T) {
	if os.Getenv("CUVEN_FIELDLAB") == "" {
		t.Skip("CUVEN_FIELDLAB=1 runs Chromium and the real stack")
	}
	n := 200
	if v := os.Getenv("CUVEN_FIELDLAB_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	const delay = 20 * time.Millisecond
	cert, err := testCert()
	if err != nil {
		t.Fatal(err)
	}
	var browser []*trace.Trace
	for i := range n {
		tr, out, err := browserTrace(fmt.Sprintf("chromium-h3/%04d", i), cert, delay)
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		browser = append(browser, tr)
	}
	var rows []Row
	// Controls: Chromium's halves must read non-separable (the classifier is not inventing differences); a stock
	// quic-go HTTP/3 client on the same page and path must read separable (the classifier can see a QUIC stack).
	half := len(browser) / 2
	control, err := Cells(browser[:half], relabel(browser[half:], "chromium-h3-b"), "negative control: Chromium against Chromium")
	if err != nil {
		t.Fatal(err)
	}
	rows = append(rows, control...)
	var stock []*trace.Trace
	for i := range n {
		tr, err := quicGoTrace(fmt.Sprintf("quicgo-h3/%04d", i), cert, delay)
		if err != nil {
			t.Fatal(err)
		}
		stock = append(stock, tr)
	}
	control, err = Cells(stock, browser, "positive control: stock quic-go HTTP/3 client against Chromium")
	if err != nil {
		t.Fatal(err)
	}
	rows = append(rows, control...)
	for _, level := range []struct {
		name  string
		level cover.Level
	}{{"off", cover.Off}, {"strong", cover.Strong}} {
		label := "solomon-h3-" + level.name
		var plain, coalesced []*trace.Trace
		for i := range n {
			tr, at, err := solomonCapture(fmt.Sprintf("%s/%04d", label, i), label, wg.CarrierHTTPS3, level.level, delay, false)
			if err != nil {
				t.Fatal(err)
			}
			if at < 0 {
				t.Fatalf("%s/%d: no initiation reached the server", label, i)
			}
			cw, err := Coalesce(tr, at-delay, 2*delay, 5*time.Millisecond, label+"-cw")
			if err != nil {
				t.Fatal(err)
			}
			plain, coalesced = append(plain, tr), append(coalesced, cw)
		}
		for _, pair := range []struct {
			pos, neg []*trace.Trace
			notes    string
		}{
			{plain, browser, "real captures"},
			{coalesced, browser, "coalesced modelled from real captures (I2b not wired)"},
			{coalesced, plain, "coalesced modelled from real captures (I2b not wired)"},
		} {
			got, err := Cells(pair.pos, pair.neg, pair.notes+"; 20 ms each way; cover "+level.name)
			if err != nil {
				t.Fatal(err)
			}
			rows = append(rows, got...)
		}
	}
	for _, r := range rows {
		t.Log(r)
	}
	if path := os.Getenv("CUVEN_FIELDLAB_OUT"); path != "" {
		data, _ := json.MarshalIndent(struct {
			Label string
			Rows  []Row
		}{Label, rows}, "", "  ")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// relabel copies traces under another label (the control's second half).
func relabel(ts []*trace.Trace, label string) []*trace.Trace {
	out := make([]*trace.Trace, len(ts))
	for i, t := range ts {
		c := *t
		c.Meta.Label = label
		out[i] = &c
	}
	return out
}
