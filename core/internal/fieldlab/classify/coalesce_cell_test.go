//go:build advlab && sim && fieldlabcw

package classify

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// cellDelay is the emulated path, each way: 60 ms round trips, apart from the burst features' 20 ms gap so the
// path's own timing does not sit on that threshold.
const cellDelay = 30 * time.Millisecond

// TestCoalescingCell is the 握手合并 pair from REAL captures (wg.EnableCoalescing is agile's REL-1a; the fieldlabcw
// tag builds this until it is on dev). Per carrier (HTTPS/3 against Chromium over HTTP/3, TCP against Chromium over
// HTTP/2), with each round capturing every arm once in turn so drift cannot follow the label:
//   - the baseline, Chromium; on HTTP/3 also a stock quic-go client (positive control);
//   - Solomon with coalescing off and on, at cover off and strong, each after a warm-up connection to the same relay
//     (the client coalesces only with relays it saw grant cw; the warm-up is a full handshake, cw memory only).
//
// Controls: Chromium's halves and one Solomon arm's halves must read non-separable; quic-go must read separable.
// 高安全 equals 标准 on the carrier (its differences are DNS and filtering), so these are the 高安全 openings.
// CUVEN_FIELDLAB=1 runs it; CUVEN_FIELDLAB_N rounds (default 200); CUVEN_FIELDLAB_CARRIER=h3 or tcp for one carrier;
// CUVEN_FIELDLAB_OUT receives the rows as JSON.
func TestCoalescingCell(t *testing.T) {
	if os.Getenv("CUVEN_FIELDLAB") == "" {
		t.Skip("CUVEN_FIELDLAB=1 runs Chromium and the real stack")
	}
	n := 200
	if v := os.Getenv("CUVEN_FIELDLAB_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	cert, err := testCert()
	if err != nil {
		t.Fatal(err)
	}
	carriers := []wg.Carrier{wg.CarrierHTTPS3, wg.CarrierTCP}
	switch os.Getenv("CUVEN_FIELDLAB_CARRIER") {
	case "h3":
		carriers = carriers[:1]
	case "tcp":
		carriers = carriers[1:]
	}
	defer wg.EnableCoalescing(false)
	var rows []Row
	for _, carrier := range carriers {
		got, err := coalescingRows(t, carrier, cert, n)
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

// arm is one class of a cell.
type arm struct {
	label    string
	level    cover.Level
	coalesce bool
	traces   []*trace.Trace
	at       []time.Duration
}

func coalescingRows(t *testing.T, carrier wg.Carrier, tlsCert tls.Certificate, n int) ([]Row, error) {
	tcp := carrier == wg.CarrierTCP
	prefix, carrierName, baseLabel := "solomon-h3-", "HTTPS/3", "chromium-h3"
	if tcp {
		prefix, carrierName, baseLabel = "solomon-tcp-", "TCP", "chromium-h2"
	}
	arms := []*arm{
		{label: prefix + "off", level: cover.Off},
		{label: prefix + "off-cw", level: cover.Off, coalesce: true},
		{label: prefix + "strong", level: cover.Strong},
		{label: prefix + "strong-cw", level: cover.Strong, coalesce: true},
	}
	var browser, stock []*trace.Trace
	version := ""
	for i := range n {
		tr, v, err := browserTrace(fmt.Sprintf("%s/%04d", baseLabel, i), tcp, tlsCert, cellDelay)
		if err != nil {
			return nil, fmt.Errorf("%v: %s", err, v)
		}
		browser, version = append(browser, tr), v
		if !tcp {
			tr, err := quicGoTrace(fmt.Sprintf("quicgo-h3/%04d", i), tlsCert, cellDelay)
			if err != nil {
				return nil, err
			}
			stock = append(stock, tr)
		}
		for _, a := range arms {
			wg.EnableCoalescing(a.coalesce)
			tr, at, err := solomonCapture(fmt.Sprintf("%s/%04d", a.label, i), a.label, carrier, a.level, cellDelay, true)
			if err != nil {
				return nil, err
			}
			a.traces, a.at = append(a.traces, tr), append(a.at, at)
		}
	}
	median := func(d []time.Duration) time.Duration { d = slices.Clone(d); slices.Sort(d); return d[len(d)/2] }
	for _, pair := range [][2]*arm{{arms[0], arms[1]}, {arms[2], arms[3]}} {
		plainAt, cwAt := median(pair[0].at), median(pair[1].at)
		t.Logf("%s %s: median initiation at the server %v uncoalesced, %v coalesced", carrierName, pair[0].label, plainAt, cwAt)
		if plainAt-cwAt < cellDelay {
			return nil, fmt.Errorf("%s: the coalesced arm did not coalesce (%v vs %v)", pair[1].label, cwAt, plainAt)
		}
	}
	method := methodNote(carrierName, version)
	var rows []Row
	add := func(pos, neg []*trace.Trace, notes string) error {
		got, err := Cells(pos, neg, method, notes)
		rows = append(rows, got...)
		return err
	}
	half := n / 2
	if err := add(browser[:half], relabel(browser[half:], baseLabel+"-b"), "negative control: the baseline's halves"); err != nil {
		return nil, err
	}
	if err := add(arms[0].traces[:half], relabel(arms[0].traces[half:], arms[0].label+"-b"), "negative control: one Solomon arm's halves"); err != nil {
		return nil, err
	}
	if !tcp {
		if err := add(stock, browser, "positive control: a stock quic-go HTTP/3 client"); err != nil {
			return nil, err
		}
	}
	for _, a := range arms {
		if err := add(a.traces, browser, fmt.Sprintf("median initiation at the server %v", median(a.at).Round(time.Millisecond))); err != nil {
			return nil, err
		}
	}
	for _, pair := range [][2]*arm{{arms[1], arms[0]}, {arms[3], arms[2]}} {
		if err := add(pair[0].traces, pair[1].traces, "coalesced against uncoalesced"); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// methodNote is how every trace of a cell was made.
func methodNote(carrier, chromium string) string {
	// The commit and its parents (a local merge of two pushed branches names both), and whether the tree is dirty.
	commit, _ := exec.Command("git", "log", "-1", "--format=%h (parents %p)").Output()
	if dirty, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(dirty) > 0 {
		commit = append(commit, " + uncommitted changes"...)
	}
	return fmt.Sprintf("Solomon %s with agile's REL-1a (wg.EnableCoalescing); 40 KB inner TCP (the Sim's Reno, MSS 1200) after a 300 B request, "+
		"and a 40 KB page for the browser; QUIC persona off (as shipped); every client closed in its trace; loopback relay "+
		"in the test process, %v each way, ordered queues, recorded on arrival (mid-path vantage); baseline servers quic-go/net-http "+
		"with a certificate shaped like the Sim relay's; captures interleaved by round; %d×%d-fold CV, best of 2 models per repeat "+
		"(optimistic); Chromium %s; commit %s; %s/%s, %d CPUs",
		carrier, cellDelay, Repeats, Folds, chromium, strings.TrimSpace(string(commit)), runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
}

// relabel copies traces under another label (a control's second half).
func relabel(ts []*trace.Trace, label string) []*trace.Trace {
	out := make([]*trace.Trace, len(ts))
	for i, t := range ts {
		c := *t
		c.Meta.Label = label
		out[i] = &c
	}
	return out
}
