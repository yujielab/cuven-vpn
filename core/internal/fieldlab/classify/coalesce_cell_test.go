//go:build advlab && sim && fieldlabcw

package classify

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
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

// enableCoalescing is wg.EnableCoalescing (agile's REL-1a) when the rel1a tag builds rel1a_test.go, else nil and the
// cell skips: the fieldlabcw tag builds on any tree.
var enableCoalescing func(bool)

// TestCoalescingCell is the 握手合并 pair from REAL captures (wg.EnableCoalescing is agile's REL-1a; the fieldlabcw
// tag builds this until it is on dev). Per carrier (HTTPS/3 against Chromium over HTTP/3, TCP against Chromium over
// HTTP/2), with each round capturing every arm once in an order shuffled per round, so neither drift nor position
// can follow the label:
//   - the baseline, Chromium, and a stock Go client (quic-go HTTP/3 or net/http HTTP/2: positive control);
//   - Solomon with coalescing off and on, at cover off and strong, on first contact with a fresh relay and cold
//     caches (agile's client coalesces on first contact: coalesceFirstContact).
//
// Controls: Chromium's halves and one Solomon arm's halves must read non-separable (they are the measured null:
// what this method reads with no difference, optimism included); the stock client must read separable.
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
	if enableCoalescing == nil {
		t.Skip("needs agile's REL-1a: build with -tags 'advlab sim fieldlabcw rel1a' on a tree that has wg.EnableCoalescing")
	}
	defer enableCoalescing(false)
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
	versions := map[string]bool{}
	stockLabel := "quicgo-h3"
	if tcp {
		stockLabel = "gohttp-h2"
	}
	rng := rand.New(rand.NewPCG(CellSeed, uint64(carrier)))
	for i := range n {
		// One capture per class, in a fresh order each round (-1 the browser, -2 the stock client, else an arm).
		order := []int{-1, -2, 0, 1, 2, 3}
		rng.Shuffle(len(order), func(a, b int) { order[a], order[b] = order[b], order[a] })
		for _, k := range order {
			switch k {
			case -1:
				tr, v, err := browserTrace(fmt.Sprintf("%s/%04d", baseLabel, i), tcp, tlsCert, cellDelay)
				if err != nil {
					return nil, fmt.Errorf("%v: %s", err, v)
				}
				browser, versions[v] = append(browser, tr), true
			case -2:
				tr, err := stockTrace(fmt.Sprintf("%s/%04d", stockLabel, i), tcp, tlsCert, cellDelay)
				if err != nil {
					return nil, err
				}
				stock = append(stock, tr)
			default:
				a := arms[k]
				enableCoalescing(a.coalesce)
				tr, at, err := solomonCapture(fmt.Sprintf("%s/%04d", a.label, i), a.label, carrier, a.level, cellDelay, false)
				if err != nil {
					return nil, err
				}
				a.traces, a.at = append(a.traces, tr), append(a.at, at)
			}
		}
	}
	version := strings.Join(slices.Sorted(maps.Keys(versions)), ", ")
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
	if err := add(stock, browser, "positive control: a stock Go client, the same page"); err != nil {
		return nil, err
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
	// A local merge is on no origin branch: CUVEN_FIELDLAB_SOURCES names the pushed commits it was made from.
	if sources := os.Getenv("CUVEN_FIELDLAB_SOURCES"); sources != "" {
		commit = append(commit, ", built from "+sources...)
	}
	if dirty, _ := exec.Command("git", "status", "--porcelain", "--untracked-files=no").Output(); len(dirty) > 0 {
		commit = append(commit, " + uncommitted changes"...)
	}
	return fmt.Sprintf("Solomon %s with agile's REL-1a (wg.EnableCoalescing, first contact, cold caches); 40 KB inner TCP "+
		"(the Sim's Reno, IW10, MSS 1200, no inner handshake) after a 300 B request, against a 40 KB page in the browser "+
		"(favicon suppressed; browser and Playwright teardown in its tail); QUIC persona off (as shipped); every Go client "+
		"closed in its trace (Chromium's close unchecked); loopback relay in the test process (Chromium in its own), "+
		"%v each way, ordered queues, recorded on arrival (mid-path vantage); the TCP relay terminates each side's "+
		"connection (records TLS records, no outer path dynamics); baseline servers quic-go/net-http with a certificate "+
		"shaped like the Sim relay's; one capture per class per round in shuffled order; %d×%d-fold CV, best of 2 models "+
		"per repeat; the interval is descriptive (bootstrap of out-of-fold scores, enveloped over repeats, shared "+
		"negatives: not a coverage-checked CI; read rows against the halves controls); Chromium %s; commit %s; %s/%s, %d CPUs",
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
