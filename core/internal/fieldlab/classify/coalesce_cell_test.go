//go:build advlab && sim && fieldlabcw

package classify

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// TestCoalescingCell is the 握手合并 pair from REAL captures (needs wg.EnableCoalescing, agile's REL-1a; the
// fieldlabcw tag builds it until that is on dev): Solomon's HTTPS/3 opening with coalescing off and on, each after a
// warm-up connection to the same relay (a returning user; the client coalesces only with relays it saw grant cw),
// against Chromium's HTTP/3 page load and against each other, 20 ms each way. 高安全 equals 标准 on the carrier
// (its differences are DNS and filtering), so this is the 高安全 opening. CUVEN_FIELDLAB_N traces per class
// (default 200); CUVEN_FIELDLAB_OUT receives the rows as JSON.
func TestCoalescingCell(t *testing.T) {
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
	defer wg.EnableCoalescing(false)
	var rows []Row
	for _, level := range []struct {
		name  string
		level cover.Level
	}{{"off", cover.Off}, {"strong", cover.Strong}} {
		arms := map[bool][]*trace.Trace{}
		initiations := map[bool][]time.Duration{}
		for _, on := range []bool{false, true} {
			wg.EnableCoalescing(on)
			label := "solomon-h3-" + level.name
			if on {
				label += "-cw"
			}
			for i := range n {
				tr, at, err := solomonCapture(fmt.Sprintf("%s/%04d", label, i), label, level.level, delay, true)
				if err != nil {
					t.Fatal(err)
				}
				arms[on] = append(arms[on], tr)
				initiations[on] = append(initiations[on], at)
			}
		}
		// The coalesced arm must really coalesce: its initiation reaches the server about one round trip earlier.
		median := func(d []time.Duration) time.Duration { d = slices.Clone(d); slices.Sort(d); return d[len(d)/2] }
		plainAt, cwAt := median(initiations[false]), median(initiations[true])
		t.Logf("cover %s: median initiation at the server %v uncoalesced, %v coalesced", level.name, plainAt, cwAt)
		if plainAt-cwAt < delay {
			t.Fatalf("cover %s: the coalesced arm did not coalesce (%v vs %v)", level.name, cwAt, plainAt)
		}
		notes := fmt.Sprintf("real captures (agile REL-1a); warm relay; 20 ms each way; cover %s; initiation %v vs %v",
			level.name, plainAt.Round(time.Millisecond), cwAt.Round(time.Millisecond))
		for _, pair := range [][2][]*trace.Trace{{arms[false], browser}, {arms[true], browser}, {arms[true], arms[false]}} {
			got, err := Cells(pair[0], pair[1], notes)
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
