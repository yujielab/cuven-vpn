//go:build advlab && sim && fieldlabcw

package classify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The idle cells (agile's requests): idle traces from different builds of the client, against Chromium holding an
// HTTP/3 page open and idle. Each capture is its own process (TestIdleCapture, one class and index per run): the
// driver builds one test binary per build, shuffles every class's jobs together and runs them a few at a time, so
// the classes interleave in time. TestIdleAnalyse reads them all.
//
// A trace: the workload (a 300 B request and 40 KB of inner Reno, or the 40 KB page), then CUVEN_FIELDLAB_IDLE of
// idle (default 150 s, past one ~120 s WireGuard rekey) with the client open, then the close.
//
// CUVEN_FIELDLAB_CLASS is the trace's label (chromium-h3-idle, or a Solomon class such as solomon-h3-idle-with);
// CUVEN_FIELDLAB_INDEX its index; CUVEN_FIELDLAB_DIR the directory.

// buildRevision is the commit this test binary was built from, set by the driver
// (-ldflags "-X github.com/yujielab/cuven-vpn/core/internal/fieldlab/classify.buildRevision=<sha>"): a test binary
// carries no VCS stamp, and an idle cell compares builds.
var buildRevision string

// buildStamp is the note every idle capture carries.
func buildStamp() string { return "build " + buildRevision }

func idleHold() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("CUVEN_FIELDLAB_IDLE")); err == nil && d > 0 {
		return d
	}
	return 150 * time.Second
}

func TestIdleCapture(t *testing.T) {
	dir, class := os.Getenv("CUVEN_FIELDLAB_DIR"), os.Getenv("CUVEN_FIELDLAB_CLASS")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" || class == "" {
		t.Skip("CUVEN_FIELDLAB=1, CUVEN_FIELDLAB_DIR and CUVEN_FIELDLAB_CLASS run one idle capture")
	}
	if buildRevision == "" {
		t.Fatal("no build revision: build with -ldflags -X ...classify.buildRevision=<sha>")
	}
	index := 0
	fmt.Sscan(os.Getenv("CUVEN_FIELDLAB_INDEX"), &index)
	labPath = labPathSettings{hold: idleHold()}
	defer func() { labPath = labPathSettings{} }()
	name := fmt.Sprintf("%s/%04d", class, index)
	var tr *trace.Trace
	var err error
	if strings.HasPrefix(class, "chromium") {
		var v string
		cert, cerr := testCert()
		if cerr != nil {
			t.Fatal(cerr)
		}
		if tr, v, err = browserTrace(name, false, cert, cellDelay); err != nil {
			t.Fatalf("%v: %s", err, v)
		}
		tr.Meta.Label = class
		if err := os.WriteFile(filepath.Join(dir, "chromium-version.txt"), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	} else if tr, _, err = solomonCapture(name, class, wg.CarrierHTTPS3, cover.Balanced, cellDelay, false); err != nil {
		t.Fatal(err)
	}
	tr.Meta.Notes += "; " + buildStamp()
	f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s-%04d.jsonl", class, index)))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := trace.Write(f, tr); err != nil {
		t.Fatal(err)
	}
}

// TestIdleAnalyse reports, for CUVEN_FIELDLAB_PAIR="with,without" (two Solomon classes; without-b is the null's
// second arm): the interleaved null, each class against Chromium, the two against each other, and per class the
// records after the first rekey (from 115 s) as a direct view of what the classifier sees.
func TestIdleAnalyse(t *testing.T) {
	dir := os.Getenv("CUVEN_FIELDLAB_DIR")
	pair := strings.Split(os.Getenv("CUVEN_FIELDLAB_PAIR"), ",")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" || len(pair) != 2 {
		t.Skip("CUVEN_FIELDLAB=1, CUVEN_FIELDLAB_DIR and CUVEN_FIELDLAB_PAIR=a,b analyse an idle run")
	}
	classes := map[string][]*trace.Trace{}
	names, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	slices.Sort(names)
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
		classes[tr.Meta.Label] = append(classes[tr.Meta.Label], tr)
	}
	version, _ := os.ReadFile(filepath.Join(dir, "chromium-version.txt"))
	sources, _ := os.ReadFile(filepath.Join(dir, "sources.txt"))
	// sources.txt: one line per class, "<class> <revision> <description>"; every capture of a class must carry that
	// revision and no other.
	want := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(sources)), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			want[f[0]] = f[1]
		}
	}
	for label, ts := range classes {
		for _, tr := range ts {
			_, rev, ok := strings.Cut(tr.Meta.Notes, "; build ")
			if !ok || want[label] == "" || rev != want[label] {
				t.Fatalf("%s: build %q, sources.txt says %q", tr.Meta.Name, rev, want[label])
			}
		}
	}
	method := methodNote("HTTPS/3", string(version)) + fmt.Sprintf("; idle cell: workload then %v idle, client open, then "+
		"closed; Solomon at 平衡; one capture per process, every class's jobs shuffled together and run in parallel; "+
		"builds (class revision description): %s", idleHold(), strings.ReplaceAll(strings.TrimSpace(string(sources)), "\n", "; "))
	var rows []Row
	add := func(pos, neg []*trace.Trace, notes string) {
		got, err := Cells(pos, neg, method, notes)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, got...)
	}
	a, b, browser := classes[pair[0]], classes[pair[1]], classes["chromium-h3-idle"]
	add(b, classes[pair[1]+"-b"], "interleaved null: "+pair[1]+" twice")
	add(a, browser, "is-VPN: "+pair[0]+" against Chromium idle")
	add(b, browser, "is-VPN: "+pair[1]+" against Chromium idle")
	add(a, b, pair[0]+" against "+pair[1])
	for _, r := range rows {
		t.Log(r)
	}
	// What follows the first rekey, per class: records from 115 s on (median, and min–max).
	for _, label := range []string{pair[0], pair[1], pair[1] + "-b", "chromium-h3-idle"} {
		var counts []int
		for _, tr := range classes[label] {
			n := 0
			for _, r := range tr.Records {
				if r.T >= 115*time.Second {
					n++
				}
			}
			counts = append(counts, n)
		}
		slices.Sort(counts)
		if len(counts) > 0 {
			t.Logf("%s: %d traces; records from 115 s: median %d (%d–%d)", label, len(counts), counts[len(counts)/2],
				counts[0], counts[len(counts)-1])
		}
	}
	if path := os.Getenv("CUVEN_FIELDLAB_OUT"); path != "" {
		data, _ := json.MarshalIndent(rows, "", "  ")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
