//go:build advlab && sim && fieldlabcw

package classify

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The option C split-envelope pair (DESIGN19, hs): on a 1400-byte PMTU black hole, whether the shape of a split
// envelope (equal halves, or a piece that fills the DATAGRAM room and a short remainder) changes how a passive
// classifier tells Solomon from a browser. Arms, Solomon HTTPS/3 at 平衡 with inner packets of 1280 bytes (MSS 1240),
// whose envelopes exceed the room on this path:
//   - off: no split, oversize envelopes go as capsules on the request stream (today);
//   - equal: two pieces of about the same size;
//   - room, room-b: a room-filling piece and a remainder (the lead's choice), twice: the interleaved null;
//   - chromium-h3: the browser baseline on the same path.
//
// The split switches are hs's (claude/r16-hs@af3ff1cd); the splitc tag builds splitc_test.go, which sets the hooks
// below on a tree that has them. Without it the cell skips.

// Hooks set by splitc_test.go.
var (
	setSplitShape func(shape string) // "off", "equal" or "room"
	offerSplit    func(*cuventransport.RelayConfig)
	splitPieces   func(*wg.Tunnel) uint64
)

var splitArms = []struct{ label, shape string }{
	{"solomon-h3-split-off", "off"}, {"solomon-h3-split-equal", "equal"},
	{"solomon-h3-split-room", "room"}, {"solomon-h3-split-room-b", "room"},
}

const (
	splitPathMTU = 1400
	splitMSS     = 1240 // inner packets of 1280 bytes: their envelopes exceed a 1400 path's DATAGRAM room
)

// TestSplitCapture captures one block of rounds in this process into CUVEN_FIELDLAB_DIR (CUVEN_FIELDLAB_BLOCK,
// CUVEN_FIELDLAB_ROUNDS as the null cell's).
func TestSplitCapture(t *testing.T) {
	dir := os.Getenv("CUVEN_FIELDLAB_DIR")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" {
		t.Skip("CUVEN_FIELDLAB=1 and CUVEN_FIELDLAB_DIR run Chromium and the real stack")
	}
	if setSplitShape == nil {
		t.Skip("needs hs's split envelopes: build with -tags 'advlab sim fieldlabcw splitc' on a tree that has them")
	}
	block, rounds := 0, 5
	fmt.Sscan(os.Getenv("CUVEN_FIELDLAB_BLOCK"), &block)
	if v := os.Getenv("CUVEN_FIELDLAB_ROUNDS"); v != "" {
		fmt.Sscan(v, &rounds)
	}
	cert, err := testCert()
	if err != nil {
		t.Fatal(err)
	}
	labPath = labPathSettings{mtu: splitPathMTU, mss: splitMSS, relay: offerSplit}
	// CUVEN_FIELDLAB_BYTES sets the workload (default a 40 KB page): 1 MB is a video segment's worth, long runs of
	// full-size packets from the browser too.
	fmt.Sscan(os.Getenv("CUVEN_FIELDLAB_BYTES"), &labPath.bytes)
	if err := os.WriteFile(filepath.Join(dir, "workload.txt"), []byte(fmt.Sprint(labPath.workload())), 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { labPath = labPathSettings{} }()
	defer setSplitShape("room")
	rng := rand.New(rand.NewPCG(CellSeed, 0x5917+uint64(block)))
	versions := map[string]bool{}
	for i := range rounds {
		round := block*rounds + i
		order := []int{-1, 0, 1, 2, 3}
		rng.Shuffle(len(order), func(x, y int) { order[x], order[y] = order[y], order[x] })
		for _, k := range order {
			var tr *trace.Trace
			if k == -1 {
				var v string
				if tr, v, err = browserTrace(fmt.Sprintf("chromium-h3/%04d", round), false, cert, cellDelay); err != nil {
					t.Fatalf("%v: %s", err, v)
				}
				versions[v] = true
			} else {
				a := splitArms[k]
				setSplitShape(a.shape)
				labPath.beforeClose = func(tunnel *wg.Tunnel) error {
					// The arm must have split (room, equal) or not (off): the shapes are what the cell compares.
					if pieces := splitPieces(tunnel); (pieces > 0) != (a.shape != "off") {
						return fmt.Errorf("%s sent %d split pieces", a.label, pieces)
					}
					return nil
				}
				if tr, _, err = solomonCapture(fmt.Sprintf("%s/%04d", a.label, round), a.label, wg.CarrierHTTPS3, cover.Balanced,
					cellDelay, false); err != nil {
					t.Fatal(err)
				}
			}
			f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s-%04d.jsonl", tr.Meta.Label, round)))
			if err != nil {
				t.Fatal(err)
			}
			if err := trace.Write(f, tr); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	data, _ := json.Marshal(slices.Sorted(func(yield func(string) bool) {
		for v := range versions {
			if !yield(v) {
				return
			}
		}
	}))
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("chromium-%04d.json", block)), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSplitAnalyse reads every block and reports the rows into CUVEN_FIELDLAB_OUT.
func TestSplitAnalyse(t *testing.T) {
	dir := os.Getenv("CUVEN_FIELDLAB_DIR")
	if os.Getenv("CUVEN_FIELDLAB") == "" || dir == "" {
		t.Skip("CUVEN_FIELDLAB=1 and CUVEN_FIELDLAB_DIR analyse a captured run")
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
	versions := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(dir, "chromium-*.json"))
	for _, name := range files {
		data, _ := os.ReadFile(name)
		var vs []string
		_ = json.Unmarshal(data, &vs)
		for _, v := range vs {
			versions[v] = true
		}
	}
	vs := slices.Sorted(func(yield func(string) bool) {
		for v := range versions {
			if !yield(v) {
				return
			}
		}
	})
	method := methodNote("HTTPS/3", strings.Join(vs, ", ")) + fmt.Sprintf("; option C split pair: path MTU %d as a PMTU "+
		"black hole on both relays (oversize dropped silently), Solomon at 平衡 with inner MSS %d (1280-byte packets), "+
		"hs's split switches; %d blocks, a fresh process each; each Solomon arm checked to have split (or not) by the "+
		"tunnel's split piece counters (sent + received)", splitPathMTU, splitMSS, len(files))
	workload, _ := os.ReadFile(filepath.Join(dir, "workload.txt"))
	method += fmt.Sprintf("; workload %s bytes (page and inner transfer)", strings.TrimSpace(string(workload)))
	browser := classes["chromium-h3"]
	var rows []Row
	add := func(pos, neg []*trace.Trace, notes string) {
		got, err := Cells(pos, neg, method, notes)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, got...)
	}
	add(classes["solomon-h3-split-room"], classes["solomon-h3-split-room-b"], "interleaved null: the room arm twice")
	for _, a := range splitArms[:3] {
		add(classes[a.label], browser, "is-VPN: "+a.shape+" against the browser")
	}
	add(classes["solomon-h3-split-room"], classes["solomon-h3-split-equal"], "room against equal")
	add(classes["solomon-h3-split-room"], classes["solomon-h3-split-off"], "room against no split (capsules)")
	// The same comparisons on sizes only (timing removed), where the browser's full-size packets are the reference.
	sizes := func(label string) []*trace.Trace { return StripTiming(classes[label]) }
	add(sizes("solomon-h3-split-room"), sizes("solomon-h3-split-room-b"), "sizes only: interleaved null")
	for _, a := range splitArms[:3] {
		add(sizes(a.label), sizes("chromium-h3"), "sizes only: is-VPN: "+a.shape+" against the browser")
	}
	add(sizes("solomon-h3-split-room"), sizes("solomon-h3-split-equal"), "sizes only: room against equal")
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
