//go:build fieldlab && advlab && linux

package loss

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
)

func TestPaths(t *testing.T) {
	p := Paths()
	if len(p) != 8 {
		t.Fatalf("%d paths", len(p))
	}
	for _, x := range p {
		if x.Up.RateBps != Rate || x.Down.RateBps != Rate || x.Up.Delay != x.Down.Delay ||
			x.Up.Loss != x.Down.Loss || (x.Up.GE == nil) != (x.Down.GE == nil) {
			t.Errorf("%s: not symmetric at the line rate", x.Name)
		}
	}
	for _, c := range CleanPaths() {
		if c.Up.Loss != 0 || c.Up.GE != nil {
			t.Errorf("%s: lossy", c.Name)
		}
	}
}

// The FOCI ratio: during over before, after the warm-up; a sender that backs off reads under 1.
func TestFOCIRatio(t *testing.T) {
	warm := 5 * time.Second
	b := make([]int64, 26)
	for i := range b {
		b[i] = 1000
	}
	for i := 15; i < 25; i++ {
		b[i] = 600
	}
	if r, err := ratio(b, warm); err != nil || r != 0.6 {
		t.Fatalf("%v %v", r, err)
	}
	if _, err := ratio(b[:20], warm); err == nil {
		t.Fatal("a transfer that ended inside the episode was judged")
	}
	if _, err := ratio(make([]int64, 30), warm); err == nil {
		t.Fatal("nothing offered was judged")
	}
}

// The episode filter counts the download direction only and drops only inside the episode.
func TestEpisodeFilter(t *testing.T) {
	e := &episode{warm: 0}
	e.r = nil
	start := time.Now()
	if drop, _ := e.filter(make([]byte, 100), false, start); drop {
		t.Fatal("dropped before the start")
	}
	e.start = start
	e.filter(make([]byte, 100), true, start) // upload: not counted
	if drop, _ := e.filter(make([]byte, 100), false, start.Add(500*time.Millisecond)); drop || len(e.buckets) != 1 || e.buckets[0] != 100 {
		t.Fatalf("%v", e.buckets)
	}
}

// Pass lines read only the rivals' comparisons with the reference row.
func TestPassLines(t *testing.T) {
	c := fieldlab.Cell{Name: "bulk download, 3 % loss, 80ms, inner cubic",
		Rows: []fieldlab.Row{{Key: "Solomon HTTPS/3", Reference: true, Summary: fieldlab.Summary{Median: 10}},
			{Key: "Hysteria 2 (Brutal)", Summary: fieldlab.Summary{Median: 19}}, {Key: "TUIC v5", Summary: fieldlab.Summary{Median: 18}},
			{Key: "WireGuard (wireguard-go)", Summary: fieldlab.Summary{Median: 1}}},
		Comparisons: []fieldlab.Comparison{{Reference: "Solomon HTTPS/3", Other: "Hysteria 2 (Brutal)", Verdict: "loss"},
			{Reference: "Solomon HTTPS/3", Other: "TUIC v5", Verdict: "loss"},
			{Reference: "Solomon HTTPS/3", Other: "WireGuard (wireguard-go)", Verdict: "lead"}}}
	got := PassLines([]fieldlab.Cell{c})
	if len(got) != 2 || got[0].Rival != "Hysteria 2 (Brutal)" || got[0].Solomon != 10 || got[0].RivalVal != 19 || got[1].Rival != "TUIC v5" {
		t.Fatalf("%+v", got)
	}
}
