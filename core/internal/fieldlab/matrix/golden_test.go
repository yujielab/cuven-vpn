//go:build fieldlab && advlab && linux

package matrix

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

// perRunGolden is the SHA-256 of what defines every run of the final run (scripts/lab/final.sh: n=10, the run cap,
// cubic, the 20 s window, the 10 s outage, 10 pages, 2 client CPUs): settings.json without its row fields, and per
// path and run index the netem configuration of both links and their seeds. It was taken at db18835f, the commit the
// rival hosts measure: any change here would make new rows unpairable with the saved rival rows.
const perRunGolden = "05e31a4d94aea1aa384fe9c6b1b592dbaf46c22784b16a3a670f5cbe66018d22"

func perRunInputs() []byte {
	o := Options{N: 10, ClientCPUs: 2, Solomon: "none", Rivals: []string{}, Measure: 20 * time.Second}
	o.defaults()
	o.Outage, o.PageLoads = speed.Outage, speed.PageLoads
	s := currentSettings(o)
	s.Solomon, s.Rivals, s.Rome = "", nil, ""
	set, _ := json.MarshalIndent(s, "", "  ")
	type run struct {
		Path     string
		Index    int
		Up, Down any
		Seeds    [2]uint64
		Settings speed.Settings
	}
	var runs []run
	for _, mp := range speed.MatrixPaths() {
		for i := range o.MaxRuns {
			seed := speed.RunSeed(i)
			runs = append(runs, run{Path: mp.Key + " " + mp.Path.Name, Index: i, Up: mp.Path.Up, Down: mp.Path.Down,
				Seeds:    [2]uint64{seed, seed ^ 0x5bd1e995},
				Settings: speed.Settings{N: o.N, MaxRuns: o.MaxRuns, Sender: o.Sender, Measure: o.Measure}})
		}
	}
	data, err := json.Marshal(runs)
	if err != nil {
		panic(err)
	}
	return append(set, data...)
}

// A fixed seed gives byte-identical per-run settings to db18835f's, the rival hosts' commit.
func TestPerRunSettingsUnchanged(t *testing.T) {
	sum := sha256.Sum256(perRunInputs())
	if got := hex.EncodeToString(sum[:]); got != perRunGolden {
		t.Fatalf("per-run settings changed: sha256 %s, want %s (db18835f)\n%s", got, perRunGolden, fmt.Sprint(string(perRunInputs()[:400])))
	}
}
