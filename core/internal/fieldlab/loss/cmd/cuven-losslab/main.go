//go:build fieldlab && advlab && linux

// Command cuven-losslab runs DESIGN19 LOSSY-1's loss cells on dns's bridge and writes the scorecard: bulk goodput on
// every loss path, both directions, inner Reno/CUBIC/BBR, the clean cells and the FOCI row, then the pass lines
// against Hysteria 2 and TUIC. Root, in a session container:
//
//	go run -tags 'fieldlab advlab' ./internal/fieldlab/loss/cmd/cuven-losslab -out losslab.json
//
// Rivals (Hysteria 2 both modes, TUIC) come from tlab's speedrows once it lands; until then the run covers
// Solomon (both carriers), WireGuard and the direct path, and says so.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/loss"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func main() {
	speed.RunRole() // the bridge's helpers re-execute this binary with a role in the environment; returns when none
	out := flag.String("out", "losslab.json", "scorecard JSON")
	n := flag.Int("n", fieldlab.MinRuns, "kept runs per comparison")
	measure := flag.Duration("measure", 30*time.Second, "bulk window")
	senders := flag.String("senders", strings.Join(loss.Senders, ","), "inner senders")
	short := flag.Bool("short", false, "one path (3 % loss, 80 ms), CUBIC only, download only: a smoke run")
	flag.Parse()

	relay, err := speed.BuildRelay(os.TempDir())
	if err != nil {
		fmt.Fprintln(os.Stderr, "build relay:", err)
		os.Exit(1)
	}
	rows := []speed.Protocol{
		speed.Solomon{Carrier: "https3", Relay: relay}, speed.Solomon{Carrier: "tcp", Relay: relay},
		speed.BareWireGuard{}, speed.Direct{},
	}
	set := speed.Settings{N: *n, MaxRuns: 3 * *n, Measure: *measure}
	paths := loss.Paths()
	sends := strings.Split(*senders, ",")
	if *short {
		paths, sends = paths[1:2], []string{"cubic"}
	}
	var cells []fieldlab.Cell
	cells = append(cells, loss.Cells(paths, rows, set, sends)...)
	if !*short {
		cells = append(cells, loss.Cells(loss.CleanPaths(), rows, set, sends)...)
		foci := set
		foci.Sender = "cubic"
		cells = append(cells, loss.FOCICell(rows, foci))
	}
	report := struct {
		Note      string
		Cells     []fieldlab.Cell
		PassLines []loss.PassLine
	}{"rivals (Hysteria 2, TUIC) not in this run until tlab's speedrows lands", cells, loss.PassLines(cells)}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", " ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
