//go:build fieldlab && advlab && linux

// Command cuven-handover runs the mobile handover cell (core/internal/fieldlab/handover): every contender through a
// Wi-Fi to cellular change of path in the middle of a transfer. It needs root and the pinned rivals
// (scripts/lab/build-rivals.sh).
//
//	cuven-handover -bin DIR -out OUT [-n 10] [-scenarios bbm,mbb] [-measures down,new] [-solomon ...] [-rivals ...]
//	cuven-handover -summary -out OUT      # the table from OUT/runs.jsonl (no lab, no root)
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/handover"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func main() {
	speed.RunRole()
	var o handover.Options
	var rivals, scenarios, measures string
	summary := flag.Bool("summary", false, "print the table from -out/runs.jsonl and exit")
	flag.StringVar(&o.Bin, "bin", os.Getenv("FIELDLAB_BIN"), "directory of the pinned rival binaries")
	flag.StringVar(&o.Out, "out", "handover-out", "output directory")
	flag.StringVar(&o.Relay, "relay", "", "prebuilt cuven-wg-relay (empty: build from this checkout)")
	flag.StringVar(&o.Solomon, "solomon", "标准=obf:1,transport:0,ref:1;高安全=obf:1,transport:0,hs:1;优先TCP=obf:1,transport:1", "Solomon rows (cuven-matrix's format)")
	flag.StringVar(&rivals, "rivals", "hysteria2-bbr,hysteria2-brutal,tuic-v5,wireguard,wireguard+bump,vless-reality-vision", "rival rows")
	flag.StringVar(&scenarios, "scenarios", "", "bbm,mbb (empty: both)")
	flag.StringVar(&measures, "measures", "", "down,new (empty: both)")
	flag.IntVar(&o.N, "n", 10, "kept runs per row, scenario and measure")
	flag.StringVar(&o.Sender, "sender", "cubic", "inner TCP congestion control")
	flag.DurationVar(&o.StopAfter, "stop-after", 0, "end cleanly after this long (exit 3; rerun to continue)")
	flag.Parse()
	split := func(s string) []string {
		var out []string
		for _, f := range strings.Split(s, ",") {
			if f = strings.TrimSpace(f); f != "" {
				out = append(out, f)
			}
		}
		return out
	}
	o.Rivals, o.Scenarios, o.Measures = split(rivals), split(scenarios), split(measures)
	if o.Rivals == nil {
		o.Rivals = []string{}
	}
	if *summary {
		recs, err := handover.Load(o.Out)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cuven-handover:", err)
			os.Exit(1)
		}
		fmt.Print(handover.Summarize(recs))
		return
	}
	if o.Bin == "" {
		home, _ := os.UserHomeDir()
		o.Bin = home + "/.cache/cuven-fieldlab/bin"
	}
	started := time.Now()
	err := handover.Run(o)
	fmt.Fprintf(os.Stderr, "cuven-handover: %v, %v\n", time.Since(started).Round(time.Second), err)
	if errors.Is(err, handover.ErrStopped) {
		os.Exit(3)
	}
	if err != nil {
		os.Exit(1)
	}
}
