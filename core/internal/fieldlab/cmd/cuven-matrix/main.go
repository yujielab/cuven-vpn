//go:build fieldlab && advlab && linux

// Command cuven-matrix runs the final competitive matrix (core/internal/fieldlab/matrix): Solomon in each app mode
// against Hysteria 2, TUIC v5, WireGuard, NaiveProxy and VLESS+REALITY, on every path class, and writes
// OUT/MATRIX.md plus one scorecard per path. It needs root (network namespaces and TUNs); scripts/lab/matrix.sh
// builds the pinned rivals and runs it.
//
//	cuven-matrix -bin DIR -out OUT [-n 10] [-paths clean,loss1,...] [-measures down,up,connect,reconnect,page,cost]
//	cuven-matrix -smoke -bin DIR -out OUT   # n=1, clean path, short windows: checks the wiring only
//	cuven-matrix -merge OUT1,OUT2,OUT3 -out FINAL   # one table from runs split by -paths across hosts
//	cuven-matrix -quick -paths loss3 -rivals "" -solomon "A=obf:1,ref:1;B=obf:1,relay:-flag=x,env:K=V"  # fast A/B
//	cuven-matrix -quick -solomon none -rome "Rome=carrier:auto,ref:1" -rivals hysteria2-bbr,hysteria2-brutal \
//	    -measures down,up,connect,reconnect,page,cost,rpm,rpm-up,h3,realtime   # Rome (the product client) vs Hysteria 2
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/matrix"
	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/speed"
)

func main() {
	speed.RunRole() // the origin, driver, wg and solomon roles re-execute this binary
	var o matrix.Options
	var rivals, paths, measures, extra, merge string
	quick := flag.Bool("quick", false, "quick A/B: n=3, one path (first of -paths, default clean), 10 s windows, 5 pages, 5 s outage; pick the pair with -solomon/-rivals")
	smoke := flag.Bool("smoke", false, "smoke run: n=1, the clean path, 5 s windows, 3 pages (wiring check, never a result)")
	flag.StringVar(&o.Bin, "bin", os.Getenv("FIELDLAB_BIN"), "directory of the pinned rival binaries")
	flag.StringVar(&o.Out, "out", "matrix-out", "output directory")
	addSolomon := flag.String("add-solomon", "", "Solomon rows appended to -solomon (same format), e.g. a guard row on some hosts only")
	flag.StringVar(&o.Solomon, "solomon", matrix.DefaultSolomon, "Solomon rows: Label=obf:N,transport:N,cc:N,hs:0|1,fq:0|1,losstol:0|1,shaping:N,ref:0|1;... (none: rival rows only)")
	flag.StringVar(&o.Rome, "rome", "", "Cuven Rome rows (matrix.ParseRome): Label=impl:product|lab,carrier:auto|q|t,cc:bbrq|bbr1|newreno|losstol,turbo:MBPS|xK,relay:-flag=value,relayenv:K=V,env:K=V,client:ARG,exp:NAME[=V],rexp:…,cexp:…,0rtt:0|1,ref:0|1;... (needs cuven-rome-relay and the client in -bin)")
	flag.StringVar(&rivals, "rivals", strings.Join(matrix.DefaultRivals, ","), "rival rows (configs names; name*2 = Brutal at twice the rate); empty for none")
	flag.StringVar(&paths, "paths", "", "path classes (clean,loss1,loss3,loss10,rtt150,rtt300,policed,bloated,udpblock); empty for all")
	flag.StringVar(&measures, "measures", "", "measures ("+strings.Join(matrix.Measures, ",")+"; optional: "+strings.Join(matrix.OptionalMeasures, ",")+"); empty for the six default ones")
	flag.IntVar(&o.N, "n", 10, "kept runs per cell (10 to publish)")
	flag.IntVar(&o.MaxRuns, "maxruns", 0, "run cap per row (0: 3n)")
	flag.StringVar(&o.Sender, "sender", "cubic", "inner TCP congestion control (reno, cubic, bbr)")
	flag.DurationVar(&o.Measure, "window", 20*time.Second, "bulk measurement window")
	flag.DurationVar(&o.Outage, "outage", 10*time.Second, "reconnect cell's path outage")
	flag.IntVar(&o.PageLoads, "pages", 10, "pages per page-distribution run")
	flag.StringVar(&o.Relay, "relay", "", "prebuilt cuven-wg-relay (empty: build from this checkout)")
	flag.StringVar(&extra, "extra", "", "comma-separated scorecard JSON files from other harnesses (e.g. core/wg's cost cell) to add to MATRIX.md")
	flag.StringVar(&merge, "merge", "", "comma-separated OUT directories of runs split by -paths: combine them into -out/MATRIX.md and exit (no lab, no root)")
	flag.BoolVar(&matrix.Supersede, "supersede", false, "with -merge: a row that ran in two directories is taken from the later one (a Solomon re-run on a fixed build)")
	flag.IntVar(&o.ClientCPUs, "client-cpus", 0, "the cost measure's fair budget: every row's client processes on this many CPUs with GOMAXPROCS set to it (0: unpinned)")
	flag.DurationVar(&o.StopAfter, "stop-after", 0, "end cleanly at the first row boundary after this long (exit 3, checkpointed; rerun to continue), for sessions whose jobs are capped")
	pair := flag.String("adaptive-pair", "", "adaptive n: comma-separated OUT directories of the rivals' saved run; the own rows a copy bar judges stop once decided (matrix.Adaptive)")
	extend := flag.String("adaptive-extend", strings.Join(matrix.DefaultExtend, ","), "with -adaptive-pair: measure@path cells whose looks go to 60 with rival top-ups on the same seeds")
	extendRows := flag.String("adaptive-extend-rows", "Solomon all", "with -adaptive-pair: the rows -adaptive-extend applies to (comma-separated)")
	topUp := flag.Int("adaptive-topup", 2, "with -adaptive-pair: the most rivals topped up per extended cell (the closest open ones)")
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
	if *pair != "" {
		o.Adaptive = &matrix.Adaptive{Pair: split(*pair), Extend: split(*extend), ExtendRows: split(*extendRows), TopUpMax: *topUp}
	}
	if *addSolomon != "" {
		o.Solomon += ";" + *addSolomon
	}
	o.Rivals, o.Paths, o.Measures, o.Extra = split(rivals), split(paths), split(measures), split(extra)
	if o.Rivals == nil {
		o.Rivals = []string{}
	}
	if *smoke {
		o.N, o.MaxRuns, o.Measure, o.PageLoads, o.Outage = 1, 2, 5*time.Second, 3, 3*time.Second
		if len(o.Paths) == 0 {
			o.Paths = []string{"clean"}
		}
	}
	if merge != "" {
		if err := matrix.Merge(split(merge), o.Out, o.Extra); err != nil {
			fmt.Fprintln(os.Stderr, "cuven-matrix:", err)
			os.Exit(1)
		}
		fmt.Println(o.Out + "/MATRIX.md")
		return
	}
	if *quick {
		o.N, o.MaxRuns, o.Measure, o.PageLoads, o.Outage = 3, 6, 10*time.Second, 5, 5*time.Second
		if len(o.Paths) == 0 {
			o.Paths = []string{"clean"}
		}
		o.Paths = o.Paths[:1]
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "cuven-matrix: needs root (network namespaces and TUN devices)")
		os.Exit(2)
	}
	if err := matrix.Run(o); errors.Is(err, matrix.ErrStopped) {
		fmt.Fprintln(os.Stderr, "cuven-matrix:", err)
		os.Exit(3)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-matrix:", err)
		os.Exit(1)
	}
	fmt.Println(o.Out + "/MATRIX.md")
}
