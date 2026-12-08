//go:build fieldlab && advlab

// Command cuven-copybar prints the copy bar's verdict per cell (core/internal/fieldlab/copybar) from one or more
// matrix OUT directories (a merged one, or the directories of a run split across hosts):
//
//	cuven-copybar [-rome Rome-all] [-base Rome] [-rivals hysteria2-bbr,hysteria2-brutal] [-json] OUT [OUT...]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/copybar"
)

func main() {
	o := copybar.Defaults()
	rivals := flag.String("rivals", strings.Join(o.Rivals, ","), "rival rows; the better one per cell is the reference")
	flag.StringVar(&o.Rome, "rome", o.Rome, "the row judged")
	flag.StringVar(&o.Base, "base", o.Base, "today's Rome, compared with the judged row")
	flag.Float64Var(&o.Lead, "lead", o.Lead, "a clear lead's relative threshold")
	flag.Float64Var(&o.Tie, "tie", o.Tie, "the tie band (and the smallest difference called behind)")
	flag.IntVar(&o.MinPairs, "min-pairs", o.MinPairs, "fewest pairs for a verdict")
	asJSON := flag.Bool("json", false, "print the lines as JSON")
	flag.Parse()
	o.Rivals = strings.Split(*rivals, ",")
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: cuven-copybar [flags] OUT [OUT...]")
		os.Exit(2)
	}
	cards, err := copybar.Load(flag.Args()...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-copybar:", err)
		os.Exit(1)
	}
	lines := copybar.Judge(cards, o)
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(lines)
		return
	}
	fmt.Print(copybar.Markdown(lines, o))
}
