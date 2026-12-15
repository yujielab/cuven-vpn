//go:build fieldlab && advlab

// Command cuven-copybar prints the copy bar's verdict per cell (core/internal/fieldlab/copybar) from one or more
// matrix OUT directories (a merged one, or the directories of a run split across hosts):
//
//	cuven-copybar [-bar rome|solomon] [-rome Rome-all] [-base Rome] [-rivals hysteria2-bbr,hysteria2-brutal] [-json] OUT [OUT...]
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
	// -bar picks the preset before the other flags apply on top of it.
	for i, a := range os.Args[1:] {
		if (a == "-bar" || a == "--bar") && i+2 < len(os.Args) && os.Args[i+2] == "solomon" || a == "-bar=solomon" || a == "--bar=solomon" {
			o = copybar.Solomon()
		}
	}
	flag.String("bar", "rome", "the bar: rome (Rome-all against the better Hysteria 2; a clear lead in a majority, none behind) or solomon (\"Solomon all\" against the best of its six rivals; every cell must lead, five capped cells excepted)")
	alias := flag.String("alias", "", "extra row aliases, other=matrix-row,... (e.g. a harness's row name for a matrix row)")
	rivals := flag.String("rivals", strings.Join(o.Rivals, ","), "rival rows; the better one per cell is the reference")
	flag.StringVar(&o.Rome, "rome", o.Rome, "the row judged")
	flag.StringVar(&o.Base, "base", o.Base, "today's Rome, compared with the judged row")
	flag.Float64Var(&o.Lead, "lead", o.Lead, "a clear lead's relative threshold")
	flag.Float64Var(&o.Tie, "tie", o.Tie, "the tie band (and the smallest difference called behind)")
	flag.IntVar(&o.MinPairs, "min-pairs", o.MinPairs, "fewest pairs for a verdict")
	asJSON := flag.Bool("json", false, "print the lines as JSON")
	flag.Parse()
	o.Rivals = strings.Split(*rivals, ",")
	if *alias != "" {
		if o.Aliases == nil {
			o.Aliases = map[string]string{}
		}
		for _, kv := range strings.Split(*alias, ",") {
			if k, v, ok := strings.Cut(kv, "="); ok {
				o.Aliases[k] = v
			}
		}
	}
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
