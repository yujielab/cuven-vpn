//go:build fieldlab

// Command fetreport reads first-packet samples (JSON Lines, fet.Sample) on stdin and prints DESIGN18 §2.2's
// fully-encrypted-traffic table: per protocol, the share of connections the published rule would flag and block,
// with 95 % intervals, and which exemption saved the rest. 依据公开论文实现的规则，不代表实际审查系统.
//
//	go run -tags fieldlab ./internal/fieldlab/fet/cmd/fetreport [-json] [-p 0.263] < samples.jsonl
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/yujielab/cuven-vpn/core/internal/fieldlab/fet"
)

func main() {
	asJSON := flag.Bool("json", false, "print JSON instead of Markdown")
	p := flag.Float64("p", fet.BlockProbability, "probability a flagged connection is blocked (paper §6.3: 0.263)")
	flag.Parse()
	samples, err := fet.ReadSamples(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	table, err := fet.Report(samples, *p)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(table)
		return
	}
	fmt.Print(table.Markdown())
}
