//go:build trackerlab

// Command cuven-cname-crawl (DESIGN12 U9c, a Tracker Lab plugin) reads candidate subdomains, one per line (from Lab
// traces or `cuven-tracker-lab ct`), follows each one's CNAME and HTTPS AliasMode chain through a resolver at a
// fixed rate, and prints the candidates whose chain ends inside a catalogue endpoint: possible CNAME cloaking, for
// a human to confirm with vendor evidence before anything enters the catalogue.
//
//	go run -tags trackerlab ./cmd/cuven-cname-crawl -resolver 9.9.9.9:53 -rate 5 < candidates.txt
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/trackerlab"
)

func main() {
	resolver := flag.String("resolver", "9.9.9.9:53", "resolver to ask (host:port, UDP)")
	rate := flag.Float64("rate", 5, "DNS queries per second, at most 20")
	catalogPath := flag.String("catalog", "internal/trackerlab/data/catalog.json", "catalogue (relative to core/)")
	flag.Parse()
	if !(*rate >= 0.01 && *rate <= 20) { // also refuses NaN
		fmt.Fprintln(os.Stderr, "cuven-cname-crawl: -rate must be in [0.01, 20]")
		os.Exit(2)
	}
	data, err := os.ReadFile(*catalogPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-cname-crawl:", err)
		os.Exit(1)
	}
	c, err := trackerlab.ParseCatalog(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cuven-cname-crawl:", err)
		os.Exit(1)
	}
	var names []string
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if line := strings.ToLower(strings.TrimSpace(scanner.Text())); line != "" && !strings.HasPrefix(line, "#") {
			names = append(names, line)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-cname-crawl:", err)
		os.Exit(1)
	}
	found, failed := trackerlab.Crawl(context.Background(), c, trackerlab.UDPExchanger(*resolver, 4*time.Second), names,
		time.Duration(float64(time.Second)/(*rate)), nil)
	out, _ := json.MarshalIndent(map[string]any{"candidates": found, "failed": failed, "asked": len(names)}, "", "  ")
	fmt.Println(string(out))
}
