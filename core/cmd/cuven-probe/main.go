//go:build advlab

// Command cuven-probe is DESIGN14 X0's active-probe suite as a tool (developer only, build tag advlab): it probes a
// server the way a censor's prober would, without any relay key, and prints the deterministic transcript as JSON,
// or, given a reference server, every field where the two differ.
//
//	go run -tags advlab ./cmd/cuven-probe -target relay.example:443 -name relay.example
//	go run -tags advlab ./cmd/cuven-probe -target 127.0.0.1:8443 -reference 127.0.0.1:9443 -name relay.test
//
// Probe only servers you run or may test.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
)

func main() {
	target := flag.String("target", "", "host:port to probe (TCP and UDP)")
	reference := flag.String("reference", "", "host:port of a reference server to compare with")
	name := flag.String("name", "", "the server name to send (SNI and Host)")
	timeout := flag.Duration("timeout", time.Second, "how long to wait for an answer that may never come")
	flag.Parse()
	if *target == "" || *name == "" {
		fmt.Fprintln(os.Stderr, "cuven-probe: -target and -name are required")
		os.Exit(2)
	}
	ctx := context.Background()
	at := func(addr string) probe.Target {
		return probe.Target{TCP: addr, UDP: addr, ServerName: *name, Timeout: *timeout}
	}
	suite := probe.Suite()
	a := probe.Run(ctx, at(*target), suite)
	if *reference == "" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", " ")
		_ = enc.Encode(a)
		return
	}
	diff := probe.Diff(a, probe.Run(ctx, at(*reference), suite))
	for _, d := range diff {
		fmt.Println(d)
	}
	if len(diff) > 0 {
		os.Exit(1)
	}
}
