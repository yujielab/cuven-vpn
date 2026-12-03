package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// operatorOptions is DESIGN19 PROBE-E's operator endpoint: the relay's counters (cuventransport.RelayCounters), in
// memory only, served as plain text on a loopback address for the operator A/B procedure. Off by default.
type operatorOptions struct {
	counters string
}

func (o *operatorOptions) register(flags *flag.FlagSet) {
	flags.StringVar(&o.counters, "operator-counters", "", "with -https3, serve the relay's operator counters (totals "+
		"since start, no addresses) as plain text on this loopback address, e.g. 127.0.0.1:9471 (off by default)")
}

// start binds the endpoint and returns the counters to give the relay, or nil when off. The endpoint stops with ctx.
func (o *operatorOptions) start(ctx context.Context) (*cuventransport.RelayCounters, error) {
	if o.counters == "" {
		return nil, nil
	}
	host, _, err := net.SplitHostPort(o.counters)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("-operator-counters %q must be a loopback address and port", o.counters)
	}
	listener, err := net.Listen("tcp", o.counters)
	if err != nil {
		return nil, fmt.Errorf("-operator-counters: %w", err)
	}
	counters := &cuventransport.RelayCounters{}
	server := &http.Server{
		Handler:           http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { writeCounters(w, counters) }),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0), // no addresses in any log
	}
	context.AfterFunc(ctx, func() { server.Close() })
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			listener.Close()
		}
	}()
	return counters, nil
}

// writeCounters writes one "name value" line per counter, sorted by name.
func writeCounters(w http.ResponseWriter, counters *cuventransport.RelayCounters) {
	snapshot := counters.Snapshot()
	names := make([]string, 0, len(snapshot))
	for name := range snapshot {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "%s %d\n", name, snapshot[name])
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}
