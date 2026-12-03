//go:build advlab

// Command cuven-fpc is the persona compiler (DESIGN14 P1, X0): it reads a persona and captured first QUIC flights
// (core/testdata/personas), sets the persona's measured fields from the captures, writes the result and lists every
// deterministic field where persona and captures differ. Developer only (build tag advlab).
//
//	go run -tags advlab ./cmd/cuven-fpc -persona in.json -quic flights.jsonl -o out.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/fingerprint"
)

func main() {
	in := flag.String("persona", "", "the persona to compile into (JSON)")
	quic := flag.String("quic", "", "captured first QUIC flights (JSON lines, as core/testdata/personas)")
	out := flag.String("o", "", "where to write the compiled persona (default: standard output)")
	flag.Parse()
	if err := run(*in, *quic, *out); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-fpc:", err)
		os.Exit(1)
	}
}

func run(in, quic, out string) error {
	if in == "" || quic == "" {
		return fmt.Errorf("-persona and -quic are required")
	}
	data, err := os.ReadFile(in)
	if err != nil {
		return err
	}
	p, err := persona.Parse(data)
	if err != nil {
		return err
	}
	f, err := os.Open(quic)
	if err != nil {
		return err
	}
	header, raw, err := fingerprint.ReadCaptures(f)
	f.Close()
	if err != nil {
		return err
	}
	var flights []*fingerprint.Flight
	for i, d := range raw {
		fl, err := fingerprint.ParseFlight(d)
		if err != nil {
			return fmt.Errorf("flight %d: %w", i, err)
		}
		flights = append(flights, fl)
	}
	compiled, notes, err := fingerprint.CompileQUIC(p, flights)
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, "note:", n)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "compiled from %d first flights of %s\n", len(flights), header.Client)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", " ")
	if err := enc.Encode(compiled); err != nil {
		return err
	}
	if out == "" {
		_, err = os.Stdout.Write(buf.Bytes())
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}
