//go:build advlab

// Command cuven-advlab drives the Adversary Lab (DESIGN15 WP0; build with -tags advlab). Every figure it prints is
// 「我们自己的分类器，不代表审查系统」.
//
//	cuven-advlab baseline [-out FILE]               compute the container baseline scorecard
//	cuven-advlab check -baseline FILE               recompute it and fail on a regression
//	cuven-advlab synth -model M -n N -seed S -out DIR   write synthetic traces
//	cuven-advlab pcap -port P -name NAME -in CAPTURE -out TRACE   reduce a lab capture to a trace
//	cuven-advlab classify -pos DIR -neg DIR         cross-validated AUC of the battery between two trace sets
//	cuven-advlab site -listen ADDR                  serve the tell check's decoy site over TLS on TCP (h2)
//	    [-features all|opening|first:K[,…]] [-window DUR] [-data]   feature sets (one line each), the first DUR of
//	                                                    each trace only, TCP segments without data dropped
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/advlab"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/capture"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/classify"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/scorecard"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-advlab:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: cuven-advlab baseline|check|synth|pcap|classify [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "baseline":
		path := fs.String("out", "", "file for the card (default standard output)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		card, err := advlab.Baseline()
		if err != nil {
			return err
		}
		w := out
		if *path != "" {
			f, err := os.Create(*path)
			if err != nil {
				return err
			}
			defer f.Close()
			w = f
		}
		return scorecard.Write(w, card)
	case "check":
		path := fs.String("baseline", "", "the committed baseline card")
		if err := fs.Parse(args[1:]); err != nil || *path == "" {
			return errors.New("check needs -baseline")
		}
		f, err := os.Open(*path)
		if err != nil {
			return err
		}
		defer f.Close()
		base, err := scorecard.Read(f)
		if err != nil {
			return err
		}
		card, err := advlab.Baseline()
		if err != nil {
			return err
		}
		problems := scorecard.Compare(base, card)
		for _, p := range problems {
			fmt.Fprintln(out, "REGRESSION", p)
		}
		if len(problems) > 0 {
			return fmt.Errorf("%d scorecard problem(s)", len(problems))
		}
		fmt.Fprintf(out, "%d rows, no regression (%s)\n", len(card.Rows), scorecard.LabLabel)
		return nil
	case "synth":
		model := fs.String("model", classify.SynthBrowse, "synthetic model")
		n := fs.Int("n", 10, "number of traces")
		seed := fs.Uint64("seed", 1, "seed")
		dir := fs.String("out", "", "output directory")
		if err := fs.Parse(args[1:]); err != nil || *dir == "" {
			return errors.New("synth needs -out")
		}
		if err := os.MkdirAll(*dir, 0o755); err != nil {
			return err
		}
		for i, t := range classify.Synthesize(*model, *n, *seed) {
			if err := writeTrace(filepath.Join(*dir, fmt.Sprintf("%04d.jsonl", i)), t); err != nil {
				return err
			}
		}
		return nil
	case "pcap":
		port := fs.Uint("port", 443, "the server port whose flows are kept")
		name := fs.String("name", "", "trace name")
		label := fs.String("label", "", "trace label")
		in := fs.String("in", "", "classic pcap capture of a scripted lab visit")
		outPath := fs.String("out", "", "trace file")
		if err := fs.Parse(args[1:]); err != nil || *in == "" || *outPath == "" || *name == "" || *port > 65535 {
			return errors.New("pcap needs -in, -out and -name")
		}
		f, err := os.Open(*in)
		if err != nil {
			return err
		}
		defer f.Close()
		t, err := capture.ReadPcap(f, uint16(*port), trace.Meta{Name: *name, Label: *label, Source: trace.SourceLab})
		if err != nil {
			return err
		}
		return writeTrace(*outPath, t)
	case "site":
		listen := fs.String("listen", "127.0.0.1:8443", "TCP address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return serveTellSite(*listen)
	case "classify":
		pos := fs.String("pos", "", "directory of positive traces")
		neg := fs.String("neg", "", "directory of negative traces")
		sets := fs.String("features", "all", "comma list: all (CUMUL, bursts, flow, opening), opening, first:K")
		window := fs.Duration("window", 0, "keep each trace's first DUR only (0: all of it)")
		dataOnly := fs.Bool("data", false, "drop TCP segments without data (ClassTCPControl)")
		if err := fs.Parse(args[1:]); err != nil || *pos == "" || *neg == "" {
			return errors.New("classify needs -pos and -neg")
		}
		p, err := readDir(*pos)
		if err != nil {
			return err
		}
		q, err := readDir(*neg)
		if err != nil {
			return err
		}
		p, q = trimTraces(p, *window, *dataOnly), trimTraces(q, *window, *dataOnly)
		for _, set := range strings.Split(*sets, ",") {
			features, err := featureSet(set)
			if err != nil {
				return err
			}
			name, r, err := classify.Best(classify.Samples(features, p, q), 5, 1000, 1)
			if err != nil {
				return err
			}
			label := ""
			if *sets != "all" {
				label = set + ": "
			}
			fmt.Fprintf(out, "%sAUC %.4f [%.4f, %.4f] n=%d (best: %s) — %s\n", label, r.AUC, r.Lo, r.Hi, r.N, name, scorecard.LabLabel)
		}
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func writeTrace(path string, t *trace.Trace) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := trace.Write(f, t); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func readDir(dir string) ([]*trace.Trace, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(paths) == 0 {
		return nil, fmt.Errorf("no traces in %s", dir)
	}
	var out []*trace.Trace
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		t, err := trace.Read(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, t)
	}
	return out, nil
}

// featureSet names a feature set: all (the default battery input), opening, or first:K (the opening's first K
// records: signed sizes and gaps).
func featureSet(name string) (classify.Features, error) {
	switch {
	case name == "all":
		return classify.Concat(classify.CUMUL, classify.Bursts, classify.Flow, classify.Opening), nil
	case name == "opening":
		return classify.Opening, nil
	case strings.HasPrefix(name, "first:"):
		k, err := strconv.Atoi(strings.TrimPrefix(name, "first:"))
		if err != nil || k < 1 || k > 1000 {
			return nil, fmt.Errorf("bad feature set %q", name)
		}
		return func(t *trace.Trace) []float64 {
			v := make([]float64, 2*k)
			for i, r := range t.Records {
				if i == k {
					break
				}
				v[i] = float64(r.Size) * float64(r.Dir)
				if i > 0 {
					v[k+i] = (r.T - t.Records[i-1].T).Seconds() * 1000
				}
			}
			return v
		}, nil
	}
	return nil, fmt.Errorf("unknown feature set %q", name)
}

// trimTraces keeps each trace's records within window (0: all) and, with dataOnly, drops TCP control records.
func trimTraces(in []*trace.Trace, window time.Duration, dataOnly bool) []*trace.Trace {
	if window == 0 && !dataOnly {
		return in
	}
	out := make([]*trace.Trace, 0, len(in))
	for _, t := range in {
		c := &trace.Trace{Meta: t.Meta}
		for _, r := range t.Records {
			if window > 0 && r.T > window {
				break
			}
			if dataOnly && r.Class == trace.ClassTCPControl {
				continue
			}
			c.Records = append(c.Records, r)
		}
		out = append(out, c)
	}
	return out
}

// tellSiteSeed and tellSiteName are the tell check's decoy site (core/wg TestSpeculativeOpeningTell serves the same
// site from its in-process relay).
const (
	tellSiteSeed = "cuven final tell check, fixed seed"
	tellSiteName = "relay.test"
)

// serveTellSite serves the tell check's site over TLS 1.3 on TCP (h2 and HTTP/1.1) with a fresh self-signed
// certificate for relay.test, until the process is stopped: the destination VLESS-Reality borrows, and what
// Chromium loads directly in the browser-over-TCP arm.
func serveTellSite(listen string) error {
	site, err := cuventransport.GenerateDecoySite(cuventransport.V2Seed(tellSiteSeed), time.Unix(1_700_000_000, 0))
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: tellSiteName},
		DNSNames: []string{tellSiteName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:    listen,
		Handler: site.Handler(),
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"},
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	return server.ListenAndServeTLS("", "")
}
