// Command cuven-nn inspects and checks tinynn model files (CVNN1).
//
//	cuven-nn dump   -site S FILE   print structure, bounds and metadata
//	cuven-nn verify -site S FILE   run every load-time check (what a device runs)
//	cuven-nn prove  -site S FILE   load, then enumerate a finite dense input box
//	                               (at most -max points, inputs on a -step grid)
//	                               and check every output against its bounds
//	cuven-nn bench  -site S FILE   time inference
//	cuven-nn verify --rebuild -all rebuild every shipped model from its seed and
//	                               data and compare it byte for byte with the
//	                               committed file (CI runs it on linux/amd64
//	                               and darwin/arm64; no model ships yet, so it
//	                               checks nothing until one does)
//
// The site names are those of tinynn.Site.String (test, shaper-select,
// throttle, release, trackerflow, names, tracker-names, selfcheck).
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/yujielab/cuven-vpn/core/tinynn"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "cuven-nn:", err)
		os.Exit(1)
	}
}

func parseSite(name string) (tinynn.Site, error) {
	for s := range tinynn.Site(32) {
		if s.String() == name {
			return s, nil
		}
	}
	return 0, fmt.Errorf("unknown site %q", name)
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: cuven-nn dump|verify|prove|bench -site S FILE")
	}
	cmd := args[0]
	if cmd == "verify" && len(args) > 1 && (args[1] == "--rebuild" || args[1] == "-rebuild") {
		return rebuildAll(args[2:], stdout)
	}
	flags := flag.NewFlagSet("cuven-nn "+cmd, flag.ContinueOnError)
	flags.SetOutput(stderr)
	siteName := flags.String("site", "", "the site the file is for (required)")
	step := flags.Int("step", 1, "prove: grid step in Q8 units")
	maxPoints := flags.Int64("max", 100_000_000, "prove: most input points to enumerate")
	iters := flags.Int("n", 20000, "bench: inferences")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if flags.NArg() != 1 || *siteName == "" {
		return errors.New("need -site and one FILE")
	}
	site, err := parseSite(*siteName)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(flags.Arg(0))
	if err != nil {
		return err
	}
	m, err := tinynn.Load(data, site)
	if err != nil {
		return err
	}
	digest := tinynn.Digest(data)
	switch cmd {
	case "verify":
		fmt.Fprintf(stdout, "ok %s %x (%d bytes, %d self-tests)\n", site, digest, len(data), len(m.Tests))
	case "dump":
		fmt.Fprintf(stdout, "site %s schema %d digest %x, %d bytes\n", site, m.Schema, digest, len(data))
		for i, l := range m.Layers {
			fmt.Fprintf(stdout, "layer %d: %d -> %d act %d shift %d sparse %v (max active %d) mask %v monotone %v\n",
				i, l.In, l.Out, l.Act, l.Shift, l.Sparse, l.MaxActive_, l.SignMask != nil, l.Monotone)
		}
		lo, hi := m.Bounds()
		for i := range lo {
			fmt.Fprintf(stdout, "output %d: proven [%d, %d], declared [%d, %d]\n", i, lo[i], hi[i], m.OutLo[i], m.OutHi[i])
		}
		fmt.Fprintf(stdout, "meta: %s\n", m.Meta)
	case "prove":
		return prove(m, *step, *maxPoints, stdout)
	case "bench":
		return bench(m, *iters, stdout)
	default:
		return fmt.Errorf("unknown command %q", cmd)
	}
	return nil
}

// prove enumerates the dense input box on a grid and checks every output
// against the declared bounds: the exhaustive proof for finite-domain models
// (DESIGN12 §3.2), complementing the interval bound checked at load.
func prove(m *tinynn.Model, step int, maxPoints int64, w io.Writer) error {
	if m.Layers[0].Sparse {
		return errors.New("prove enumerates dense input boxes; sparse models rely on the interval bound")
	}
	if step < 1 {
		return errors.New("-step must be positive")
	}
	in := m.Inputs()
	points := int64(1)
	for i := range in {
		n := (int64(m.Box.Hi[i])-int64(m.Box.Lo[i]))/int64(step) + 1
		if points > maxPoints/n {
			return fmt.Errorf("the box has more than %d points at step %d", maxPoints, step)
		}
		points *= n
	}
	x := append([]int16(nil), m.Box.Lo...)
	sc := m.NewScratch()
	out := make([]int32, m.Outputs())
	for count := int64(0); ; count++ {
		m.InferDense(sc, x, out)
		for o, v := range out {
			if v < m.OutLo[o] || v > m.OutHi[o] {
				return fmt.Errorf("input %v gives output %d = %d outside [%d, %d]", x, o, v, m.OutLo[o], m.OutHi[o])
			}
		}
		i := 0
		for ; i < in; i++ {
			if int(x[i])+step <= int(m.Box.Hi[i]) {
				x[i] += int16(step)
				break
			}
			x[i] = m.Box.Lo[i]
		}
		if i == in {
			fmt.Fprintf(w, "proved: %d points, every output inside its declared bounds\n", count+1)
			return nil
		}
	}
}

func bench(m *tinynn.Model, n int, w io.Writer) error {
	sc := m.NewScratch()
	out := make([]int32, m.Outputs())
	t := m.Tests[0]
	start := time.Now()
	for range n {
		if m.Layers[0].Sparse {
			m.InferSparse(sc, t.Active, out)
		} else {
			m.InferDense(sc, t.Dense, out)
		}
	}
	fmt.Fprintf(w, "%.0f ns per inference (%d runs)\n", float64(time.Since(start).Nanoseconds())/float64(n), n)
	return nil
}

// Shipped is one model the repository ships: its committed path (relative to
// the core directory), its site, and the function that rebuilds its exact
// bytes from the recorded seed and data. Trainers add an entry when a model
// first ships (DESIGN12 §3.2: CUVEN_*_REPRODUCE).
type Shipped struct {
	Path    string
	Site    tinynn.Site
	Rebuild func() ([]byte, error)
}

// shipped lists every tinynn model the product ships. It is empty until the
// first model passes its gate (U3, U7, U9b, U2 and the tracker scorer are not
// shipped yet).
var shipped []Shipped

// rebuildAll rebuilds every shipped model and compares it with the committed
// file; the root is the core directory (-root).
func rebuildAll(args []string, w io.Writer) error {
	flags := flag.NewFlagSet("cuven-nn verify --rebuild", flag.ContinueOnError)
	all := flags.Bool("all", false, "rebuild every shipped model")
	root := flags.String("root", ".", "the core directory")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !*all {
		return errors.New("verify --rebuild needs -all")
	}
	return rebuild(shipped, *root, w)
}

func rebuild(models []Shipped, root string, w io.Writer) error {
	for _, m := range models {
		want, err := os.ReadFile(filepath.Join(root, m.Path))
		if err != nil {
			return err
		}
		if _, err := tinynn.Load(want, m.Site); err != nil {
			return fmt.Errorf("%s: %w", m.Path, err)
		}
		got, err := m.Rebuild()
		if err != nil {
			return fmt.Errorf("%s: rebuild: %w", m.Path, err)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s: the rebuild differs (committed %x, rebuilt %x)", m.Path, tinynn.Digest(want), tinynn.Digest(got))
		}
		fmt.Fprintf(w, "rebuilt %s %x\n", m.Path, tinynn.Digest(want))
	}
	fmt.Fprintf(w, "%d shipped models rebuilt byte for byte\n", len(models))
	return nil
}
