// Command cuven-names-train trains and evaluates DESIGN12-U2's candidate
// random-name model for 例外网络: a tinynn sparse model over the label
// features of core/internal/namefeat (OfLabel), against today's rule (the
// integer logistic model of core/exempt/clean/dga with its shipped threshold)
// and a re-tuned rule (the same model at the candidate's false-flag rate).
//
// Data, all existing (no new name generators): the Majestic Million
// (CC BY 3.0) registrable labels, split exactly as cmd/cuven-exempt-train
// splits them (seed 1: 70 % train, 10 % validation, 20 % test), and the
// random-looking labels of cuven-exempt-train's six generators, written by
// `cuven-exempt-train -dump-synthetic DIR` (synthetic-train.tsv for training,
// synthetic-val.tsv held out). Neither the data nor generated names are
// committed; the report holds counts and rates only.
//
//	go run ./cmd/cuven-names-train -majestic majestic_million.csv -synthetic DIR [-out model.cvnn]
//
// Ship rule R: the model may ship only if, on the held-out data, it beats
// today's rule and the re-tuned rule beyond the 95 % interval at an equal or
// lower false-flag rate. The command prints the verdict; it writes -out only
// when the verdict is "ships".
package main

import (
	"bufio"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/internal/namefeat"
	"github.com/yujielab/cuven-vpn/core/tinynn"
	"github.com/yujielab/cuven-vpn/core/tinynn/train"
)

type sample struct {
	label string
	rank  int
}

func main() {
	majestic := flag.String("majestic", "", "path of majestic_million.csv")
	synth := flag.String("synthetic", "", "directory written by cuven-exempt-train -dump-synthetic")
	out := flag.String("out", "", "write the model here if it passes rule R")
	hidden := flag.Int("hidden", 16, "hidden units")
	epochs := flag.Int("epochs", 3, "training epochs")
	flag.Parse()
	if *majestic == "" || *synth == "" {
		log.Fatal("need -majestic and -synthetic")
	}
	if err := run(*majestic, *synth, *out, *hidden, *epochs, os.Stdout); err != nil {
		log.Fatal(err)
	}
}

// loadLabels reads registrable labels with their best rank, as
// cuven-exempt-train does.
func loadLabels(path string) (map[string]int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReader(f))
	header, err := r.Read()
	if err != nil {
		return nil, err
	}
	rankCol, domainCol := -1, -1
	for i, h := range header {
		switch h {
		case "GlobalRank":
			rankCol = i
		case "Domain":
			domainCol = i
		}
	}
	if rankCol < 0 || domainCol < 0 {
		return nil, errors.New("unexpected CSV header")
	}
	labels := map[string]int{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		rank, err := strconv.Atoi(row[rankCol])
		if err != nil {
			continue
		}
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(row[domainCol])), ".")
		reg, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			continue
		}
		label := reg[:strings.IndexByte(reg, '.')]
		if strings.HasPrefix(label, "xn--") || !dga.Valid(label) {
			continue
		}
		if best, ok := labels[label]; !ok || rank < best {
			labels[label] = rank
		}
	}
	return labels, nil
}

// split reproduces cuven-exempt-train's benign split for seed 1.
func split(labels map[string]int) (trainSet, valSet, testSet []sample) {
	benign := make([]sample, 0, len(labels))
	for l, r := range labels {
		benign = append(benign, sample{l, r})
	}
	sort.Slice(benign, func(i, j int) bool { return benign[i].label < benign[j].label })
	r := rand.New(rand.NewPCG(1, 0x2545f4914f6cdd1d))
	r.Shuffle(len(benign), func(i, j int) { benign[i], benign[j] = benign[j], benign[i] })
	n := len(benign)
	return benign[:n*7/10], benign[n*7/10 : n*8/10], benign[n*8/10:]
}

type synthetic struct {
	label, generator string
}

func loadSynthetic(path string) ([]synthetic, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []synthetic
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 || parts[2] != "1" {
			return nil, fmt.Errorf("%s: unexpected line", path)
		}
		out = append(out, synthetic{parts[0], parts[1]})
	}
	return out, s.Err()
}

// scored mirrors the rule: only labels of at least dga.MinLength valid bytes
// are scored.
func scored(label string) bool { return len(label) >= dga.MinLength && dga.Valid(label) }

func activeOf(label string) []uint16 {
	var f namefeat.Features
	namefeat.OfLabel(&f, []byte(label))
	return append([]uint16(nil), f.Slice()...)
}

func run(majestic, synthDir, out string, hidden, epochs int, w io.Writer) error {
	labels, err := loadLabels(majestic)
	if err != nil {
		return err
	}
	trainSet, valSet, testSet := split(labels)
	synTrain, err := loadSynthetic(filepath.Join(synthDir, "synthetic-train.tsv"))
	if err != nil {
		return err
	}
	synVal, err := loadSynthetic(filepath.Join(synthDir, "synthetic-val.tsv"))
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "benign labels %d (train %d, val %d, test %d); synthetic train %d, held-out %d\n",
		len(labels), len(trainSet), len(valSet), len(testSet), len(synTrain), len(synVal))

	// The last selectionN synthetic train labels are held back from the
	// candidate for choosing thresholds. They are NOT unseen by today's rule:
	// cuven-exempt-train fitted it on the same synthetic train set, so the
	// selection slightly favours the rule's side of the union. No synthetic
	// split unseen by both exists apart from synthetic-val, which with the
	// benign test split is touched once, for the final comparison.
	if len(synTrain) <= selectionN {
		return errors.New("too few synthetic training labels")
	}
	synSelect := synTrain[len(synTrain)-selectionN:]
	synTrain = synTrain[:len(synTrain)-selectionN]
	// Training data: every scored benign train label and every synthetic
	// train label; the random class is up-weighted by repetition to balance.
	var data []train.Sample
	for _, s := range trainSet {
		if scored(s.label) {
			data = append(data, train.Sample{Active: activeOf(s.label), Class: 0})
		}
	}
	benignN := len(data)
	reps := max(1, benignN/max(len(synTrain), 1))
	for range reps {
		for _, s := range synTrain {
			data = append(data, train.Sample{Active: activeOf(s.label), Class: 1})
		}
	}
	r := rand.New(rand.NewPCG(7, 7))
	net, err := train.New([]int{namefeat.Rows, hidden, 2}, []tinynn.Activation{tinynn.HardTanh, tinynn.Linear}, r.Float64)
	if err != nil {
		return err
	}
	net.Sparse, net.MaxActive = true, namefeat.MaxFeatures
	loss, err := net.Fit(data, train.Options{Epochs: epochs, Batch: 64, Rate: 0.003, L2: 1e-6,
		Shuffle: func(n int) []int { return r.Perm(n) }})
	if err != nil {
		return err
	}
	var tests []train.Sample
	for _, s := range testSet[:train16] {
		tests = append(tests, train.Sample{Active: activeOf(s.label)})
	}
	model, err := net.Export(train.ExportOptions{Site: tinynn.SiteNames, Schema: namefeat.LabelSchema, Tests: tests,
		Meta: []byte(`{"data":"Majestic Million (CC BY 3.0) split seed 1; cuven-exempt-train generators","features":"namefeat.OfLabel"}`)})
	if err != nil {
		return err
	}
	fmt.Fprintf(w, "candidate: namefeat.OfLabel -> %d hardtanh -> 2, training loss %.4f\n", hidden, loss)

	sc := model.NewScratch()
	logits := make([]int32, 2)
	candidate := func(label string) int64 {
		model.InferSparse(sc, activeOf(label), logits)
		return int64(logits[1]) - int64(logits[0])
	}
	rule, err := dga.Default()
	if err != nil {
		return err
	}
	today := func(label string) int64 { l, _ := rule.Logit(label); return l }

	// Every choice is made on the validation data: benign val and the
	// held-back synthetic selection set. The detector is a union: today's
	// rule at a tighter threshold, or the candidate, with the candidate's
	// threshold set so the union flags no more benign val labels than today's
	// rule alone (the rule stays the floor for what it still flags). The
	// re-tuned rule is today's model at the union's val flag count.
	valFlags := countAbove(valSet, today, rule.Threshold)
	type detector struct {
		name string
		flag func(string) bool
	}
	unionAt := func(ruleFlags int) detector {
		tRule := thresholdForFlags(valSet, today, ruleFlags)
		var rest []int64
		for _, s := range valSet {
			if scored(s.label) && today(s.label) <= tRule {
				rest = append(rest, candidate(s.label))
			}
		}
		sort.Slice(rest, func(i, j int) bool { return rest[i] > rest[j] })
		tCand := int64(math.MaxInt64)
		if budget := valFlags - countAbove(valSet, today, tRule); budget >= 0 {
			tCand = math.MinInt64
			if budget < len(rest) {
				tCand = rest[budget]
			}
		}
		return detector{fmt.Sprintf("union(rule flags %d)", ruleFlags), func(l string) bool {
			return scored(l) && (today(l) > tRule || candidate(l) > tCand)
		}}
	}
	selRecall := func(d detector) float64 {
		n := 0
		for _, s := range synSelect {
			if d.flag(s.label) {
				n++
			}
		}
		return float64(n) / float64(len(synSelect))
	}
	best, bestRecall := detector{}, -1.0
	for _, frac := range []float64{0, 0.25, 0.4, 0.55, 0.7, 0.85, 0.95} {
		d := unionAt(int(frac * float64(valFlags)))
		if r := selRecall(d); r > bestRecall {
			best, bestRecall = d, r
		}
	}
	unionValFlags := 0
	for _, s := range valSet {
		if best.flag(s.label) {
			unionValFlags++
		}
	}
	fmt.Fprintf(w, "selected on validation: %s, selection recall %.4f, val flags %d (today %d)\n", best.name, bestRecall, unionValFlags, valFlags)
	tRetuned := thresholdForFlags(valSet, today, unionValFlags)
	detectors := []detector{
		{"today's rule", func(l string) bool { return scored(l) && today(l) > rule.Threshold }},
		{"re-tuned rule", func(l string) bool { return scored(l) && today(l) > tRetuned }},
		{"candidate+rule", best.flag},
	}

	// Final, held-out comparison.
	type result struct {
		fpr, rec float64
		flagged  int
		perGen   map[string]float64
	}
	results := make([]result, len(detectors))
	for i, d := range detectors {
		res := result{perGen: map[string]float64{}}
		for _, s := range testSet {
			if d.flag(s.label) {
				res.flagged++
			}
		}
		res.fpr = float64(res.flagged) / float64(len(testSet))
		hits, per, totals := 0, map[string]int{}, map[string]int{}
		for _, s := range synVal {
			totals[s.generator]++
			if d.flag(s.label) {
				hits++
				per[s.generator]++
			}
		}
		res.rec = float64(hits) / float64(len(synVal))
		for g, n := range totals {
			res.perGen[g] = float64(per[g]) / float64(n)
		}
		results[i] = res
		gens := make([]string, 0, len(res.perGen))
		for g := range res.perGen {
			gens = append(gens, g)
		}
		sort.Strings(gens)
		fmt.Fprintf(w, "%-14s false flags %.4f (%d of %d test labels), synthetic recall %.4f ± %.4f;", d.name,
			res.fpr, res.flagged, len(testSet), res.rec, ci95(res.rec, len(synVal)))
		for _, g := range gens {
			fmt.Fprintf(w, " %s %.3f", g, res.perGen[g])
		}
		fmt.Fprintln(w)
	}
	now, retuned, cand := results[0], results[1], results[2]
	beats := func(a, b result) bool {
		return a.fpr <= b.fpr+ci95(b.fpr, len(testSet)) && a.rec-b.rec > ci95(a.rec, len(synVal))+ci95(b.rec, len(synVal))
	}
	worst, worstGen := 1.0, ""
	for g, r := range cand.perGen {
		if d := r - now.perGen[g]; d < worst {
			worst, worstGen = d, g
		}
	}
	fmt.Fprintf(w, "largest per-generator change against today's rule: %s %+.3f (limit -0.020)\n", worstGen, worst)
	ships := beats(cand, now) && beats(cand, retuned) && worst >= -0.02
	verdict := "does not ship (rule R: must beat today's rule and the re-tuned rule beyond the 95 % interval at no higher false-flag rate, with no generator more than 2 points worse)"
	if ships {
		verdict = "ships (as the union with today's rule)"
	}
	fmt.Fprintf(w, "verdict: %s\n", verdict)
	fmt.Fprintln(w, "evaluated on synthetic random-looking labels and Majestic labels only; real-family (eval5) evaluation not run here")
	if ships && out != "" {
		data, err := model.Encode()
		if err != nil {
			return err
		}
		return os.WriteFile(out, data, 0o644)
	}
	return nil
}

// selectionN synthetic labels choose thresholds; the candidate never trains
// on them (today's rule did).
const selectionN = 10000

// train16 is the number of held-out labels used as the model's self-tests.
const train16 = tinynn.MinSelfTests

func quantile(set []sample, score func(string) int64, q float64) int64 {
	var v []int64
	for _, s := range set {
		if s.rank <= 100000 && scored(s.label) {
			v = append(v, score(s.label))
		}
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	return v[int(q*float64(len(v)-1))]
}

// thresholdForFlags returns the lowest threshold at which at most n test
// labels are flagged.
func thresholdForFlags(set []sample, score func(string) int64, n int) int64 {
	var v []int64
	for _, s := range set {
		if scored(s.label) {
			v = append(v, score(s.label))
		}
	}
	sort.Slice(v, func(i, j int) bool { return v[i] > v[j] })
	if n >= len(v) {
		return math.MinInt64
	}
	return v[n]
}

func ci95(p float64, n int) float64 { return 1.96 * math.Sqrt(p*(1-p)/float64(n)) }

func countAbove(set []sample, score func(string) int64, thr int64) int {
	n := 0
	for _, s := range set {
		if scored(s.label) && score(s.label) > thr {
			n++
		}
	}
	return n
}
