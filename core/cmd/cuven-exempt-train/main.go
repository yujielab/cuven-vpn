// Command cuven-exempt-train builds the 例外网络 cleaner's bundled data from the Majestic Million list (CC BY 3.0,
// https://majestic.com/reports/majestic-million): the random-name (DGA) model of core/exempt/clean/dga and the
// well-known domain list of core/exempt/clean. Benign training labels are the registrable labels of the list; the
// random-looking class comes from six synthetic generators written for this tool (no malware code or samples).
//
//	go run ./cmd/cuven-exempt-train -majestic majestic_million.csv
//
// The output is deterministic for a given input file and seed.
package main

import (
	"encoding/csv"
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
)

const (
	trainSteps   = 600
	learningRate = 0.5
	l2           = 1e-4
	syntheticN   = 70000
	syntheticVal = 10000
	wellKnownN   = 5000
)

func main() {
	majestic := flag.String("majestic", "", "path of majestic_million.csv")
	modelOut := flag.String("model", "exempt/clean/dga/model.bin", "where to write the model")
	listOut := flag.String("wellknown", "exempt/clean/data/wellknown.txt", "where to write the well-known list")
	seed := flag.Uint64("seed", 1, "seed of the split and the generators")
	dump := flag.String("dump-synthetic", "", "write the six generators' training and validation labels to this directory and exit")
	confusables := flag.String("confusables", "", "path of Unicode's confusables.txt: write only the UTS #39 skeleton table")
	flag.Parse()
	if *dump != "" {
		train, val, err := dumpSynthetic(*dump, *seed)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("wrote %d training and %d validation labels\n", train, val)
		return
	}
	if *confusables != "" {
		src, err := os.Open(*confusables)
		if err != nil {
			log.Fatal(err)
		}
		defer src.Close()
		table, n, err := buildConfusables(src)
		if err != nil {
			log.Fatal(err)
		}
		if err := writeFile(confusablesOut, table); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%d mappings, %d bytes\n", n, len(table))
		return
	}
	if *majestic == "" {
		log.Fatal("missing -majestic")
	}
	data, err := load(*majestic)
	if err != nil {
		log.Fatal(err)
	}
	model, report := train(data, *seed)
	encoded, err := model.MarshalBinary()
	if err != nil {
		log.Fatal(err)
	}
	if err := writeFile(*modelOut, encoded); err != nil {
		log.Fatal(err)
	}
	if err := writeFile(*listOut, []byte(wellKnownList(data))); err != nil {
		log.Fatal(err)
	}
	fmt.Print(report)
}

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

type corpus struct {
	labels  map[string]int // registrable label -> best rank
	regRank map[string]int // registrable domain -> best rank
	rows    int
}

func load(path string) (*corpus, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	reader := csv.NewReader(file)
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	rankColumn, domainColumn := -1, -1
	for i, name := range header {
		switch name {
		case "GlobalRank":
			rankColumn = i
		case "Domain":
			domainColumn = i
		}
	}
	if rankColumn < 0 || domainColumn < 0 {
		return nil, fmt.Errorf("unexpected CSV header")
	}
	c := &corpus{labels: map[string]int{}, regRank: map[string]int{}}
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		c.rows++
		rank, err := strconv.Atoi(row[rankColumn])
		if err != nil {
			continue
		}
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(row[domainColumn])), ".")
		registrable, err := publicsuffix.EffectiveTLDPlusOne(domain)
		if err != nil {
			continue
		}
		if best, ok := c.regRank[registrable]; !ok || rank < best {
			c.regRank[registrable] = rank
		}
		label := registrable[:strings.IndexByte(registrable, '.')]
		if strings.HasPrefix(label, "xn--") || !dga.Valid(label) {
			continue
		}
		if best, ok := c.labels[label]; !ok || rank < best {
			c.labels[label] = rank
		}
	}
	return c, nil
}

type sample struct {
	label string
	rank  int
}

const (
	letters    = "abcdefghijklmnopqrstuvwxyz"
	digits     = "0123456789"
	hexDigits  = "0123456789abcdef"
	consonants = "bcdfghjklmnpqrstvwxz"
	vowels     = "aeiou"
)

func pick(r *rand.Rand, set string) byte { return set[r.IntN(len(set))] }

func randomString(r *rand.Rand, set string, minLen, maxLen int) string {
	n := minLen + r.IntN(maxLen-minLen+1)
	b := make([]byte, n)
	for i := range b {
		b[i] = pick(r, set)
	}
	return string(b)
}

// synthetic returns random-looking labels from six generators: letters, letters and digits, hex, consonant-vowel
// syllables, letters with a digit suffix, and base32.
func synthetic(seed uint64, count int) []string {
	r := rand.New(rand.NewPCG(seed, 0x9e3779b97f4a7c15))
	out := make([]string, count)
	for i := range out {
		switch i % 6 {
		case 0:
			out[i] = randomString(r, letters, 8, 24)
		case 1:
			out[i] = randomString(r, letters+digits, 8, 24)
		case 2:
			out[i] = randomString(r, hexDigits, 10, 32)
		case 3:
			target := 8 + r.IntN(9)
			var b strings.Builder
			for b.Len() < target {
				b.WriteByte(pick(r, consonants))
				b.WriteByte(pick(r, vowels))
				if r.Float64() < 0.3 {
					b.WriteByte(pick(r, consonants))
				}
			}
			out[i] = b.String()
		case 4:
			out[i] = randomString(r, letters, 6, 12) + randomString(r, digits, 2, 4)
		default:
			n := 16
			if r.IntN(2) == 1 {
				n = 26
			}
			out[i] = randomString(r, letters+"234567", n, n)
		}
	}
	return out
}

func train(c *corpus, seed uint64) (*dga.Model, string) {
	benign := make([]sample, 0, len(c.labels))
	for label, rank := range c.labels {
		benign = append(benign, sample{label, rank})
	}
	sort.Slice(benign, func(i, j int) bool { return benign[i].label < benign[j].label })
	r := rand.New(rand.NewPCG(seed, 0x2545f4914f6cdd1d))
	r.Shuffle(len(benign), func(i, j int) { benign[i], benign[j] = benign[j], benign[i] })
	n := len(benign)
	trainSet, valSet, testSet := benign[:n*7/10], benign[n*7/10:n*8/10], benign[n*8/10:]
	dgaTrain, dgaVal := synthetic(seed+1, syntheticN), synthetic(seed+2, syntheticVal)

	model := &dga.Model{}
	index := func(c byte) int { return strings.IndexByte(dga.Alphabet, c) }
	// Bigram NLL with add-one smoothing, quantized ×8 into 0–127.
	var bigram [dga.V][dga.V]float64
	for i := range bigram {
		for j := range bigram[i] {
			bigram[i][j] = 1
		}
	}
	var trigram = make(map[[3]int]float64)
	var trigramPrefix = make(map[[2]int]float64)
	for _, s := range trainSet {
		padded := "^" + s.label + "$"
		for i := 0; i+1 < len(padded); i++ {
			bigram[index(padded[i])][index(padded[i+1])]++
		}
		padded = "^^" + s.label + "$"
		for i := 0; i+2 < len(padded); i++ {
			key := [3]int{index(padded[i]), index(padded[i+1]), index(padded[i+2])}
			trigram[key]++
			trigramPrefix[[2]int{key[0], key[1]}]++
		}
	}
	for i := range bigram {
		var row float64
		for _, v := range bigram[i] {
			row += v
		}
		for j, v := range bigram[i] {
			q := math.Round(-math.Log(v/row) * 8)
			model.Bigram[i*dga.V+j] = uint8(min(max(q, 0), 127))
		}
	}
	for a := 0; a < dga.V; a++ {
		for b := 0; b < dga.V; b++ {
			for cc := 0; cc < dga.V; cc++ {
				p := (trigram[[3]int{a, b, cc}] + 0.1) / (trigramPrefix[[2]int{a, b}] + 0.1*float64(dga.V))
				q := math.Round(-math.Log(p) * 16)
				model.Trigram[(a*dga.V+b)*dga.V+cc] = uint8(min(q, 255))
			}
		}
	}

	// Features and class-balanced logistic regression on standardized features.
	var rows [][dga.FeatureCount]float64
	var labels []float64
	for _, s := range trainSet {
		rows = append(rows, toFloat(model.Features(s.label)))
		labels = append(labels, 0)
	}
	for _, label := range dgaTrain {
		rows = append(rows, toFloat(model.Features(label)))
		labels = append(labels, 1)
	}
	var mean, scale [dga.FeatureCount]float64
	for _, row := range rows {
		for i, v := range row {
			mean[i] += v
		}
	}
	for i := range mean {
		mean[i] /= float64(len(rows))
	}
	for _, row := range rows {
		for i, v := range row {
			scale[i] += (v - mean[i]) * (v - mean[i])
		}
	}
	for i := range scale {
		scale[i] = math.Sqrt(scale[i]/float64(len(rows))) + 1e-9
	}
	positive := float64(syntheticN) / float64(len(rows))
	weight := [2]float64{0.5 / (1 - positive), 0.5 / positive}
	var w [dga.FeatureCount]float64
	var bias float64
	z := make([][dga.FeatureCount]float64, len(rows))
	for k, row := range rows {
		for i, v := range row {
			z[k][i] = (v - mean[i]) / scale[i]
		}
	}
	for range trainSteps {
		var gradient [dga.FeatureCount]float64
		var gradientBias float64
		for k := range z {
			logit := bias
			for i := range w {
				logit += w[i] * z[k][i]
			}
			p := 1 / (1 + math.Exp(-logit))
			g := (p - labels[k]) * weight[int(labels[k])]
			for i := range w {
				gradient[i] += g * z[k][i]
			}
			gradientBias += g
		}
		for i := range w {
			w[i] -= learningRate * (gradient[i]/float64(len(z)) + l2*w[i])
		}
		bias -= learningRate * gradientBias / float64(len(z))
	}
	intercept := bias
	for i := range w {
		raw := w[i] / scale[i]
		model.Coefficients[i] = int64(math.Round(raw * 65536))
		intercept -= raw * mean[i]
	}
	model.Intercept = int64(math.Round(intercept * 65536))
	model.Weights, model.Means, model.Scales = w, mean, scale

	// Threshold: the 99.5th percentile of logits on top-100k validation labels long enough to score.
	var validation []int64
	for _, s := range valSet {
		if s.rank > 100000 {
			continue
		}
		if logit, ok := model.Logit(s.label); ok {
			validation = append(validation, logit)
		}
	}
	sort.Slice(validation, func(i, j int) bool { return validation[i] < validation[j] })
	model.Threshold = validation[int(0.995*float64(len(validation)-1))]

	// Offline evaluation.
	flagged := func(label string) bool {
		logit, ok := model.Logit(label)
		return ok && logit > model.Threshold
	}
	var testFlagged, testScored int
	for _, s := range testSet {
		if _, ok := model.Logit(s.label); ok {
			testScored++
			if flagged(s.label) {
				testFlagged++
			}
		}
	}
	var dgaFlagged int
	for _, label := range dgaVal {
		if flagged(label) {
			dgaFlagged++
		}
	}
	benignFPR := float64(testFlagged) / float64(len(testSet))
	recall := float64(dgaFlagged) / float64(len(dgaVal))
	model.Meta = map[string]any{
		"data":              "Majestic Million (CC BY 3.0), registrable labels",
		"rows":              c.rows,
		"benignLabels":      n,
		"seed":              seed,
		"benignTestFPR":     round4(benignFPR),
		"benignTestScored":  testScored,
		"syntheticRecall":   round4(recall),
		"weights":           w,
		"thresholdQuantile": 0.995,
	}
	report := fmt.Sprintf("benign labels %d (train %d, val %d, test %d)\nthreshold %d\nbenign test FPR %.4f (all labels), scored %d\nsynthetic validation recall %.4f\nstandardized weights %v\n",
		n, len(trainSet), len(valSet), len(testSet), model.Threshold, benignFPR, testScored, recall, w)
	return model, report
}

func toFloat(f [dga.FeatureCount]int64) [dga.FeatureCount]float64 {
	var out [dga.FeatureCount]float64
	for i, v := range f {
		out[i] = float64(v)
	}
	return out
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

// wellKnownList returns the top registrable domains, one per line, with an attribution header.
func wellKnownList(c *corpus) string {
	type entry struct {
		domain string
		rank   int
	}
	entries := make([]entry, 0, len(c.regRank))
	for domain, rank := range c.regRank {
		entries = append(entries, entry{domain, rank})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].rank != entries[j].rank {
			return entries[i].rank < entries[j].rank
		}
		return entries[i].domain < entries[j].domain
	})
	var b strings.Builder
	b.WriteString("# Well-known registrable domains: the top of the Majestic Million list (CC BY 3.0,\n")
	b.WriteString("# https://majestic.com/reports/majestic-million), generated by cmd/cuven-exempt-train. Used to skip the\n")
	b.WriteString("# random-name model and as look-alike and typo targets.\n")
	for i, e := range entries {
		if i == wellKnownN {
			break
		}
		b.WriteString(e.domain)
		b.WriteByte('\n')
	}
	return b.String()
}
