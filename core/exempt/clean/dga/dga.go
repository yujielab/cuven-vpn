// Package dga scores how much a domain label looks randomly generated (DESIGN6-capture §7.4): a logistic model over
// ten integer features, including character bigram and trigram likelihoods under benign names. Scoring is integer
// only (fixed point), deterministic and platform independent. The model is trained offline by
// cmd/cuven-exempt-train and embedded here.
package dga

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"sync"
)

// Alphabet of the n-gram tables: label boundaries, hyphen, digits and lowercase letters.
const Alphabet = "^$-0123456789abcdefghijklmnopqrstuvwxyz"

// V is the alphabet size.
const V = len(Alphabet)

// MinLength is the shortest label the model scores.
const MinLength = 8

// FeatureCount is the number of model features.
const FeatureCount = 10

// rareBigram is the quantized bigram NLL above which a bigram counts as rare.
const rareBigram = 48

// Feature names, in order; the cleaner names the strongest one in its explanation.
var FeatureNames = [FeatureCount]string{
	"length", "entropy", "digitRatio", "vowelRatio", "consonantRun",
	"bigramNLL", "rareBigrams", "hyphens", "digitSwitches", "trigramNLL",
}

// Model is a trained scorer.
type Model struct {
	Bigram  [V * V]uint8
	Trigram [V * V * V]uint8
	// Coefficients and Intercept are fixed point (×65536) in raw feature units; Threshold is the logit above which
	// a label is flagged.
	Coefficients [FeatureCount]int64
	Intercept    int64
	Threshold    int64
	// Weights are the standardized weights, Means and Scales the feature statistics, for explanations.
	Weights [FeatureCount]float64
	Means   [FeatureCount]float64
	Scales  [FeatureCount]float64
	// Meta describes the training data and the offline evaluation.
	Meta map[string]any
}

var index = func() [256]int8 {
	var table [256]int8
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < V; i++ {
		table[Alphabet[i]] = int8(i)
	}
	return table
}()

// Valid reports whether label uses only the model's alphabet (no boundary marks).
func Valid(label string) bool {
	if label == "" {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if index[c] < 3 && c != '-' {
			return false
		}
	}
	return true
}

// entropyTable[c] = round(4096 · c · log2 c).
var entropyTable = func() [64]int64 {
	var table [64]int64
	for c := 1; c < 64; c++ {
		table[c] = int64(math.Round(4096 * float64(c) * math.Log2(float64(c))))
	}
	return table
}()

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' }
func isVowel(c byte) bool  { return c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' }

// Features computes the ten integer features of a valid label (see FeatureNames).
func (m *Model) Features(label string) [FeatureCount]int64 {
	n := int64(len(label))
	var f [FeatureCount]int64
	f[0] = n
	var counts [256]int
	var digits, letters, vowels, hyphens, switches int64
	run, best := int64(0), int64(0)
	for i := 0; i < len(label); i++ {
		c := label[i]
		counts[c]++
		switch {
		case isDigit(c):
			digits++
		case isLetter(c):
			letters++
			if isVowel(c) {
				vowels++
			}
		case c == '-':
			hyphens++
		}
		if isLetter(c) && !isVowel(c) && c != 'y' {
			run++
			best = max(best, run)
		} else {
			run = 0
		}
		if i > 0 && isDigit(label[i-1]) != isDigit(c) {
			switches++
		}
	}
	entropy := entropyTable[min(n, 63)]
	if n > 63 {
		entropy = int64(math.Round(4096 * float64(n) * math.Log2(float64(n))))
	}
	for _, c := range counts {
		if c > 0 {
			entropy -= entropyTable[min(c, 63)]
		}
	}
	f[1] = entropy / n
	f[2] = digits * 1024 / n
	if letters > 0 {
		f[3] = vowels * 1024 / letters
	}
	f[4] = best
	var bigramSum, rare int64
	previous := int(index['^'])
	for i := 0; i <= len(label); i++ {
		next := int(index['$'])
		if i < len(label) {
			next = int(index[label[i]])
		}
		q := int64(m.Bigram[previous*V+next])
		bigramSum += q
		if q > rareBigram {
			rare++
		}
		previous = next
	}
	f[5] = bigramSum * 1024 / (n + 1)
	f[6] = rare * 1024 / (n + 1)
	f[7] = hyphens
	f[8] = switches * 1024 / n
	var trigramSum int64
	a, b := int(index['^']), int(index['^'])
	for i := 0; i <= len(label); i++ {
		c := int(index['$'])
		if i < len(label) {
			c = int(index[label[i]])
		}
		trigramSum += int64(m.Trigram[(a*V+b)*V+c])
		a, b = b, c
	}
	f[9] = trigramSum * 1024 / (n + 1)
	return f
}

// Logit returns the fixed-point logit of a label; ok is false when the label is too short or not in the alphabet.
func (m *Model) Logit(label string) (int64, bool) {
	if len(label) < MinLength || !Valid(label) {
		return 0, false
	}
	f := m.Features(label)
	logit := m.Intercept
	for i := range f {
		logit += m.Coefficients[i] * f[i]
	}
	return logit, true
}

// Flag reports whether a label looks randomly generated, and the feature that contributes most to that verdict.
func (m *Model) Flag(label string) (bool, string) {
	logit, ok := m.Logit(label)
	if !ok || logit <= m.Threshold {
		return false, ""
	}
	f := m.Features(label)
	strongest, best := 0, math.Inf(-1)
	for i := range f {
		if m.Scales[i] == 0 {
			continue
		}
		contribution := m.Weights[i] * (float64(f[i]) - m.Means[i]) / m.Scales[i]
		if contribution > best {
			strongest, best = i, contribution
		}
	}
	return true, FeatureNames[strongest]
}

// Encoding: "CXDGA1" magic, bigram table, trigram table, then little-endian int64 coefficients, intercept and
// threshold, then float64 weights, means and scales, then a JSON object with the metadata.
const magic = "CXDGA1"

// MarshalBinary encodes the model.
func (m *Model) MarshalBinary() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(magic)
	buf.Write(m.Bigram[:])
	buf.Write(m.Trigram[:])
	for _, v := range m.Coefficients {
		_ = binary.Write(&buf, binary.LittleEndian, v)
	}
	_ = binary.Write(&buf, binary.LittleEndian, m.Intercept)
	_ = binary.Write(&buf, binary.LittleEndian, m.Threshold)
	for _, set := range [][FeatureCount]float64{m.Weights, m.Means, m.Scales} {
		for _, v := range set {
			_ = binary.Write(&buf, binary.LittleEndian, v)
		}
	}
	meta, err := json.Marshal(m.Meta)
	if err != nil {
		return nil, err
	}
	buf.Write(meta)
	return buf.Bytes(), nil
}

var errModel = errors.New("invalid DGA model")

// UnmarshalBinary decodes a model.
func (m *Model) UnmarshalBinary(data []byte) error {
	if !bytes.HasPrefix(data, []byte(magic)) {
		return errModel
	}
	r := bytes.NewReader(data[len(magic):])
	if n, err := r.Read(m.Bigram[:]); err != nil || n != len(m.Bigram) {
		return errModel
	}
	if n, err := r.Read(m.Trigram[:]); err != nil || n != len(m.Trigram) {
		return errModel
	}
	for i := range m.Coefficients {
		if binary.Read(r, binary.LittleEndian, &m.Coefficients[i]) != nil {
			return errModel
		}
	}
	if binary.Read(r, binary.LittleEndian, &m.Intercept) != nil || binary.Read(r, binary.LittleEndian, &m.Threshold) != nil {
		return errModel
	}
	for _, set := range []*[FeatureCount]float64{&m.Weights, &m.Means, &m.Scales} {
		for i := range set {
			if binary.Read(r, binary.LittleEndian, &set[i]) != nil {
				return errModel
			}
		}
	}
	rest := make([]byte, r.Len())
	_, _ = r.Read(rest)
	m.Meta = map[string]any{}
	if len(rest) > 0 && json.Unmarshal(rest, &m.Meta) != nil {
		return errModel
	}
	return nil
}

// encodedSize is the size of an encoding without its metadata; MaxMetaSize bounds the metadata.
const (
	encodedSize = len(magic) + V*V + V*V*V + (FeatureCount+2)*8 + 3*FeatureCount*8
	MaxMetaSize = 64 << 10
)

// Bounds on a model's fixed-point parameters (DESIGN12-U2): with features below 2^17 and ten of them, the logit
// stays far inside int64.
const (
	MaxCoefficient = 1 << 24
	MaxThreshold   = 1 << 40
)

// Load decodes and checks an encoded model, such as the domain-risk module's model.bin: the exact layout, at most
// MaxMetaSize bytes of metadata, coefficients and intercept within ±MaxCoefficient, a threshold within
// ±MaxThreshold, and finite weights, means and scales with no negative scale.
func Load(data []byte) (*Model, error) {
	if len(data) < encodedSize || len(data) > encodedSize+MaxMetaSize {
		return nil, errModel
	}
	m := &Model{}
	if err := m.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	for _, c := range append(m.Coefficients[:], m.Intercept) {
		if c > MaxCoefficient || c < -MaxCoefficient {
			return nil, errModel
		}
	}
	if m.Threshold > MaxThreshold || m.Threshold < -MaxThreshold {
		return nil, errModel
	}
	for _, set := range [][FeatureCount]float64{m.Weights, m.Means, m.Scales} {
		for _, v := range set {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				return nil, errModel
			}
		}
	}
	for _, scale := range m.Scales {
		if scale < 0 {
			return nil, errModel
		}
	}
	return m, nil
}

//go:embed model.bin
var embedded []byte

var (
	loadOnce sync.Once
	loaded   *Model
	loadErr  error
)

// Default returns the embedded model, checked by Load.
func Default() (*Model, error) {
	loadOnce.Do(func() {
		loaded, loadErr = Load(embedded)
	})
	return loaded, loadErr
}
