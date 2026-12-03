// Package namefeat is the one byte-based featurizer for domain names
// (ROADMAP16 decision 18): it turns a name into at most MaxFeatures hashed
// feature indices in [0, Rows). The app's domain-risk models and the
// extension's tracker shield (core/shield, core/trackerflow) call the same
// code, so a model trained on these indices scores the same name the same way
// on both sides.
//
// The package is a leaf of the standard library without net, os or any I/O
// (the shield's import test allows it). Featurizing never allocates. The
// hash is fixed and public: features are a schema, not a secret, and a model
// file names the schema it was trained on (Schema).
//
// Features are characters only: the name's labels, the tokens inside them,
// character trigrams of the leftmost labels and a few shape buckets. No
// address, resolution or list lookup takes part.
package namefeat

// Schema identifies this feature set; a model trained on it records the value
// and a loader refuses a model with any other.
const Schema = 1

// Rows is the number of distinct feature indices.
const Rows = 4096

// MaxFeatures bounds the features of one name (DESIGN13 C7(a)).
const MaxFeatures = 64

// MaxName is the longest name featurized; longer names are cut from the
// left, keeping the labels a registrable domain is made of.
const MaxName = 253

// Features is the result of one featurization: Index[:Count] in ascending
// order, without repeats.
type Features struct {
	Count uint8
	Index [MaxFeatures]uint16
}

// Slice returns the feature indices.
func (f *Features) Slice() []uint16 { return f.Index[:f.Count] }

// Feature namespaces, mixed into every hash so that equal text in different
// roles gives different indices.
const (
	nsShape byte = 1 + iota
	nsTLD
	nsSecond  // the label left of the TLD
	nsThird   // the label left of that
	nsLeft    // the leftmost label, when there are four or more
	nsToken   // a token of any label but the TLD
	nsLeftTok // a token of the leftmost label
	nsTrigram // a character trigram of a label left of the second
	nsPair    // second-level label joined with the TLD
)

// Budget of each part, in the order they are added; shape and labels come
// first so a long name cannot crowd them out.
const (
	maxTokens   = 24
	maxTrigrams = MaxFeatures // whatever is left
	maxTokenLen = 32
)

// MaxLabel is the longest DNS label.
const MaxLabel = 63

// Normalize writes the canonical form of name into buf and returns it: ASCII
// lowercased, one trailing dot removed, and, when longer than MaxName, cut
// from the left at a label boundary. It reports false for an empty name, an
// empty label, a label longer than MaxLabel, or a byte outside letters,
// digits, '-' and '_' anywhere in the name (IDNs arrive as punycode).
func Normalize(buf *[MaxName]byte, name []byte) ([]byte, bool) {
	if n := len(name); n > 0 && name[n-1] == '.' {
		name = name[:n-1]
	}
	if len(name) == 0 {
		return nil, false
	}
	labelLen := 0
	for _, c := range name {
		switch {
		case c == '.':
			if labelLen == 0 {
				return nil, false
			}
			labelLen = 0
			continue
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return nil, false
		}
		if labelLen++; labelLen > MaxLabel {
			return nil, false
		}
	}
	if labelLen == 0 {
		return nil, false
	}
	if len(name) > MaxName {
		cut := len(name) - MaxName // keep name[cut:], unless it starts mid-label
		if name[cut-1] != '.' {
			for cut < len(name) && name[cut] != '.' {
				cut++
			}
			cut++ // past the dot; labels are at most 63 bytes, so one exists
		}
		name = name[cut:]
	}
	out := buf[:len(name)]
	for i, c := range name {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out, true
}

// fnv-1a, 64-bit.
const (
	offset64 = 14695981039346656037
	prime64  = 1099511628211
)

// hash1 hashes one part in namespace ns; hash2 two parts with a separator
// outside the name alphabet.
func hash1(ns byte, p []byte) uint16 {
	h := uint64(offset64)
	h = (h ^ uint64(ns)) * prime64
	for _, c := range p {
		h = (h ^ uint64(c)) * prime64
	}
	h ^= h >> 29
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 32
	return uint16(h % Rows)
}

func hash2(ns byte, a, b []byte) uint16 {
	h := uint64(offset64)
	h = (h ^ uint64(ns)) * prime64
	for _, c := range a {
		h = (h ^ uint64(c)) * prime64
	}
	h = (h ^ 0xff) * prime64
	for _, c := range b {
		h = (h ^ uint64(c)) * prime64
	}
	h ^= h >> 29
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 32
	return uint16(h % Rows)
}

// add inserts v keeping Index[:Count] sorted and unique; it reports false
// when the set is full.
func (f *Features) add(v uint16) bool {
	n := int(f.Count)
	lo, hi := 0, n
	for lo < hi {
		m := (lo + hi) / 2
		if f.Index[m] < v {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo < n && f.Index[lo] == v {
		return true
	}
	if n == MaxFeatures {
		return false
	}
	copy(f.Index[lo+1:n+1], f.Index[lo:n])
	f.Index[lo] = v
	f.Count++
	return true
}

// bucket returns the index of the first edge above v (len(edges) if none).
func bucket(v int, edges []int) byte {
	for i, e := range edges {
		if v < e {
			return byte(i)
		}
	}
	return byte(len(edges))
}

var (
	lengthEdges = []int{8, 12, 16, 20, 28, 40, 64}
	labelEdges  = []int{2, 3, 4, 5, 7}
	longEdges   = []int{6, 10, 16, 24, 32}
	digitEdges  = []int{1, 2, 4, 8}
	runEdges    = []int{3, 5, 8, 12}
)

// shape kinds, the first byte of a shape feature.
const (
	shapeLength byte = iota
	shapeLabels
	shapeLongest
	shapeDigits
	shapeHexRun
	shapeHyphens
	shapeConsonants
	shapeUnderscore
)

// Of normalizes name (see Normalize) and featurizes it into f. A name that
// does not normalize gives no features.
func Of(f *Features, name []byte) {
	*f = Features{}
	var buf [MaxName]byte
	n, ok := Normalize(&buf, name)
	if !ok {
		return
	}
	// Label boundaries, right to left: ends[i], starts[i] of the i-th label
	// from the right.
	var starts, ends [128]int
	labels := 0
	end := len(n)
	for i := len(n) - 1; i >= -1; i-- {
		if i == -1 || n[i] == '.' {
			starts[labels], ends[labels] = i+1, end
			labels++
			end = i
		}
	}
	label := func(i int) []byte { return n[starts[i]:ends[i]] }

	// Shape.
	var digits, hyphens, underscores, longest, hexRun, run, consonants, crun int
	for _, c := range n {
		isHex := c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
		if isHex {
			run++
			hexRun = max(hexRun, run)
		} else {
			run = 0
		}
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '-':
			hyphens++
		case c == '_':
			underscores++
		}
		if c >= 'a' && c <= 'z' && c != 'a' && c != 'e' && c != 'i' && c != 'o' && c != 'u' && c != 'y' {
			crun++
			consonants = max(consonants, crun)
		} else {
			crun = 0
		}
	}
	for i := range labels {
		longest = max(longest, ends[i]-starts[i])
	}
	f.add(hash1(nsShape, []byte{shapeLength, bucket(len(n), lengthEdges)}))
	f.add(hash1(nsShape, []byte{shapeLabels, bucket(labels, labelEdges)}))
	f.add(hash1(nsShape, []byte{shapeLongest, bucket(longest, longEdges)}))
	f.add(hash1(nsShape, []byte{shapeDigits, bucket(digits, digitEdges)}))
	f.add(hash1(nsShape, []byte{shapeHexRun, bucket(hexRun, runEdges)}))
	f.add(hash1(nsShape, []byte{shapeHyphens, bucket(hyphens, digitEdges)}))
	f.add(hash1(nsShape, []byte{shapeConsonants, bucket(consonants, runEdges)}))
	if underscores > 0 {
		f.add(hash1(nsShape, []byte{shapeUnderscore}))
	}

	// Labels by position from the right, and the second-level pair.
	f.add(hash1(nsTLD, label(0)))
	if labels > 1 {
		f.add(hash1(nsSecond, label(1)))
		f.add(hash2(nsPair, label(1), label(0)))
	}
	if labels > 2 {
		f.add(hash1(nsThird, label(2)))
	}
	if labels > 3 {
		f.add(hash1(nsLeft, label(labels-1)))
	}

	// Tokens: maximal runs of letters, or of digits, inside every label but
	// the TLD, leftmost label first; long tokens are cut.
	tokens := 0
	for i := labels - 1; i >= 1 && tokens < maxTokens; i-- {
		l := label(i)
		for j := 0; j < len(l) && tokens < maxTokens; {
			if !isAlnum(l[j]) {
				j++
				continue
			}
			k := j + 1
			for k < len(l) && isAlnum(l[k]) && isDigit(l[k]) == isDigit(l[j]) {
				k++
			}
			tok := l[j:min(k, j+maxTokenLen)]
			ns := nsToken
			if i == labels-1 && labels > 2 {
				ns = nsLeftTok
			}
			if !f.add(hash1(ns, tok)) {
				return
			}
			tokens++
			j = k
		}
	}

	// Trigrams of the labels left of the second level, leftmost first, with
	// label boundaries marked, until the budget is spent.
	trigrams := 0
	for i := labels - 1; i >= 2 && trigrams < maxTrigrams; i-- {
		l := label(i)
		var g [3]byte
		for j := -1; j+1 < len(l)+1 && trigrams < maxTrigrams; j++ {
			for k := range 3 {
				p := j + k
				switch {
				case p < 0 || p > len(l):
					g[k] = '^'
				case p == len(l):
					g[k] = '$'
				default:
					g[k] = l[p]
				}
			}
			if j+2 > len(l) {
				break
			}
			if !f.add(hash1(nsTrigram, g[:])) {
				return
			}
			trigrams++
		}
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isDigit(c) || c >= 'a' && c <= 'z' }

// LabelSchema identifies the OfLabel feature set.
const LabelSchema = 2 // distinct from Schema: a CVNN1 file says which featurizer it was trained on

// Label namespaces, disjoint from the name namespaces.
const (
	nsLabelShape byte = 0x40 + iota
	nsLabelTrigram
	nsLabelBigram
)

// OfLabel featurizes a single DNS label (letters, digits, '-', '_'; at most
// MaxLabel bytes; case-folded), as the domain-risk random-name model scores
// the first label of a registrable domain: shape buckets, then character
// trigrams with boundary marks, then bigrams, until MaxFeatures. An invalid
// label gives no features. It never allocates.
func OfLabel(f *Features, label []byte) {
	*f = Features{}
	if len(label) == 0 || len(label) > MaxLabel {
		return
	}
	var l [MaxLabel]byte
	for i, c := range label {
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return
		}
		l[i] = c
	}
	s := l[:len(label)]
	var digits, hyphens, hexRun, run, consonants, crun, vowels, switches int
	for i, c := range s {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			run++
			hexRun = max(hexRun, run)
		} else {
			run = 0
		}
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c == '-':
			hyphens++
		case c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u':
			vowels++
		}
		if c >= 'a' && c <= 'z' && c != 'a' && c != 'e' && c != 'i' && c != 'o' && c != 'u' && c != 'y' {
			crun++
			consonants = max(consonants, crun)
		} else {
			crun = 0
		}
		if i > 0 && isDigit(s[i-1]) != isDigit(c) {
			switches++
		}
	}
	f.add(hash1(nsLabelShape, []byte{shapeLength, bucket(len(s), []int{6, 8, 10, 12, 15, 18, 22, 28, 40})}))
	f.add(hash1(nsLabelShape, []byte{shapeDigits, bucket(digits, digitEdges)}))
	f.add(hash1(nsLabelShape, []byte{shapeHexRun, bucket(hexRun, []int{4, 6, 8, 12, 16})}))
	f.add(hash1(nsLabelShape, []byte{shapeConsonants, bucket(consonants, runEdges)}))
	f.add(hash1(nsLabelShape, []byte{shapeHyphens, bucket(hyphens, digitEdges)}))
	f.add(hash1(nsLabelShape, []byte{shapeLabels, bucket(vowels*8/len(s), []int{1, 2, 3, 4})}))
	f.add(hash1(nsLabelShape, []byte{shapeLongest, bucket(switches, []int{1, 2, 4, 6})}))
	var g [3]byte
	at := func(p int) byte {
		switch {
		case p < 0:
			return '^'
		case p >= len(s):
			return '$'
		}
		return s[p]
	}
	for j := -1; j < len(s); j++ {
		g[0], g[1], g[2] = at(j), at(j+1), at(j+2)
		if !f.add(hash1(nsLabelTrigram, g[:])) {
			return
		}
	}
	for j := -1; j < len(s); j++ {
		g[0], g[1] = at(j), at(j+1)
		if !f.add(hash1(nsLabelBigram, g[:2])) {
			return
		}
	}
}
