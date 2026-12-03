package shield

import (
	"bufio"
	"bytes"
	"errors"
	"hash/maphash"
	"strings"
	"sync"

	"github.com/yujielab/cuven-vpn/core/shield/skeleton"
)

// C9 仿冒域名防护 (1), IDN homographs (DESIGN13 §3.9): a Punycode label whose UTS #39 skeleton equals a brand's label,
// on a name the brand does not own, is blocked at the gates and the DNS layer. 实验性 (EXP) and off until its oracle
// and device gate G13 pass. The report counts look-alikes by category only; the brand never leaves the provider
// message (D-18).

// Brands is a compiled brand list: skeleton hashes of brand labels and the brands' own domains.
type Brands struct {
	seed   maphash.Seed
	labels map[uint64]uint16 // skeleton hash → brand index
	owners [][]string        // per brand: owned domains (a name equal to one or under it is the brand's own)
}

// MaxBrands bounds the brand list (DESIGN13 §3.9: ≤ 1,024).
const MaxBrands = 1024

// ParseBrands reads a brand list: one brand per line, "label owner.example owner2.example …", '#' comments. The label
// is the ASCII form users recognise ("examplebank"); owners are the brand's registrable domains.
func ParseBrands(data []byte) (*Brands, error) {
	b := &Brands{seed: maphash.MakeSeed(), labels: map[uint64]uint16{}}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || len(b.owners) >= MaxBrands {
			return nil, errors.New("shield: brand list")
		}
		label := []byte(fields[0])
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return nil, errors.New("shield: brand label")
			}
		}
		owners := make([]string, 0, len(fields)-1)
		for _, owner := range fields[1:] {
			buf := []byte(owner)
			if normalize(buf) != len(owner) {
				return nil, errors.New("shield: brand owner")
			}
			owners = append(owners, string(buf)) // normalized: lower case, as names are compared
		}
		var sk [256]byte
		sum, ok := skeleton.AppendASCII(sk[:0], label)
		if !ok {
			return nil, errors.New("shield: brand label")
		}
		h := maphash.Bytes(b.seed, sum)
		if i, dup := b.labels[h]; dup {
			b.owners[i] = append(b.owners[i], owners...) // brands that look alike: either's domains are owned
			continue
		}
		b.labels[h] = uint16(len(b.owners))
		b.owners = append(b.owners, owners)
	}
	return b, scanner.Err()
}

// Len returns the number of brands.
func (b *Brands) Len() int { return len(b.owners) }

// lookalikeScratch holds the buffers of one look-alike check: names pass through them, so they are the shield's own,
// zeroed after each check (§3.11).
type lookalikeScratch struct {
	mu    sync.Mutex
	runes [64]rune
	sk    [256]byte
}

// lookalike reports whether the normalized name holds a Punycode label that looks like a brand on a name the brand
// does not own, and the brand's index.
func (b *Brands) lookalike(name []byte, scratch *lookalikeScratch) (uint16, bool) {
	if b == nil || !bytes.Contains(name, []byte("xn--")) {
		return 0, false
	}
	scratch.mu.Lock()
	defer func() {
		clear(scratch.runes[:])
		clear(scratch.sk[:])
		scratch.mu.Unlock()
	}()
	for start := 0; start < len(name); {
		end := bytes.IndexByte(name[start:], '.')
		if end < 0 {
			end = len(name)
		} else {
			end += start
		}
		label := name[start:end]
		start = end + 1
		if len(label) < 5 || string(label[:4]) != "xn--" {
			continue
		}
		runes, ok := skeleton.Decode(label[4:], scratch.runes[:0])
		if !ok {
			continue
		}
		sk, ok := skeleton.Append(scratch.sk[:0], runes)
		if !ok { // longer than any brand's skeleton
			continue
		}
		brand, hit := b.labels[maphash.Bytes(b.seed, sk)]
		if !hit {
			continue
		}
		owned := false
		for _, owner := range b.owners[brand] {
			if hasSuffixLabel(name, owner) {
				owned = true
				break
			}
		}
		if !owned {
			return brand, true
		}
	}
	return 0, false
}

// hasSuffixLabel reports whether name equals suffix or ends with "."+suffix.
func hasSuffixLabel(name []byte, suffix string) bool {
	if len(name) < len(suffix) || string(name[len(name)-len(suffix):]) != suffix {
		return false
	}
	return len(name) == len(suffix) || name[len(name)-len(suffix)-1] == '.'
}
