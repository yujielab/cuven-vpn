// Package skeleton computes UTS #39 confusable skeletons of IDN labels for the look-alike shield (DESIGN13 C9): two
// labels with the same skeleton look alike. It decodes Punycode (RFC 3492) itself and maps code points through a
// table generated from Unicode's confusables.txt (SPDX Unicode-3.0, https://www.unicode.org/license.txt; the licence
// page lists it), so the shield needs
// no normalization library: the table already holds, per code point, NFD(map(NFD(c))).
//
// The package imports only the standard library and allocates nothing at run time; callers pass their own buffers
// (names live only in the shield's fixed buffers, DESIGN13 §3.11).
package skeleton

import (
	_ "embed"
	"encoding/binary"
	"unicode/utf8"
)

//go:embed table.bin
var tableData []byte

// The table: "CVSK" 1, uint32 count, then count × (uint32 code point, uint32 end offset), then the skeleton bytes
// (UTF-8). Code points not in the table map to themselves. It is read in place from the embedded bytes: nothing of it
// is copied to the heap.
var (
	count int
	index []byte
	data  []byte
)

func init() {
	if len(tableData) < 9 || string(tableData[:4]) != "CVSK" || tableData[4] != 1 {
		panic("skeleton: bad table")
	}
	count = int(binary.BigEndian.Uint32(tableData[5:9]))
	body := tableData[9:]
	if len(body) < count*8 {
		panic("skeleton: short table")
	}
	index, data = body[:count*8], body[count*8:]
	if count > 0 && int(binary.BigEndian.Uint32(index[count*8-4:])) != len(data) {
		panic("skeleton: inconsistent table")
	}
}

// Len returns the number of mapped code points.
func Len() int { return count }

// lookup returns the skeleton of r, or nil when r maps to itself.
func lookup(r rune) []byte {
	lo, hi := 0, count
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if binary.BigEndian.Uint32(index[mid*8:]) < uint32(r) {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo == count || binary.BigEndian.Uint32(index[lo*8:]) != uint32(r) {
		return nil
	}
	start := uint32(0)
	if lo > 0 {
		start = binary.BigEndian.Uint32(index[lo*8-4:])
	}
	return data[start:binary.BigEndian.Uint32(index[lo*8+4:])]
}

// Append appends the skeleton of runes to dst (UTF-8) within dst's capacity and returns it; ok is false, with dst
// cut back to its original length, when the skeleton would not fit. It never allocates: callers pass fixed buffers
// that hold names, which must not be copied elsewhere.
func Append(dst []byte, runes []rune) (out []byte, ok bool) {
	start := len(dst)
	var one [utf8.UTFMax]byte
	for _, r := range runes {
		s := lookup(r)
		if s == nil {
			s = one[:utf8.EncodeRune(one[:], r)]
		}
		if len(dst)+len(s) > cap(dst) {
			clear(dst[start:])
			return dst[:start], false
		}
		dst = append(dst, s...)
	}
	clear(one[:])
	return dst, true
}

// AppendASCII appends the skeleton of an ASCII label (digits and letters map too: "1" looks like "l") within dst's
// capacity, like Append.
func AppendASCII(dst []byte, label []byte) (out []byte, ok bool) {
	start := len(dst)
	for _, c := range label {
		s := lookup(rune(c))
		n := len(s)
		if s == nil {
			n = 1
		}
		if len(dst)+n > cap(dst) {
			clear(dst[start:])
			return dst[:start], false
		}
		if s == nil {
			dst = append(dst, c)
		} else {
			dst = append(dst, s...)
		}
	}
	return dst, true
}

// Punycode parameters (RFC 3492 §5).
const (
	base        = 36
	tmin        = 1
	tmax        = 26
	skew        = 38
	damp        = 700
	initialBias = 72
	initialN    = 128
)

// Decode decodes the Punycode of an ACE label without its "xn--" prefix into out[:0] and returns the runes. ok is
// false for invalid input, an overflow, or more runes than out holds.
func Decode(label []byte, out []rune) ([]rune, bool) {
	out = out[:0]
	b := 0
	for i := len(label) - 1; i >= 0; i-- {
		if label[i] == '-' {
			b = i
			break
		}
	}
	for i := range b {
		c := label[i]
		if c >= 0x80 || len(out) == cap(out) {
			return nil, false
		}
		out = append(out, rune(c))
	}
	pos := 0
	if b > 0 {
		pos = b + 1
	}
	n, i, bias := int32(initialN), int32(0), int32(initialBias)
	for pos < len(label) {
		oldi, w := i, int32(1)
		for k := int32(base); ; k += base {
			if pos >= len(label) {
				return nil, false
			}
			digit := decodeDigit(label[pos])
			pos++
			if digit < 0 || digit > (0x7fffffff-i)/w {
				return nil, false
			}
			i += digit * w
			t := k - bias
			if t < tmin {
				t = tmin
			} else if t > tmax {
				t = tmax
			}
			if digit < t {
				break
			}
			if w > 0x7fffffff/(base-t) {
				return nil, false
			}
			w *= base - t
		}
		count := int32(len(out) + 1)
		bias = adapt(i-oldi, count, oldi == 0)
		if i/count > 0x7fffffff-n {
			return nil, false
		}
		n += i / count
		i %= count
		if n < 0x80 || n > utf8.MaxRune || n >= 0xd800 && n <= 0xdfff || len(out) == cap(out) {
			return nil, false
		}
		out = append(out, 0)
		copy(out[i+1:], out[i:])
		out[i] = n
		i++
	}
	return out, true
}

func decodeDigit(c byte) int32 {
	switch {
	case c >= '0' && c <= '9':
		return int32(c-'0') + 26
	case c >= 'a' && c <= 'z':
		return int32(c - 'a')
	case c >= 'A' && c <= 'Z':
		return int32(c - 'A')
	}
	return -1
}

func adapt(delta, count int32, first bool) int32 {
	if first {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / count
	k := int32(0)
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + (base-tmin+1)*delta/(delta+skew)
}

// Each calls fn for every mapped code point and its skeleton, in code point order (oracles build spoofs from it).
func Each(fn func(r rune, skeleton []byte)) {
	start := uint32(0)
	for i := range count {
		end := binary.BigEndian.Uint32(index[i*8+4:])
		fn(rune(binary.BigEndian.Uint32(index[i*8:])), data[start:end])
		start = end
	}
}
