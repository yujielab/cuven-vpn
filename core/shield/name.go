package shield

import (
	"hash/maphash"
	"sync/atomic"
)

// MaxName is the size of a name slot: a DNS name is at most 255 bytes on the wire, 253 in text.
const MaxName = 255

// nameSlots is the pool of fixed name buffers of DESIGN13 §3.11: names read on the gate, DNS and CNAME paths live only
// here, are hashed as bytes and zeroed when the verdict is made. 64 slots: the engine's reader and writer and the
// resolver each hold at most a few at once.
type nameSlots struct {
	free  atomic.Uint64 // bit i set: slot i is in use
	slots [64][MaxName]byte
}

// get returns a free slot and its index, or nil when all are in use (the caller then passes the packet unchecked).
func (p *nameSlots) get() (*[MaxName]byte, int) {
	for {
		used := p.free.Load()
		if used == ^uint64(0) {
			return nil, -1
		}
		i := 0
		for used&(1<<i) != 0 {
			i++
		}
		if p.free.CompareAndSwap(used, used|1<<i) {
			return &p.slots[i], i
		}
	}
}

// put zeroes slot i (its first n bytes held a name) and returns it to the pool.
func (p *nameSlots) put(i, n int) {
	if i < 0 {
		return
	}
	clear(p.slots[i][:min(n, MaxName)])
	for {
		used := p.free.Load()
		if p.free.CompareAndSwap(used, used&^(1<<i)) {
			return
		}
	}
}

// normalize turns the name in b into the form the catalogue uses, in place: ASCII letters lowercased, one trailing dot
// removed. It returns the length of the result, or 0 when b is not a host name (empty labels, bytes outside letters,
// digits, '-' and '_', a label over 63 bytes, a name over 253, or a single label).
func normalize(b []byte) int {
	n := len(b)
	if n > 0 && b[n-1] == '.' {
		n--
	}
	if n == 0 || n > 253 {
		return 0
	}
	labels, length := 1, 0
	for i := range n {
		c := b[i]
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
			length++
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			length++
		case c == '.':
			if length == 0 {
				return 0
			}
			labels++
			length = 0
			continue
		default:
			return 0
		}
		if length > 63 {
			return 0
		}
	}
	if length == 0 || labels < 2 {
		return 0
	}
	return n
}

// nextSuffix returns the offset of the parent of name[from:] in name, or -1 when the parent would have fewer than two
// labels.
func nextSuffix(name []byte, from int) int {
	dot := -1
	for i := from; i < len(name); i++ {
		if name[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return -1
	}
	for i := dot + 1; i < len(name); i++ {
		if name[i] == '.' {
			return dot + 1
		}
	}
	return -1
}

// hashName is the keyed hash of a normalized name or suffix.
func hashName(seed maphash.Seed, name []byte) uint64 { return maphash.Bytes(seed, name) }
