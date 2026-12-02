package shield

import (
	"bytes"
	"hash/maphash"
	"sync"

	"github.com/yujielab/cuven-vpn/core/shield/skeleton"
)

// C9 (2) 个人仿冒防护 (DESIGN13 §3.9, D-16 accepted; 实验性, opt-in): the shield remembers truncated keyed hashes of
// the skeletons of registrable domains this device reached by their ASCII names (≤ 1,024, ≤ 24 h, least recently
// used out). A later name whose registrable label is an IDN with the same skeleton, on another registrable domain, is
// blocked: a look-alike of your bank or your school that no brand list knows. What it keeps cannot list visits; a
// memory dump could only test a guessed domain (the README says so). Wiped by 清除 and at Close.

// Registrable returns the offset in a normalized name where its registrable domain starts (eTLD+1), or -1 when the
// name has none (a public suffix itself). core/mobile supplies it from the public suffix list, which the shield may
// not import (I1).
type Registrable func(name []byte) int

// Personal-shield bounds.
const (
	personalEntries = 1024
	personalMillis  = 24 * 60 * 60 * 1000
)

type personalEntry struct {
	skeleton, domain uint32 // truncated keyed hashes
	at               uint32
}

type personal struct {
	mu      sync.Mutex
	seed    maphash.Seed
	entries [personalEntries]personalEntry
	runes   [64]rune
	sk      [256]byte
}

func (p *personal) clear() {
	p.mu.Lock()
	p.entries = [personalEntries]personalEntry{}
	clear(p.runes[:])
	clear(p.sk[:])
	p.mu.Unlock()
}

// observe records a reached name (ASCII registrable label) or checks one (IDN registrable label); it reports a
// look-alike. now is the shield's clock.
func (p *personal) observe(name []byte, registrable Registrable, now uint32) bool {
	start := registrable(name)
	if start < 0 || start >= len(name) {
		return false
	}
	domain := name[start:]
	dot := bytes.IndexByte(domain, '.')
	if dot <= 0 {
		return false
	}
	label := domain[:dot]
	p.mu.Lock()
	defer func() {
		clear(p.runes[:])
		clear(p.sk[:])
		p.mu.Unlock()
	}()
	idn := len(label) > 4 && string(label[:4]) == "xn--"
	var sk []byte
	if idn {
		runes, ok := skeleton.Decode(label[4:], p.runes[:0])
		if !ok {
			return false
		}
		sk = skeleton.Append(p.sk[:0], runes)
	} else {
		sk = skeleton.AppendASCII(p.sk[:0], label)
	}
	if len(sk) > len(p.sk) {
		clear(sk)
		return false
	}
	skh := uint32(maphash.Bytes(p.seed, sk))
	domh := uint32(maphash.Bytes(p.seed, domain))
	free, lru := -1, -1
	for i := range p.entries {
		e := &p.entries[i]
		if e.at != 0 && now-e.at > personalMillis {
			*e = personalEntry{}
		}
		if e.at == 0 {
			if free < 0 {
				free = i
			}
			continue
		}
		if e.skeleton == skh {
			if e.domain == domh {
				if !idn {
					e.at = max(now, 1) // reached again: most recently used
				}
				return false
			}
			if idn {
				return true // an IDN that looks like a domain this device reached, on another domain
			}
		}
		if lru < 0 || e.at < p.entries[lru].at {
			lru = i
		}
	}
	if !idn {
		slot := free
		if slot < 0 {
			slot = lru
		}
		p.entries[slot] = personalEntry{skeleton: skh, domain: domh, at: max(now, 1)}
	}
	return false
}
