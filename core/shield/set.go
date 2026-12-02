package shield

import (
	"cmp"
	"hash/maphash"
	"slices"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Entry kinds of the set.
const (
	kindListed uint8 = 1 << iota // a catalogue suffix
	kindNever                    // the never-block floor, allow.txt or this session's own hosts
	kindCloak                    // a CNAME-cloaking target zone (C5)
)

type setEntry struct {
	hash     uint64
	service  uint16
	kind     uint8
	verified bool // the service's evidence tier is verified: it blocks (else it is counted only)
	category trackerdata.Category
}

// Set is the shield's compiled catalogue: keyed hashes of every suffix, sorted, with their service and kind. It holds
// no name. It is immutable; the shield swaps a new one in when the catalogue or the session's own hosts change.
type Set struct {
	seed    maphash.Seed
	entries []setEntry
	// Version is the catalogue's module version, for the report.
	Version  int
	services int
}

// NewSet compiles a catalogue and the session's own hosts (the relay, the DoH and module-source hosts, which must
// never be blocked: DESIGN13 I6).
func NewSet(c *trackerdata.Catalog, version int, session []string) *Set {
	s := &Set{seed: maphash.MakeSeed(), Version: version, services: len(c.Services)}
	add := func(name string, kind uint8, service uint16, category trackerdata.Category, verified bool) {
		buf := []byte(name)
		n := normalize(buf)
		if n == 0 {
			return
		}
		s.entries = append(s.entries, setEntry{hash: hashName(s.seed, buf[:n]), service: service, kind: kind, category: category, verified: verified})
	}
	for _, svc := range c.Services {
		for _, suffix := range svc.Suffixes {
			add(suffix, kindListed, svc.ID, svc.Category, svc.Verified())
		}
		for _, name := range svc.Documented {
			add(name, kindListed, svc.ID, svc.Category, false) // counted only inside a blocking service
		}
	}
	for _, t := range c.Cloak {
		svc := c.Service(t.Service)
		add(t.Suffix, kindCloak, t.Service, trackerdata.Cloaked, svc != nil && svc.Verified())
	}
	for _, name := range trackerdata.NeverBlock {
		add(name, kindNever, 0, 0, false)
	}
	for _, name := range c.Allow {
		add(name, kindNever, 0, 0, false)
	}
	for _, name := range session {
		add(name, kindNever, 0, 0, false)
	}
	slices.SortFunc(s.entries, func(a, b setEntry) int { return cmp.Compare(a.hash, b.hash) })
	// Merge entries for the same suffix (a name both cloak target and listed keeps both kinds).
	out := s.entries[:0]
	for _, e := range s.entries {
		if n := len(out); n > 0 && out[n-1].hash == e.hash {
			out[n-1].kind |= e.kind
			if out[n-1].service == 0 {
				out[n-1].service, out[n-1].category, out[n-1].verified = e.service, e.category, e.verified
			}
			continue
		}
		out = append(out, e)
	}
	s.entries = slices.Clip(out)
	return s
}

// Len returns the number of distinct suffixes.
func (s *Set) Len() int { return len(s.entries) }

func (s *Set) find(hash uint64) *setEntry {
	lo, hi := 0, len(s.entries)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.entries[mid].hash < hash {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	if lo < len(s.entries) && s.entries[lo].hash == hash {
		return &s.entries[lo]
	}
	return nil
}

// match is what the set says about a name.
type match struct {
	never    bool
	listed   bool
	cloak    bool
	verified bool // the matched service's evidence tier is verified
	service  uint16
	category trackerdata.Category
}

// lookup walks the normalized name and its parents (≥ 2 labels). The longest listed suffix names the service; a
// never-block suffix anywhere wins over it (DESIGN13 I6).
func (s *Set) lookup(name []byte) match {
	var m match
	for from := 0; from >= 0; from = nextSuffix(name, from) {
		e := s.find(hashName(s.seed, name[from:]))
		if e == nil {
			continue
		}
		if e.kind&kindNever != 0 {
			m.never = true
		}
		if e.kind&kindListed != 0 && !m.listed {
			m.listed, m.service, m.category, m.verified = true, e.service, e.category, e.verified
		}
		if e.kind&kindCloak != 0 && !m.cloak {
			m.cloak = true
			if !m.listed {
				m.service, m.verified = e.service, e.verified
			}
		}
	}
	return m
}

// Classify reports what the set says about a normalized name, without a session's pause or 放行: listed (a catalogue
// suffix covers it and no never-block one does), cloaked (it lies in a CNAME-cloaking target zone) and the service.
// The module cases use it.
func (s *Set) Classify(name []byte) (listed, cloaked bool, service uint16) {
	m := s.lookup(name)
	if m.never {
		return false, false, 0
	}
	return m.listed, m.cloak, m.service
}
