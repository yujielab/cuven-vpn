package shield

import (
	"cmp"
	"hash/maphash"
	"slices"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Entry kinds of the set.
const (
	kindListed  uint8 = 1 << iota // a catalogue suffix (or a verified service's documented name)
	kindNever                     // the never-block floor, allow.txt or this session's own hosts
	kindCloak                     // a CNAME-cloaking target zone (C5)
	kindSession                   // this session's own hosts (also kindNever)
)

// setEntry keeps a name's listed and cloak attributes apart: one name can be a documented suffix of one service and
// a verified service's cloak target, and neither may borrow the other's tier.
type setEntry struct {
	hash          uint64
	service       uint16
	kind          uint8
	verified      bool // the listed service's evidence tier is verified: it blocks (else it is counted only)
	category      trackerdata.Category
	cloakService  uint16
	cloakVerified bool
}

// Set is the shield's compiled catalogue: keyed hashes of every suffix, sorted, with their service and kind. It holds
// no name. It is immutable; the shield swaps a new one in when the catalogue or the session's own hosts change.
type Set struct {
	seed    maphash.Seed
	entries []setEntry
	// Version is the catalogue's module version, for the report.
	Version  int
	services int
	names    map[uint16]string // service id → name, for 放行 pairs
}

// serviceName returns the name of the catalogue's service id, "" when it has none.
func (s *Set) serviceName(id uint16) string { return s.names[id] }

// NewSet compiles a catalogue and the session's own hosts (the relay, the DoH and module-source hosts, which must
// never be blocked: DESIGN13 I6).
func NewSet(c *trackerdata.Catalog, version int, session []string) *Set {
	s := &Set{seed: maphash.MakeSeed(), Version: version, services: len(c.Services),
		names: make(map[uint16]string, len(c.Services))}
	for i := range c.Services {
		s.names[c.Services[i].ID] = c.Services[i].Name
	}
	add := func(name string, e setEntry) {
		buf := []byte(name)
		n := normalize(buf)
		if n == 0 {
			return
		}
		e.hash = hashName(s.seed, buf[:n])
		s.entries = append(s.entries, e)
	}
	for _, svc := range c.Services {
		for _, suffix := range svc.Suffixes {
			add(suffix, setEntry{kind: kindListed, service: svc.ID, category: svc.Category, verified: svc.Verified()})
		}
		for _, name := range svc.Documented {
			add(name, setEntry{kind: kindListed, service: svc.ID, category: svc.Category}) // counted only
		}
	}
	for _, t := range c.Cloak {
		svc := c.Service(t.Service)
		add(t.Suffix, setEntry{kind: kindCloak, cloakService: t.Service, cloakVerified: svc != nil && svc.Verified()})
	}
	for _, name := range trackerdata.NeverBlock {
		add(name, setEntry{kind: kindNever})
	}
	for _, name := range c.Allow {
		add(name, setEntry{kind: kindNever})
	}
	for _, name := range session {
		add(name, setEntry{kind: kindNever | kindSession})
	}
	// A stable order and a merge that takes each attribute from the entry that carries it: the result never depends
	// on the order of equal hashes.
	slices.SortStableFunc(s.entries, func(a, b setEntry) int { return cmp.Compare(a.hash, b.hash) })
	out := s.entries[:0]
	for _, e := range s.entries {
		if n := len(out); n > 0 && out[n-1].hash == e.hash {
			m := &out[n-1]
			if e.kind&kindListed != 0 && m.kind&kindListed == 0 {
				m.service, m.category, m.verified = e.service, e.category, e.verified
			}
			if e.kind&kindCloak != 0 && m.kind&kindCloak == 0 {
				m.cloakService, m.cloakVerified = e.cloakService, e.cloakVerified
			}
			m.kind |= e.kind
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
	set      *Set // the set the match was taken from (the 放行 bits are bound to it)
	never    bool
	session  bool // a never-block suffix is this session's own host
	listed   bool
	verified bool // the listed service's evidence tier is verified
	service  uint16
	category trackerdata.Category
	cloak    bool
	// cloakService and cloakVerified are the cloak target's service and its tier.
	cloakService  uint16
	cloakVerified bool
}

// lookup walks the normalized name and its parents (≥ 2 labels). The longest listed suffix names the service; a
// never-block suffix anywhere wins over it (DESIGN13 I6).
func (s *Set) lookup(name []byte) match {
	m := match{set: s}
	for from := 0; from >= 0; from = nextSuffix(name, from) {
		e := s.find(hashName(s.seed, name[from:]))
		if e == nil {
			continue
		}
		if e.kind&kindNever != 0 {
			m.never = true
		}
		if e.kind&kindSession != 0 {
			m.session = true
		}
		if e.kind&kindListed != 0 && !m.listed {
			m.listed, m.service, m.category, m.verified = true, e.service, e.category, e.verified
		}
		if e.kind&kindCloak != 0 && !m.cloak {
			m.cloak, m.cloakService, m.cloakVerified = true, e.cloakService, e.cloakVerified
		}
	}
	return m
}

// Classify reports what the set says about a normalized name, without a session's pause or 放行: listed (a catalogue
// name covers it and no never-block one does), verified (the listed service blocks; else it is counted only),
// cloaked and cloakVerified (it lies in a CNAME-cloaking target zone, whose service blocks), and the service. The
// module cases use it.
func (s *Set) Classify(name []byte) (listed, verified, cloaked, cloakVerified bool, service uint16) {
	m := s.lookup(name)
	if m.never {
		return false, false, false, false, 0
	}
	service = m.service
	if !m.listed {
		service = m.cloakService
	}
	return m.listed, m.verified, m.cloak, m.cloakVerified, service
}
