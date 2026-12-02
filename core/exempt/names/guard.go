package names

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
)

// Lists are the guard lists Check, IsCarvedOut and Main apply. The embedded files in data/ are the built-in lists;
// the exemption-guard module (core/modules) may replace them with a superset.
type Lists struct {
	Special     []string // special-use top-level labels
	Resolvers   []string // public DNS-over-HTTPS, DNS-over-TLS and HTTPDNS hosts
	STUN        []string // STUN and TURN hosts
	IPEcho      []string // services that echo the caller's address
	Tenants     []string // multi-tenant zones
	PathTenants []string // hosts whose customers differ by URL path; `*` matches within one label
	WildcardIP  []string // wildcard-IP DNS zones
}

// ListFiles names the guard lists' files, in data/ and in the exemption-guard module.
var ListFiles = []string{
	"special.txt", "resolvers.txt", "stun.txt", "ipecho.txt", "tenants.txt", "pathtenants.txt", "wildcardip.txt",
}

// MaxListEntries bounds the entries of one guard list.
const MaxListEntries = 10000

// Entries returns the list stored in file (one of ListFiles), or nil for another name.
func (l *Lists) Entries(file string) []string {
	if p := l.field(file); p != nil {
		return *p
	}
	return nil
}

func (l *Lists) field(file string) *[]string {
	switch file {
	case "special.txt":
		return &l.Special
	case "resolvers.txt":
		return &l.Resolvers
	case "stun.txt":
		return &l.STUN
	case "ipecho.txt":
		return &l.IPEcho
	case "tenants.txt":
		return &l.Tenants
	case "pathtenants.txt":
		return &l.PathTenants
	case "wildcardip.txt":
		return &l.WildcardIP
	}
	return nil
}

// ParseLists reads the guard lists from their files (see ListFiles and ParseList). Every file must be present and
// no other file may be.
func ParseLists(files map[string][]byte) (Lists, error) {
	var l Lists
	for _, file := range ListFiles {
		content, ok := files[file]
		if !ok {
			return Lists{}, fmt.Errorf("guard list %s is missing", file)
		}
		*l.field(file) = ParseList(content)
	}
	if len(files) != len(ListFiles) {
		return Lists{}, errors.New("unexpected guard list file")
	}
	return l, nil
}

func (l Lists) clone() Lists {
	for _, file := range ListFiles {
		p := l.field(file)
		*p = append([]string(nil), *p...)
	}
	return l
}

// BuiltinLists returns a copy of the embedded guard lists.
func BuiltinLists() Lists { return builtinGuard().lists.clone() }

// Guard is a validated set of guard lists, ready for lookups. It is immutable.
type Guard struct {
	lists Lists
	set   listSet
}

// NewGuard validates l and prepares it. Entries are lowercase host names (labels of letters, digits and hyphens);
// special-use entries are single labels, and only path-tenant entries may hold `*`, at most one per label.
func NewGuard(l Lists) (*Guard, error) {
	for _, file := range ListFiles {
		entries := l.Entries(file)
		if len(entries) > MaxListEntries {
			return nil, fmt.Errorf("guard list %s has too many entries", file)
		}
		for _, entry := range entries {
			if !validEntry(entry, file == "pathtenants.txt") {
				return nil, fmt.Errorf("guard list %s has an invalid entry", file)
			}
			if dots := strings.Count(entry, "."); (file == "special.txt") != (dots == 0) {
				return nil, fmt.Errorf("guard list %s has an entry with the wrong number of labels", file)
			}
		}
	}
	return newGuard(l.clone()), nil
}

func newGuard(l Lists) *Guard {
	return &Guard{lists: l, set: listSet{
		special:     toSet(l.Special),
		resolvers:   toSet(l.Resolvers),
		stun:        toSet(l.STUN),
		ipEcho:      toSet(l.IPEcho),
		tenants:     l.Tenants,
		pathTenants: l.PathTenants,
		wildcardIP:  l.WildcardIP,
	}}
}

func validEntry(entry string, pattern bool) bool {
	if entry == "" || len(entry) > MaxNameLength {
		return false
	}
	for _, label := range strings.Split(entry, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		stars := 0
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			case c == '*' && pattern:
				stars++
			default:
				return false
			}
		}
		if stars > 1 {
			return false
		}
	}
	return true
}

// Lists returns a copy of g's lists.
func (g *Guard) Lists() Lists { return g.lists.clone() }

var (
	builtinGuard = sync.OnceValue(func() *Guard {
		var l Lists
		for _, file := range ListFiles {
			*l.field(file) = readList("data/" + file)
		}
		return newGuard(l)
	})
	activeGuard atomic.Pointer[Guard]
)

// BuiltinGuard returns the guard of the embedded lists.
func BuiltinGuard() *Guard { return builtinGuard() }

// UseGuard makes g the guard lists in effect for Check, IsCarvedOut, Main and rule matching; nil restores the
// built-in lists. The module registry calls it when the active exemption-guard module changes.
func UseGuard(g *Guard) { activeGuard.Store(g) }

func current() *Guard {
	if g := activeGuard.Load(); g != nil {
		return g
	}
	return builtinGuard()
}
