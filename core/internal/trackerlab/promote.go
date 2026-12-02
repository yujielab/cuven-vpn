//go:build trackerlab

package trackerlab

import (
	"context"
	"fmt"
	"sort"
)

// ShieldMap is data/shield-verified.json: for shield services the Lab has verified, the names each source names.
// A promoted service blocks exactly Verified; the rest of its shield names stay documented (count-only).
type ShieldMap struct {
	V        int             `json:"v"`
	Services []MappedService `json:"services"`
}

// MappedService is one shield service's verified names and their sources.
type MappedService struct {
	ID      uint16     `json:"id"`
	Name    string     `json:"name"`
	Sources []Evidence `json:"sources"`
	// Note says why names were narrowed or left documented, for the shield's review.
	Note string `json:"note,omitempty"`
}

// Verified returns the names the sources cover, sorted.
func (m *MappedService) Verified() []string {
	seen := map[string]bool{}
	for _, s := range m.Sources {
		for _, n := range s.Covers {
			seen[n] = true
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// LintMap checks the map against the shield catalogue: every mapped id exists; every verified name lies inside one
// of the service's shield names (narrowing only, never a new zone), is a valid name, is not covered by another
// verified name of the service, and collides with no never-block name; sources are https.
func LintMap(m *ShieldMap, sc *ShieldCatalog, never []string) []string {
	var problems []string
	add := func(f string, a ...any) { problems = append(problems, fmt.Sprintf(f, a...)) }
	byID := map[uint16]ShieldService{}
	for _, s := range sc.Services {
		byID[s.ID] = s
	}
	seen := map[uint16]bool{}
	for _, ms := range m.Services {
		s, ok := byID[ms.ID]
		if !ok {
			add("map service %d: not in the shield catalogue", ms.ID)
			continue
		}
		if seen[ms.ID] {
			add("map service %d: repeated", ms.ID)
		}
		seen[ms.ID] = true
		names := ms.Verified()
		if len(names) == 0 {
			add("map service %d: no verified name", ms.ID)
		}
		for _, src := range ms.Sources {
			if len(src.URL) < 9 || src.URL[:8] != "https://" {
				add("map service %d: source %q is not https", ms.ID, src.URL)
			}
		}
		for _, n := range names {
			if err := validName(n); err != nil {
				add("map service %d: %v", ms.ID, err)
			}
			inside := false
			for _, suffix := range s.Suffixes {
				if covers(suffix, n) {
					inside = true
				}
			}
			if !inside {
				add("map service %d: %q is not inside any of its shield names", ms.ID, n)
			}
			for _, other := range names {
				if other != n && covers(other, n) {
					add("map service %d: %q is already covered by %q", ms.ID, n, other)
				}
			}
			for _, nb := range never {
				if covers(n, nb) || covers(nb, n) {
					add("map service %d: %q collides with never-block %q", ms.ID, n, nb)
				}
			}
		}
	}
	sort.Strings(problems)
	return problems
}

// VerifyMap fetches every source and checks it names its names. It returns the records and the problems.
func (v *Verifier) VerifyMap(ctx context.Context, m *ShieldMap) ([]EvidenceRecord, []string) {
	c := &Catalog{V: 1}
	for _, ms := range m.Services {
		c.Services = append(c.Services, Service{ID: ms.ID, Name: ms.Name, Evidence: ms.Sources})
	}
	return v.VerifyCatalog(ctx, c, nil)
}
