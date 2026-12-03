//go:build trackerlab

package trackerlab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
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
			if !strings.HasPrefix(n, "*.") {
				seen[n] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Zones returns the zones the sources name as "*.zone": the vendor's own documentation naming its SDK's collection
// domain as a zone verifies every shield name inside it (lead decision; shield's Load applies the same rule).
func (m *MappedService) Zones() []string {
	seen := map[string]bool{}
	for _, s := range m.Sources {
		for _, n := range s.Covers {
			if zone, ok := strings.CutPrefix(n, "*."); ok {
				seen[zone] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for z := range seen {
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

// verifiedNames returns the shield names a mapped service verifies: its named names, and every shield name (suffix
// or documented) inside one of its zones.
func (m *MappedService) verifiedNames(shieldNames []string) []string {
	out := m.Verified()
	for _, n := range shieldNames {
		for _, z := range m.Zones() {
			if covers(z, n) && !containsString(out, n) {
				out = append(out, n)
			}
		}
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
		shieldNames := append(append([]string(nil), s.Suffixes...), s.Documented...)
		for _, z := range ms.Zones() {
			if err := validName(z); err != nil {
				add("map service %d: zone %v", ms.ID, err)
			}
			inside := false
			for _, n := range shieldNames {
				if covers(z, n) {
					inside = true
				}
			}
			if !inside {
				add("map service %d: zone %q covers none of its shield names", ms.ID, z)
			}
		}
		if len(names) == 0 && len(ms.Zones()) == 0 {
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
			for _, suffix := range append(append([]string(nil), s.Suffixes...), s.Documented...) {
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

// shieldMustBlock mirrors core/shield/trackerdata.MustBlock: names shield's Load requires in the catalogue. A
// promotion may never drop one (narrowing it to hosts would fail the load).
var shieldMustBlock = []string{
	"doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com", "app-measurement.com",
	"inapps.appsflyer.com", "app.adjust.com", "an.facebook.com", "gdt.qq.com", "hm.baidu.com", "ulogs.umeng.com",
	"api.mixpanel.com", "api2.amplitude.com",
}

// Promotion is what Promote changed in one service.
type Promotion struct {
	ID         uint16
	Name       string
	Names      []string // the verified names now blocked
	Documented []string // shield names no source shows: kept, count-only
}

// Promote rewrites the shield's catalog.json (one service per line, as shield writes it) so that every mapped
// service becomes tier verified: its verified names block (suffixes), every other name it had stays as a
// count-only documented name, its sources are listed and the first is its evidence. Other lines are left byte for
// byte. A must-block name (shield's floor) is never moved to documented. It returns the new file and what changed.
func Promote(catalog []byte, m *ShieldMap) ([]byte, []Promotion, error) {
	byID := map[uint16]*MappedService{}
	for i := range m.Services {
		byID[m.Services[i].ID] = &m.Services[i]
	}
	lines := strings.Split(string(catalog), "\n")
	var done []Promotion
	for i, line := range lines {
		if !strings.HasPrefix(line, "{\"id\":") {
			continue
		}
		body := strings.TrimSuffix(line, ",")
		var s ShieldService
		if err := json.Unmarshal([]byte(body), &s); err != nil {
			return nil, nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		ms, ok := byID[s.ID]
		if !ok {
			continue
		}
		verified := ms.verifiedNames(append(append([]string(nil), s.Suffixes...), s.Documented...))
		p := Promotion{ID: s.ID, Name: s.Name, Names: verified}
		for _, n := range append(append([]string(nil), s.Suffixes...), s.Documented...) {
			if !containsString(verified, n) && !containsString(p.Documented, n) {
				if containsString(shieldMustBlock, n) {
					return nil, nil, fmt.Errorf("service %d: promotion would move must-block %s out of the blocking names", s.ID, n)
				}
				p.Documented = append(p.Documented, n)
			}
		}
		s.Suffixes = verified
		s.Documented = p.Documented
		s.Evidence = ms.Sources[0].URL
		s.Tier = "verified"
		s.Sources = nil
		for _, src := range ms.Sources {
			names := append([]string(nil), src.Covers...)
			sort.Strings(names)
			s.Sources = append(s.Sources, ShieldSource{URL: src.URL, Names: names})
		}
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(s); err != nil {
			return nil, nil, err
		}
		out := strings.TrimSuffix(b.String(), "\n")
		if strings.HasSuffix(line, ",") {
			out += ","
		}
		lines[i] = out
		done = append(done, p)
		delete(byID, s.ID)
	}
	if len(byID) > 0 {
		var missing []string
		for id := range byID {
			missing = append(missing, strconv.Itoa(int(id)))
		}
		sort.Strings(missing)
		return nil, nil, fmt.Errorf("services %s are not in the catalogue", strings.Join(missing, ", "))
	}
	return []byte(strings.Join(lines, "\n")), done, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
