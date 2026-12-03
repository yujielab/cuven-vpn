package trackerdata_test

import (
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

func TestBuiltinLoads(t *testing.T) {
	c := trackerdata.Builtin()
	t.Logf("built-in v%d: %d services, %d suffixes, %d never-block, %d cloak targets",
		trackerdata.BuiltinVersion, len(c.Services), c.SuffixCount(), len(c.Allow), len(c.Cloak))
	if len(c.Services) < 100 || c.SuffixCount() < 350 {
		t.Errorf("built-in too small: %d services, %d suffixes", len(c.Services), c.SuffixCount())
	}
	// Ids are consecutive from 1 (append-only from here on).
	for i, s := range c.Services {
		if int(s.ID) != i+1 {
			t.Fatalf("id %d at %d", s.ID, i)
		}
	}
}

// The policy bounds that need the public suffix list (DESIGN13 §6): every catalogue suffix, never-block entry and
// cloak target is a real, registrable-or-deeper public name, not a public suffix, special-use name or multi-tenant
// zone. core/modules' tracker-core kind applies the same check to updates.
func TestBuiltinPolicy(t *testing.T) {
	c := trackerdata.Builtin()
	check := func(kind, name string) {
		switch code := names.Check(name, true, nil); code {
		case names.OK, names.ResolverHost, names.STUNHost, names.IPEcho:
		case names.MultiTenant, names.PathTenant:
			// A never-block entry may name one tenant host (raw.githubusercontent.com serves the module source); it
			// only ever passes more. A blocking entry may not: it would block other customers.
			if !strings.HasPrefix(kind, "never-block") {
				t.Errorf("%s %s: %s", kind, name, code)
			}
		default:
			t.Errorf("%s %s: %s", kind, name, code)
		}
	}
	for _, s := range c.Services {
		for _, suffix := range s.Names() {
			check("suffix", suffix)
		}
	}
	for _, name := range c.Allow {
		check("never-block", name)
	}
	for _, name := range trackerdata.NeverBlock {
		check("never-block floor", name)
	}
	for _, target := range c.Cloak {
		check("cloak", target.Suffix)
	}
}

func builtinFiles() map[string][]byte { return maps.Clone(trackerdata.BuiltinFiles()) }

func editCatalog(t *testing.T, edit func(services []map[string]any) []map[string]any) map[string][]byte {
	t.Helper()
	files := builtinFiles()
	var doc struct {
		V        int              `json:"v"`
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(files[trackerdata.CatalogFile], &doc); err != nil {
		t.Fatal(err)
	}
	doc.Services = edit(doc.Services)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	files[trackerdata.CatalogFile] = out
	return files
}

func TestLoadRefuses(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files func() map[string][]byte
		want  error
	}{
		{"must-block missing", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				for _, svc := range s {
					var kept []any
					for _, x := range svc["suffixes"].([]any) {
						if x != "doubleclick.net" {
							kept = append(kept, x)
						}
					}
					svc["suffixes"] = kept
				}
				return s
			})
		}, trackerdata.ErrBounds},
		{"never-block covered", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				s[0]["suffixes"] = append(s[0]["suffixes"].([]any), "githubusercontent.com")
				return s
			})
		}, trackerdata.ErrBounds},
		{"listed under never-block", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				s[0]["suffixes"] = append(s[0]["suffixes"].([]any), "metrics.apple.com")
				return s
			})
		}, trackerdata.ErrBounds},
		{"duplicate id", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any { s[1]["id"] = s[0]["id"]; return s })
		}, trackerdata.ErrFormat},
		{"unknown category", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any { s[0]["cat"] = "malware"; return s })
		}, trackerdata.ErrFormat},
		{"ack without lab evidence", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any { s[0]["ack"] = true; return s })
		}, trackerdata.ErrBounds},
		{"wildcard", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				s[0]["suffixes"] = append(s[0]["suffixes"].([]any), "*.evil.example")
				return s
			})
		}, trackerdata.ErrFormat},
		{"ip literal", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				s[0]["suffixes"] = append(s[0]["suffixes"].([]any), "10.1.2.3")
				return s
			})
		}, trackerdata.ErrFormat},
		{"unknown field", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any { s[0]["extra"] = 1; return s })
		}, trackerdata.ErrFormat},
		{"unknown file", func() map[string][]byte {
			f := builtinFiles()
			f["code.js"] = []byte("x")
			return f
		}, trackerdata.ErrFormat},
		{"cloak under never-block", func() map[string][]byte {
			f := builtinFiles()
			f[trackerdata.CloakFile] = []byte(`{"v":1,"targets":[{"suffix":"x.apple.com","service":1,"evidence":"https://example.com"}]}`)
			return f
		}, trackerdata.ErrBounds},
		{"too many suffixes for v1", func() map[string][]byte {
			return editCatalog(t, func(s []map[string]any) []map[string]any {
				var many []any
				for i := range trackerdata.MaxSuffixesV1 {
					many = append(many, "t"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+"-"+itoa(i)+".tracker-test.com")
				}
				s[0]["suffixes"] = append(s[0]["suffixes"].([]any), many...)
				return s
			})
		}, trackerdata.ErrBounds},
	} {
		if _, err := trackerdata.Load(tc.files(), 1); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestChurn(t *testing.T) {
	prev := trackerdata.Builtin()
	if !trackerdata.Churn(prev, prev) {
		t.Fatal("identical catalogues")
	}
	next, err := trackerdata.Load(editCatalog(t, func(s []map[string]any) []map[string]any {
		for _, svc := range s[len(s)/2:] {
			if len(svc["suffixes"].([]any)) > 1 {
				svc["suffixes"] = svc["suffixes"].([]any)[:1]
			}
		}
		return s
	}), 1)
	if err != nil {
		t.Fatal(err)
	}
	if trackerdata.Churn(prev, next) {
		t.Error("an update dropping many suffixes passed the churn bound")
	}
}

func FuzzCatalog(f *testing.F) {
	f.Add(trackerdata.BuiltinFiles()[trackerdata.CatalogFile], []byte("a.example\n"))
	f.Add([]byte(`{"v":1,"services":[{"id":1,"name":"x","cat":"ads","suffixes":["doubleclick.net"],"evidence":"https://e"}]}`), []byte(""))
	f.Fuzz(func(t *testing.T, catalog, allow []byte) {
		files := map[string][]byte{trackerdata.CatalogFile: catalog, trackerdata.AllowFile: allow}
		c, err := trackerdata.Load(files, 2)
		if err != nil {
			return
		}
		for _, s := range c.Services {
			for _, suffix := range s.Suffixes {
				if !trackerdata.ValidName(suffix) {
					t.Fatal("invalid suffix accepted")
				}
			}
		}
	})
}

// A verified service must have every suffix named by a source; a missing tier loads as documented.
func TestTiers(t *testing.T) {
	c := trackerdata.Builtin()
	vs, _, ds, _ := c.TierCounts()
	if vs == 0 || ds == 0 {
		t.Fatalf("tiers %d verified, %d documented", vs, ds)
	}
	files := editCatalog(t, func(s []map[string]any) []map[string]any {
		s[0]["tier"] = "verified"
		s[0]["sources"] = []any{map[string]any{"url": "https://example.com/doc", "names": []any{s[0]["suffixes"].([]any)[0]}}}
		delete(s[1], "tier")
		return s
	})
	if _, err := trackerdata.Load(files, 1); !errors.Is(err, trackerdata.ErrBounds) || len(c.Services[0].Suffixes) < 2 {
		t.Fatalf("verified with an unnamed suffix: %v", err)
	}
	files = editCatalog(t, func(s []map[string]any) []map[string]any {
		s[0]["tier"] = "verified"
		s[0]["sources"] = []any{map[string]any{"url": "https://example.com/doc", "names": s[0]["suffixes"]}}
		delete(s[1], "tier")
		return s
	})
	loaded, err := trackerdata.Load(files, 1)
	if err != nil || !loaded.Services[0].Verified() || loaded.Services[1].Tier != trackerdata.TierDocumented {
		t.Fatalf("%v", err)
	}
	files = editCatalog(t, func(s []map[string]any) []map[string]any { s[0]["tier"] = "trusted"; return s })
	if _, err := trackerdata.Load(files, 1); !errors.Is(err, trackerdata.ErrFormat) {
		t.Fatal("unknown tier accepted")
	}
}

// A verified service may carry documented names: no source needed, never in both lists, never in a documented
// service, and they load as listed names.
func TestDocumentedNamesInVerifiedService(t *testing.T) {
	verify := func(s map[string]any) {
		s["tier"] = "verified"
		s["sources"] = []any{map[string]any{"url": "https://example.com/doc", "names": s["suffixes"]}}
	}
	files := editCatalog(t, func(s []map[string]any) []map[string]any {
		verify(s[0])
		s[0]["documented"] = []any{"unverified-host.tracker-test.com"}
		return s
	})
	c, err := trackerdata.Load(files, 1)
	if err != nil || len(c.Services[0].Documented) != 1 || len(c.Services[0].Names()) != len(c.Services[0].Suffixes)+1 {
		t.Fatalf("%v", err)
	}
	for name, edit := range map[string]func(s []map[string]any) []map[string]any{
		"in both lists": func(s []map[string]any) []map[string]any {
			verify(s[0])
			s[0]["documented"] = []any{s[0]["suffixes"].([]any)[0]}
			return s
		},
		"in a documented service": func(s []map[string]any) []map[string]any {
			s[1]["documented"] = []any{"unverified-host.tracker-test.com"}
			return s
		},
		"invalid name": func(s []map[string]any) []map[string]any {
			verify(s[0])
			s[0]["documented"] = []any{"*.tracker-test.com"}
			return s
		},
	} {
		if _, err := trackerdata.Load(editCatalog(t, edit), 1); !errors.Is(err, trackerdata.ErrFormat) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A counted-only name inside a verified zone would take that subtree over (the longest listed suffix decides):
// refused, whether a documented service's suffix or a verified service's documented name. A verified name inside a
// documented zone is fine (it blocks its own subtree).
func TestCountedInsideVerifiedRefused(t *testing.T) {
	verify := func(s map[string]any) {
		s["tier"] = "verified"
		s["sources"] = []any{map[string]any{"url": "https://example.com/doc", "names": s["suffixes"]}}
	}
	inside := func(s []map[string]any, label string) string {
		return label + "." + s[0]["suffixes"].([]any)[0].(string)
	}
	for name, edit := range map[string]func(s []map[string]any) []map[string]any{
		"documented service's suffix": func(s []map[string]any) []map[string]any {
			verify(s[0])
			s[1]["tier"] = "documented"
			s[1]["suffixes"] = append(s[1]["suffixes"].([]any), inside(s, "ssl"), inside(s, "x.www"))
			return s
		},
		"verified service's documented name": func(s []map[string]any) []map[string]any {
			verify(s[0])
			s[0]["documented"] = []any{inside(s, "www")}
			return s
		},
		"another verified service's documented name": func(s []map[string]any) []map[string]any {
			verify(s[0])
			verify(s[1])
			s[1]["documented"] = []any{inside(s, "www")}
			return s
		},
	} {
		if _, err := trackerdata.Load(editCatalog(t, edit), 1); !errors.Is(err, trackerdata.ErrBounds) {
			t.Errorf("%s: %v", name, err)
		}
	}
	ok := editCatalog(t, func(s []map[string]any) []map[string]any {
		s[0]["tier"] = "documented"
		delete(s[0], "sources")
		s[1]["suffixes"] = append(s[1]["suffixes"].([]any), inside(s, "api"))
		verify(s[1])
		return s
	})
	if _, err := trackerdata.Load(ok, 1); err != nil {
		t.Fatalf("a verified name inside a documented zone: %v", err)
	}
}

// A source name "*.zone" verifies the suffix zone and the names inside it, not a sibling or a parent zone.
func TestTiersZoneWildcard(t *testing.T) {
	load := func(names []any, suffixes []any) error {
		_, err := trackerdata.Load(editCatalog(t, func(s []map[string]any) []map[string]any {
			s[0]["tier"] = "verified"
			s[0]["suffixes"] = suffixes
			s[0]["sources"] = []any{map[string]any{"url": "https://example.com/csp", "names": names}}
			return s
		}), 1)
		return err
	}
	keep := func(extra ...any) []any {
		// Service 0 keeps its own names (the must-block floor holds); they are named explicitly.
		c := trackerdata.Builtin()
		out := []any{}
		for _, n := range c.Services[0].Suffixes {
			out = append(out, n)
		}
		return append(out, extra...)
	}
	named := keep()
	if err := load(append(named, "*.collect-test.com"), keep("collect-test.com", "edge.collect-test.com")); err != nil {
		t.Fatalf("zone and a name inside it: %v", err)
	}
	if err := load(append(named, "*.collect-test.com"), keep("other-test.com")); !errors.Is(err, trackerdata.ErrBounds) {
		t.Fatalf("a sibling zone verified: %v", err)
	}
	if err := load(append(named, "*.edge.collect-test.com"), keep("collect-test.com")); !errors.Is(err, trackerdata.ErrBounds) {
		t.Fatalf("a parent zone verified: %v", err)
	}
	if err := load(append(named, "*.*.collect-test.com"), keep("collect-test.com")); !errors.Is(err, trackerdata.ErrFormat) {
		t.Fatalf("a malformed zone: %v", err)
	}
}
