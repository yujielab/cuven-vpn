package modules

import (
	"bytes"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// builtinSources maps each module's payload files to the embedded sources they must equal.
func builtinSources() map[string]map[string]string {
	sources := map[string]map[string]string{
		Shaper:         {"model.json": "core/shaping/model/default.json"},
		DomainRisk:     {"model.bin": "core/exempt/clean/dga/model.bin"},
		ExemptionGuard: {},
	}
	for _, file := range clean.ReferenceFiles {
		sources[DomainRisk][file] = "core/exempt/clean/data/" + file
	}
	for _, file := range names.ListFiles {
		sources[ExemptionGuard][file] = "core/exempt/names/data/" + file
	}
	return sources
}

// The repository's modules/ directory verifies against the pinned key, and its version 1 of every module is the
// built-in payload, byte for byte.
func TestPublishedModules(t *testing.T) {
	index := repoFile(t, "modules/index.json")
	sig := repoFile(t, "modules/index.json.sig")
	parsed, err := ParseIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	at := parsed.Issued.Add(time.Hour)
	if _, err := VerifyIndex(PinnedKeys(), index, sig, at); err != nil {
		t.Fatalf("the published index does not verify against the pinned key: %v", err)
	}
	if parsed.Expires.Sub(parsed.Issued) < 300*24*time.Hour {
		t.Fatalf("the published index expires soon after it was issued: %s", parsed.Expires)
	}
	sources := builtinSources()
	seen := map[string]bool{}
	for _, entry := range parsed.Modules {
		data := repoFile(t, "modules/"+entry.File)
		if int64(len(data)) != entry.Size || sha256Hex(data) != entry.SHA256 {
			t.Fatalf("%s: size or hash differs from the index", entry.File)
		}
		p, err := ParsePackage(data)
		if err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		if err := ValidatePackage(p); err != nil {
			t.Fatalf("%s: %v", entry.File, err)
		}
		want, err := EntryFor(data, entry.File)
		if err != nil || want != entry {
			t.Fatalf("%s: index entry %+v, want %+v (%v)", entry.File, entry, want, err)
		}
		if entry.Version != builtinOf(entry.ID) {
			continue
		}
		seen[entry.ID] = true
		def := definitions[entry.ID]
		files := p.payload()
		if entry.ID == Throttle {
			payload, err := def.load(files)
			if err != nil || payload.(wg.ThrottleParams) != wg.DefaultThrottleParams() {
				t.Fatalf("published throttle v1 is not the built-in parameters: %v", err)
			}
		} else {
			for name, source := range sources[entry.ID] {
				if !bytes.Equal(files[name], repoFile(t, source)) {
					t.Fatalf("%s v1 %s differs from %s", entry.ID, name, source)
				}
			}
		}
		// Every case of the published version 1, required or not, passes on the built-in payload, so its
		// comparison shows a clean card.
		builtin, err := def.builtin()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range unionCases(def, &version{cases: p.Cases}, nil) {
			if r := def.run(builtin, c); !r.Pass {
				t.Errorf("%s case %q fails on the built-in: %s", entry.ID, c.Name, r.Output)
			}
		}
	}
	// Cuven Sulfur's built-in v1 has no payload of its own (it names the legacy modules in use), so it is not
	// published; old apps ignore a later "sulfur" entry.
	for _, id := range moduleOrder {
		if !seen[id] && id != Sulfur {
			t.Errorf("%s v1 is not published", id)
		}
	}
	// Nothing unlisted sits in packages/.
	stored, _ := filepath.Glob(filepath.Join("..", "..", "modules", "packages", "*"))
	listed := make([]string, 0, len(parsed.Modules))
	for _, entry := range parsed.Modules {
		listed = append(listed, filepath.Base(entry.File))
	}
	for i := range stored {
		stored[i] = filepath.Base(stored[i])
	}
	sort.Strings(stored)
	sort.Strings(listed)
	if len(stored) != len(listed) {
		t.Fatalf("packages/ holds %v, the index lists %v", stored, listed)
	}

	// A check against the published index reports everything up to date.
	r, err := Open(Options{Dir: t.TempDir(), Now: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	check, err := r.CheckIndex(index, sig)
	if err != nil {
		t.Fatal(err)
	}
	if len(check.Available) != len(moduleOrder)-1 {
		t.Fatalf("available %+v", check.Available)
	}
	// The shaper's published v1 entry keeps the title it was signed with; the module was renamed when mode 1 moved to
	// the provable channel, and its next publication (v2, channel.cvch) carries the new title.
	publishedTitle := map[string]string{Shaper: "神经网络流量整形模型"}
	for _, a := range check.Available {
		title := definitions[a.ID].title
		if old, ok := publishedTitle[a.ID]; ok {
			title = old
		}
		if a.Newer || a.Version != builtinOf(a.ID) || a.Title != title {
			t.Fatalf("published v1 offered as an update: %+v", a)
		}
	}
	// Version 1 is compiled in: staging it is refused.
	if err := r.Stage(Throttle, builtinOf(Throttle), repoFile(t, "modules/packages/throttle-1.json")); err == nil {
		t.Fatal("staging the published built-in version was accepted")
	}
}
