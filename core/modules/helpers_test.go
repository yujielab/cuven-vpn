package modules

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/clean"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
	"github.com/yujielab/cuven-vpn/core/shaping"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// testNow is the clock of the test registries.
var testNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

// publisher plays the owner: it signs indexes of packages with its own key.
type publisher struct {
	t       *testing.T
	private ed25519.PrivateKey
	key     TrustedKey
	seq     uint64
	// packages are the encoded packages of the next index, by "id-version".
	packages map[string][]byte
}

func newPublisher(t *testing.T) *publisher {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &publisher{t: t, private: private, key: TrustedKey{ID: KeyID(public), Public: public}, packages: map[string][]byte{}}
}

func (p *publisher) keys() []TrustedKey { return []TrustedKey{p.key} }

// add packs a package and returns its encoding.
func (p *publisher) add(id string, number int64, files map[string][]byte, cases []Case) []byte {
	p.t.Helper()
	def := definitions[id]
	// BoundsVersion 1 unless the package needs 2: a file outside the v1 set, or a case site.
	bounds := max(1, def.minBounds)
	for name := range files {
		if !def.hasFile(name) {
			bounds = 2
		}
	}
	for _, c := range cases {
		if c.Site != "" {
			bounds = 2
		}
	}
	pkg, err := NewPackage(Manifest{ID: id, Version: number, Title: def.title, Kind: def.kind, Notes: "测试版本", Bounds: bounds}, files, cases)
	if err != nil {
		p.t.Fatalf("NewPackage %s v%d: %v", id, number, err)
	}
	data, err := EncodePackage(pkg)
	if err != nil {
		p.t.Fatal(err)
	}
	p.packages[packageName(id, number)] = data
	return data
}

func packageName(id string, number int64) string {
	return id + "-" + strconv.FormatInt(number, 10) + ".json"
}

// publish returns a signed index of the added packages, issued at testNow and valid for a year.
func (p *publisher) publish() (index, sig []byte) {
	p.t.Helper()
	p.seq++
	return p.publishAt(p.seq, testNow.Add(-time.Hour), testNow.AddDate(1, 0, 0))
}

func (p *publisher) publishAt(seq uint64, issued, expires time.Time) (index, sig []byte) {
	p.t.Helper()
	idx := &Index{V: IndexVersion, Seq: seq, Issued: issued, Expires: expires, Modules: []IndexEntry{}}
	names := make([]string, 0, len(p.packages))
	for name := range p.packages {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry, err := EntryFor(p.packages[name], "packages/"+name)
		if err != nil {
			p.t.Fatal(err)
		}
		idx.Modules = append(idx.Modules, entry)
	}
	data, err := EncodeIndex(idx)
	if err != nil {
		p.t.Fatal(err)
	}
	return data, Sign(p.private, data)
}

// openRegistry opens a test registry in a new directory, trusting pub, without publishing.
func openRegistry(t *testing.T, pub *publisher) *Registry {
	t.Helper()
	r, err := Open(Options{Dir: t.TempDir(), Keys: pub.keys(), Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reopen(t *testing.T, r *Registry, publish bool) *Registry {
	t.Helper()
	again, err := Open(Options{Dir: r.dir, Keys: r.keys, Now: r.now, Publish: publish})
	if err != nil {
		t.Fatal(err)
	}
	return again
}

// Payloads of test versions.

func throttleFiles(t *testing.T, mutate func(*wg.ThrottleParams)) map[string][]byte {
	t.Helper()
	p := wg.DefaultThrottleParams()
	if mutate != nil {
		mutate(&p)
	}
	data, err := EncodeThrottleParams(p)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"params.json": data}
}

func guardFiles(t *testing.T, mutate func(*names.Lists)) map[string][]byte {
	t.Helper()
	lists := names.BuiltinLists()
	if mutate != nil {
		mutate(&lists)
	}
	files := map[string][]byte{}
	for _, file := range names.ListFiles {
		var buf bytes.Buffer
		for _, entry := range lists.Entries(file) {
			buf.WriteString(entry + "\n")
		}
		files[file] = buf.Bytes()
	}
	return files
}

// repoFile reads a file of the repository relative to the repository root.
func repoFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func domainRiskFiles(t *testing.T, extraTracker string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{"model.bin": repoFile(t, "core/exempt/clean/dga/model.bin")}
	for _, file := range clean.ReferenceFiles {
		files[file] = repoFile(t, "core/exempt/clean/data/"+file)
	}
	if extraTracker != "" {
		files["trackers.txt"] = append(append([]byte(nil), files["trackers.txt"]...), "\n"+extraTracker+"\n"...)
	}
	return files
}

// shaperFiles returns the embedded model with its first output bias moved by shift: a valid, different model.
func shaperFiles(t *testing.T, shift float64) map[string][]byte {
	t.Helper()
	m, err := shaping.DefaultModel()
	if err != nil {
		t.Fatal(err)
	}
	last := &m.Layers[len(m.Layers)-1]
	last.Biases[0] += shift
	var buf bytes.Buffer
	if err := m.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"model.json": buf.Bytes()}
}

// resetConsumers restores every consumer package's built-in payload after a test that published.
func resetConsumers(t *testing.T) {
	t.Cleanup(func() {
		for _, def := range definitions {
			def.apply(nil)
		}
	})
}

// builtinOf returns the built-in version of a registered module, or 0.
func builtinOf(id string) int64 {
	if def := definitions[id]; def != nil {
		return def.builtinVersion
	}
	return 0
}

// listLegacy returns r.List() without Cuven Sulfur's row, so the four legacy modules keep their positions.
func listLegacy(r *Registry) []ListEntry {
	var out []ListEntry
	for _, e := range r.List() {
		if e.ID != Sulfur {
			out = append(out, e)
		}
	}
	return out
}
