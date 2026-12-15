package cuventransport

import (
	"crypto/sha256"
	"html"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// tagRE strips HTML tags; wordRE picks visible words (letters/digits, with an internal apostrophe); the attr/main
// REs pull class/id markup tokens and the 404 message line.
var (
	tagRE   = regexp.MustCompile(`(?s)<[^>]*>`)
	wordRE  = regexp.MustCompile(`[a-z0-9]+(?:'[a-z0-9]+)?`)
	attrRE  = regexp.MustCompile(`(?:class|id)\s*=\s*"([^"]*)"`)
	mainRE  = regexp.MustCompile(`(?s)<main>(.*?)</main>`)
	innerRE = regexp.MustCompile(`(?s)<p>(.*?)</p>`)
)

func visibleWords(page []byte) []string {
	text := strings.ToLower(html.UnescapeString(tagRE.ReplaceAllString(string(page), " ")))
	return wordRE.FindAllString(text, -1)
}

// fourWordPhrases returns the set of 4-word phrases in a page's visible text (a set, so a phrase repeated on one
// page counts once toward its page frequency).
func fourWordPhrases(page []byte) map[string]struct{} {
	w := visibleWords(page)
	out := make(map[string]struct{})
	for i := 0; i+4 <= len(w); i++ {
		out[strings.Join(w[i:i+4], " ")] = struct{}{}
	}
	return out
}

// markupTokens returns the set of class and id attribute values on a page (each whitespace-separated class token
// and each id). A prober keys on a class or id that a template always emits; a per-install site must not share one.
func markupTokens(page []byte) map[string]struct{} {
	out := make(map[string]struct{})
	for _, m := range attrRE.FindAllStringSubmatch(string(page), -1) {
		for _, tok := range strings.Fields(m[1]) {
			out[tok] = struct{}{}
		}
	}
	return out
}

// notFoundLine returns the 404 page's message line (the first <p> inside <main>, tags stripped), which must not be
// a fixed sentence across the fleet.
func notFoundLine(page []byte) string {
	main := mainRE.FindSubmatch(page)
	if main == nil {
		return ""
	}
	p := innerRE.FindSubmatch(main[1])
	if p == nil {
		return ""
	}
	text := html.UnescapeString(tagRE.ReplaceAllString(string(p[1]), " "))
	return strings.Join(strings.Fields(text), " ")
}

func v2Seed(i int) []byte {
	h := sha256.Sum256([]byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24)})
	return append([]byte{decoySiteV2}, h[:]...)
}

// TestDecoySiteV2FleetUnlinkable builds the generator-v2 site for 10k seeds and checks that no 4-word phrase, no
// markup class/id token and no 404 message line appears on more than 2% of front pages — so a prober cannot hash
// a page, a phrase or a class and find the rest of the default-relay fleet.
func TestDecoySiteV2FleetUnlinkable(t *testing.T) {
	const n = 10000
	limit := n * 2 / 100 // 2%
	built := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)

	phrase := map[string]int{}
	markup := map[string]int{}
	notFound := map[string]int{}
	for i := range n {
		site, err := GenerateDecoySite(v2Seed(i), built)
		if err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		front, err := fs.ReadFile(site.FS, "index.html")
		if err != nil || len(front) == 0 {
			t.Fatalf("seed %d: no front page: %v", i, err)
		}
		for p := range fourWordPhrases(front) {
			phrase[p]++
		}
		for m := range markupTokens(front) {
			markup[m]++
		}
		notFound[notFoundLine(site.NotFound)]++
	}

	worst := func(counts map[string]int) (string, int) {
		var key string
		max := 0
		for k, c := range counts {
			if c > max {
				key, max = k, c
			}
		}
		return key, max
	}

	if k, c := worst(phrase); c > limit {
		t.Errorf("4-word phrase %q on %d/%d front pages (%.2f%%), over the 2%% bound", k, c, n, 100*float64(c)/n)
	}
	if k, c := worst(markup); c > limit {
		t.Errorf("markup token %q on %d/%d front pages (%.2f%%), over the 2%% bound", k, c, n, 100*float64(c)/n)
	}
	if k, c := worst(notFound); c > limit {
		t.Errorf("404 line %q on %d/%d pages (%.2f%%), over the 2%% bound", k, c, n, 100*float64(c)/n)
	}
	if t.Failed() {
		return
	}
	pk, pc := worst(phrase)
	mk, mc := worst(markup)
	nk, nc := worst(notFound)
	t.Logf("10k seeds: worst 4-word phrase %q %.2f%%; worst markup token %q %.2f%%; worst 404 line %q %.2f%%",
		pk, 100*float64(pc)/n, mk, 100*float64(mc)/n, nk, 100*float64(nc)/n)
}

// TestDecoySiteVersionByte: the first seed byte selects the generator. v1 and v2 are both deterministic per seed,
// the same entropy under v1 and v2 gives different sites (so a version bump rotates the fleet), and either version
// serves "/" and a non-empty 404 the same way (the H1/H2/H3 serving path is unchanged).
func TestDecoySiteVersionByte(t *testing.T) {
	built := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	var ent [32]byte
	for i := range ent {
		ent[i] = byte(i + 1)
	}
	v1 := append([]byte{decoySiteV1}, ent[:]...)
	v2 := append([]byte{decoySiteV2}, ent[:]...)

	s1, err := GenerateDecoySite(v1, built)
	if err != nil {
		t.Fatal(err)
	}
	s1b, _ := GenerateDecoySite(v1, built)
	s2, err := GenerateDecoySite(v2, built)
	if err != nil {
		t.Fatal(err)
	}
	f1, _ := fs.ReadFile(s1.FS, "index.html")
	f1b, _ := fs.ReadFile(s1b.FS, "index.html")
	f2, _ := fs.ReadFile(s2.FS, "index.html")
	if string(f1) != string(f1b) {
		t.Fatal("v1 not deterministic for a seed")
	}
	if string(f1) == string(f2) {
		t.Fatal("v1 and v2 produced the same site for the same entropy")
	}
	// v2 front page carries no class="posts" (v1's fleet-wide list class).
	if strings.Contains(string(f2), "class=\"posts\"") {
		t.Error("v2 front page still carries the fixed class=\"posts\"")
	}

	for name, site := range map[string]*GeneratedSite{"v1": s1, "v2": s2} {
		h := site.Handler()
		for _, c := range []struct {
			path string
			code int
		}{{"/", 200}, {"/missing", 404}} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, c.path, nil))
			if w.Code != c.code || w.Body.Len() == 0 {
				t.Errorf("%s %s: got %d with %d bytes", name, c.path, w.Code, w.Body.Len())
			}
		}
	}
}
