package cuventransport

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestGeneratedDecoySite: one seed always gives the same site, two seeds give different front pages, and the
// generated site answers "/" with a page and a missing path with its own non-empty 404 page.
func TestGeneratedDecoySite(t *testing.T) {
	built := time.Date(2026, 11, 3, 10, 0, 0, 0, time.UTC)
	seedA, seedB := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	a, err := GenerateDecoySite(seedA, built)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := GenerateDecoySite(seedA, built)
	b, _ := GenerateDecoySite(seedB, built)
	ia, _ := fs.ReadFile(a.FS, "index.html")
	ia2, _ := fs.ReadFile(a2.FS, "index.html")
	ib, _ := fs.ReadFile(b.FS, "index.html")
	if !bytes.Equal(ia, ia2) || bytes.Equal(ia, ib) || len(ia) == 0 {
		t.Fatal("site not deterministic per seed or not distinct across seeds")
	}
	h := generatedSiteHandler(a)
	for _, c := range []struct {
		path string
		code int
	}{{"/", 200}, {"/missing", 404}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, c.path, nil))
		if w.Code != c.code || w.Body.Len() == 0 {
			t.Errorf("%s: %d with %d bytes", c.path, w.Code, w.Body.Len())
		}
	}
	t.Logf("%s", ia)
}
