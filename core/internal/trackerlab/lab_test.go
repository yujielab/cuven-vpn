//go:build trackerlab

package trackerlab

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

func committed(t *testing.T) (*Catalog, *NeverList) {
	t.Helper()
	data, err := os.ReadFile("data/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCatalog(data)
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile("data/never.json")
	if err != nil {
		t.Fatal(err)
	}
	n, err := ParseNever(data)
	if err != nil {
		t.Fatal(err)
	}
	return c, n
}

func TestCommittedCatalogLints(t *testing.T) {
	c, n := committed(t)
	for _, p := range Lint(c, n, nil) {
		t.Error(p)
	}
	if len(c.Services) < 10 || len(n.Entries) < 5 {
		t.Fatalf("%d services, %d never-block names", len(c.Services), len(n.Entries))
	}
}

// Oracle (iv), offline: the evidence lock written by the last live run names every catalogue suffix and never-block
// name on the page that cites it, with no missing name and no fetch error. cuven-tracker-lab verify re-runs it live.
func TestEvidenceLockCoversCatalog(t *testing.T) {
	c, n := committed(t)
	data, err := os.ReadFile("data/evidence.lock.json")
	if err != nil {
		t.Fatal(err)
	}
	var records []EvidenceRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatal(err)
	}
	found := map[string]map[string]bool{}
	for _, r := range records {
		if r.Error != "" || len(r.Missing) > 0 || len(r.SHA256) != 64 {
			t.Errorf("%s: %s %v", r.URL, r.Error, r.Missing)
		}
		found[r.URL] = map[string]bool{}
		for name, quote := range r.Found {
			if !strings.Contains(strings.ToLower(quote), name) {
				t.Errorf("%s: quote for %s does not contain it", r.URL, name)
			}
			found[r.URL][name] = true
		}
	}
	for _, s := range c.Services {
		for _, e := range s.Evidence {
			for _, name := range e.Covers {
				if !found[e.URL][name] {
					t.Errorf("service %d: %s not verified on %s", s.ID, name, e.URL)
				}
			}
		}
	}
	for _, e := range n.Entries {
		if !found[e.Evidence][e.Name] {
			t.Errorf("never-block %s not verified on %s", e.Name, e.Evidence)
		}
	}
}

// Oracle (iii): at least 99.5 % of the well-known apex domains stay reachable, and no never-block name is covered.
func TestApexReachability(t *testing.T) {
	c, n := committed(t)
	data, err := os.ReadFile("../../exempt/clean/data/wellknown.txt")
	if err != nil {
		t.Fatal(err)
	}
	var apexes []string
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			apexes = append(apexes, line)
		}
	}
	reachable, blocked, neverCovered := Reachability(c, apexes, n)
	if len(apexes) < 4000 || reachable*1000 < len(apexes)*995 || len(neverCovered) > 0 {
		t.Fatalf("%d of %d apexes reachable (blocked %v); never-block covered %v", reachable, len(apexes), blocked, neverCovered)
	}
	t.Logf("%d of %d well-known apex domains reachable; blocked: %v", reachable, len(apexes), blocked)
}

// fictionalNames lets lint accept the fictional names under reserved TLDs the tests use.
func fictionalNames(t *testing.T) {
	saved := guardCheck
	guardCheck = func(string) error { return nil }
	t.Cleanup(func() { guardCheck = saved })
}

func TestLintRefuses(t *testing.T) {
	fictionalNames(t)
	ok := func() *Catalog {
		return &Catalog{V: 1, Services: []Service{{ID: 1, Name: "Vendor", Cat: CatAnalytics, Suffixes: []string{"collect.vendor.example"},
			Evidence: []Evidence{{URL: "https://docs.vendor.example/endpoints", Covers: []string{"collect.vendor.example"}}}}}}
	}
	if p := Lint(ok(), nil, nil); len(p) != 0 {
		t.Fatalf("a valid catalogue: %v", p)
	}
	cases := map[string]func(c *Catalog, n *NeverList){
		"no evidence":   func(c *Catalog, n *NeverList) { c.Services[0].Evidence = nil },
		"http evidence": func(c *Catalog, n *NeverList) { c.Services[0].Evidence[0].URL = "http://docs.vendor.example" },
		"public suffix": func(c *Catalog, n *NeverList) {
			c.Services[0].Suffixes = []string{"co.uk"}
			c.Services[0].Evidence[0].Covers = []string{"co.uk"}
		},
		"multi-tenant": func(c *Catalog, n *NeverList) {
			c.Services[0].Suffixes = []string{"github.io"}
			c.Services[0].Evidence[0].Covers = []string{"github.io"}
		},
		"ip literal": func(c *Catalog, n *NeverList) {
			c.Services[0].Suffixes = []string{"192.0.2.1"}
			c.Services[0].Evidence[0].Covers = []string{"192.0.2.1"}
		},
		"category":          func(c *Catalog, n *NeverList) { c.Services[0].Cat = "other" },
		"ack":               func(c *Catalog, n *NeverList) { c.Services[0].Ack = true },
		"id 0":              func(c *Catalog, n *NeverList) { c.Services[0].ID = 0 },
		"duplicate id":      func(c *Catalog, n *NeverList) { c.Services = append(c.Services, c.Services[0]) },
		"never-block floor": func(c *Catalog, n *NeverList) { n.Entries[0].Name = "login.collect.vendor.example" },
		"never above":       func(c *Catalog, n *NeverList) { n.Entries[0].Name = "vendor.example" },
		"redundant": func(c *Catalog, n *NeverList) {
			c.Services[0].Suffixes = []string{"a.collect.vendor.example", "collect.vendor.example"}
			c.Services[0].Evidence[0].Covers = c.Services[0].Suffixes
		},
	}
	for name, mutate := range cases {
		c := ok()
		n := &NeverList{V: 1, Entries: []NeverName{{Name: "login.vendor.example", Why: "sign-in", Evidence: "https://docs.vendor.example/login"}}}
		mutate(c, n)
		if len(Lint(c, n, nil)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// Append-only ids and churn.
	prev := ok()
	renamed := ok()
	renamed.Services[0].Name = "Other"
	if len(Lint(renamed, nil, prev)) == 0 {
		t.Error("a renamed id was accepted")
	}
	removed := &Catalog{V: 1, Services: append(ok().Services, Service{ID: 2, Name: "Other", Cat: CatAds, Suffixes: []string{"ads.other.example"},
		Evidence: []Evidence{{URL: "https://docs.other.example", Covers: []string{"ads.other.example"}}}})}
	if len(Lint(ok(), nil, removed)) == 0 {
		t.Error("a service removed without retiring its id was accepted")
	}
	retiredOK := ok()
	retiredOK.Retired = []uint16{2}
	for _, p := range Lint(retiredOK, nil, removed) {
		if !strings.HasPrefix(p, "churn") { // removing half the suffixes is churn, reported apart
			t.Errorf("a retired removal: %v", p)
		}
	}
	reused := ok()
	reused.Retired = []uint16{1}
	if len(Lint(reused, nil, nil)) == 0 {
		t.Error("a retired id was reused")
	}
	guardCheck = func(name string) error { // the real guard for the bounds cases
		if code := names.Check(name, true, nil); code != names.OK {
			return fmt.Errorf("%s", code)
		}
		return nil
	}
	for _, bad := range []string{"localhost.localdomain", "raw.githubusercontent.com", "dns.google", "collect.vendor.test"} {
		c := ok()
		c.Services[0].Suffixes = []string{bad}
		c.Services[0].Evidence[0].Covers = []string{bad}
		if len(Lint(c, nil, nil)) == 0 {
			t.Errorf("%s accepted as a catalogue name", bad)
		}
	}
	churned := ok()
	churned.Services[0].Suffixes = []string{"other.vendor.example"}
	churned.Services[0].Evidence[0].Covers = churned.Services[0].Suffixes
	if len(Lint(churned, nil, prev)) == 0 {
		t.Error("100 % churn was accepted")
	}
}

func TestFindName(t *testing.T) {
	for page, want := range map[string]bool{
		`send to "https://collect.vendor.example/v1"`: true,
		`collect.vendor.example.`:                     true,
		`*.collect.vendor.example`:                    true,
		`api.collect.vendor.example`:                  false,
		`https://*.collect.vendor.example/x`:          true,
		`notcollect.vendor.example`:                   false,
		`collect.vendor.example-cdn.net`:              false,
		`collect.vendor.examples`:                     false,
		`collect.vendor.example.org`:                  false,
		`COLLECT.VENDOR.EXAMPLE`:                      true,
	} {
		if _, got := FindName(page, "collect.vendor.example"); got != want {
			t.Errorf("%q: %v", page, got)
		}
	}
}

// A name that appears only in the documentation site's own markup is not evidence.
func TestVisibleText(t *testing.T) {
	page := `<!doctype html><html><head><link rel="preconnect" href="https://only-in-markup.example">` +
		`<script>load("https://only-in-script.example")</script><style>.x{background:url(https://only-in-style.example)}</style></head>` +
		`<body><!-- https://only-in-comment.example --><p>Allow <code>collect.vendor.example</code> in your CSP.</p>` +
		`<a href="https://only-in-href.example">docs</a></body></html>`
	text := VisibleText([]byte(page), "text/html; charset=utf-8")
	for _, hidden := range []string{"only-in-markup.example", "only-in-script.example", "only-in-style.example", "only-in-comment.example", "only-in-href.example"} {
		if _, ok := FindName(text, hidden); ok {
			t.Errorf("%s counted as evidence", hidden)
		}
	}
	if _, ok := FindName(text, "collect.vendor.example"); !ok {
		t.Error("visible name not found")
	}
	// A bare "<" opens no tag and hides nothing.
	if _, ok := FindName(VisibleText([]byte(`<p>if a < b then collect.vendor.example > c</p>`), "text/html"), "collect.vendor.example"); !ok {
		t.Error("a bare < hid the name")
	}
	// Source code: names in comments are not evidence; names in code and string literals are.
	src := "// default: comment-only.vendor.example\n/* block-only.vendor.example\n * star-only.vendor.example */\n" +
		"# hash-only.vendor.example\nint x; /* inline-only.vendor.example */ int y;\n/*\nunprefixed-only.vendor.example\n*/\n<!-- md-only.vendor.example -->\n#define HOST @\"define.vendor.example\"\nlet host = \"https://collect.vendor.example\" // trailing-only.vendor.example\n"
	text = VisibleText([]byte(src), "text/plain")
	for _, hidden := range []string{"comment-only.vendor.example", "block-only.vendor.example", "star-only.vendor.example", "hash-only.vendor.example", "trailing-only.vendor.example", "inline-only.vendor.example", "unprefixed-only.vendor.example", "md-only.vendor.example"} {
		if _, ok := FindName(text, hidden); ok {
			t.Errorf("%s in a comment counted as evidence", hidden)
		}
	}
	for _, code := range []string{"collect.vendor.example", "define.vendor.example"} {
		if _, ok := FindName(text, code); !ok {
			t.Errorf("the code's host %s was not found", code)
		}
	}
}

func TestVerifier(t *testing.T) {
	hits, flaky := 0, 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("User-Agent") != userAgent {
			t.Errorf("user agent %q", r.Header.Get("User-Agent"))
		}
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<p>Endpoint: collect.vendor.example</p><script>other.vendor.example</script>`)
		case "/redirect-other":
			http.Redirect(w, r, "https://docs.other.example/ok", http.StatusFound)
		case "/redirect-http":
			http.Redirect(w, r, "http://docs.vendor.example/ok", http.StatusFound)
		case "/flaky":
			flaky++
			if flaky < 3 {
				http.Error(w, "busy", http.StatusServiceUnavailable)
				return
			}
			fmt.Fprint(w, "collect.vendor.example")
		case "/big":
			w.Write(make([]byte, maxEvidencePage+10))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	var slept time.Duration
	client := server.Client()
	client.CheckRedirect = sameHostHTTPS
	v := &Verifier{Client: client, Interval: 2 * time.Second, Now: func() time.Time { return now }, sleep: func(d time.Duration) { slept += d }}
	ctx := context.Background()
	rec := v.Verify(ctx, server.URL+"/ok", []string{"collect.vendor.example", "other.vendor.example"})
	if rec.Error != "" || rec.Found["collect.vendor.example"] == "" || !slices.Equal(rec.Missing, []string{"other.vendor.example"}) || rec.Fetched != "2026-12-02" {
		t.Fatalf("%+v", rec)
	}
	if rec = v.Verify(ctx, server.URL+"/missing", []string{"collect.vendor.example"}); rec.Error == "" {
		t.Fatal("404 verified")
	}
	if rec = v.Verify(ctx, server.URL+"/big", []string{"collect.vendor.example"}); rec.Error == "" {
		t.Fatal("oversized page verified")
	}
	if rec = v.Verify(ctx, "http://docs.vendor.example/", []string{"collect.vendor.example"}); rec.Error == "" {
		t.Fatal("plain http verified")
	}
	if rec = v.Verify(ctx, server.URL+"/redirect-http", []string{"collect.vendor.example"}); rec.Error == "" {
		t.Fatal("a redirect to plain http verified")
	}
	if rec = v.Verify(ctx, server.URL+"/redirect-other", []string{"collect.vendor.example"}); rec.Error == "" || !strings.Contains(rec.Error, "refused") {
		t.Fatalf("a redirect to another host verified: %+v", rec)
	}
	if rec = v.Verify(ctx, server.URL+"/flaky", []string{"collect.vendor.example"}); rec.Error != "" || len(rec.Missing) != 0 {
		t.Fatalf("a page that answered on the third try: %+v", rec)
	}
	if slept < 12*time.Second || hits != 8 {
		t.Fatalf("rate limit: slept %v over %d requests", slept, hits)
	}
}

func TestParseCT(t *testing.T) {
	body := []byte(`[{"name_value":"collect.vendor.example\n*.cdn.vendor.example"},{"name_value":"COLLECT.vendor.example."},` +
		`{"name_value":"vendor.example"},{"name_value":"evil-vendor.example\nother.example"},{"name_value":"bad name.vendor.example"}]`)
	got, err := ParseCT(body, "vendor.example")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"cdn.vendor.example", "collect.vendor.example", "vendor.example"}; !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	if _, err := ParseCT([]byte(`{`), "vendor.example"); err == nil {
		t.Fatal("bad JSON accepted")
	}
}

func TestRecallAndExport(t *testing.T) {
	c, n := committed(t)
	flows := []Flow{{"mixpanel", "api.mixpanel.com"}, {"amplitude", "api2.amplitude.com"}, {"newvendor", "collect.vendor.example"}}
	r := Recall(c, flows, map[string]bool{"amplitude": true, "newvendor": true})
	if r.Flows != 3 || r.Covered != 2 || r.HeldOutFlows != 2 || r.HeldOutCovered != 1 || len(r.Missed) != 1 {
		t.Fatalf("%+v", r)
	}
	catalog, allow, err := Export(c, n)
	if err != nil {
		t.Fatal(err)
	}
	var out ShieldCatalog
	if err := json.Unmarshal(catalog, &out); err != nil || len(out.Services) != len(c.Services) || out.Services[0].Evidence == "" {
		t.Fatalf("export: %v", err)
	}
	for _, e := range n.Entries {
		if !strings.Contains(string(allow), "\n"+e.Name+"\n") {
			t.Errorf("allow.txt lacks %s", e.Name)
		}
	}
}

func FuzzVisibleText(f *testing.F) {
	f.Add([]byte(`<p>collect.vendor.example</p><script>x</script><!-- y -->`), "collect.vendor.example")
	f.Add([]byte(`<scriptx>a</scriptx><style`), "a.example")
	f.Fuzz(func(t *testing.T, page []byte, name string) {
		text := VisibleText(page, "text/html")
		if len(text) > 2*len(page)+1 {
			t.Fatal("text grew")
		}
		FindName(text, strings.ToLower(name))
	})
}

func FuzzParseCT(f *testing.F) {
	f.Add([]byte(`[{"name_value":"a.vendor.example\n*.b.vendor.example"}]`))
	f.Fuzz(func(t *testing.T, body []byte) {
		names, err := ParseCT(body, "vendor.example")
		if err == nil {
			for _, n := range names {
				if !covers("vendor.example", n) {
					t.Fatalf("%q outside the zone", n)
				}
			}
		}
		ParseCatalog(body)
		ParseNever(body)
	})
}

func TestAuditShield(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/docs" {
			fmt.Fprint(w, "send events to collect.vendor.example")
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	v := &Verifier{Client: server.Client(), Interval: 0, Now: time.Now, sleep: func(time.Duration) {}}
	sc := &ShieldCatalog{V: 1, Services: []ShieldService{
		{ID: 1, Name: "A", Suffixes: []string{"collect.vendor.example", "vendor.example"}, Evidence: server.URL + "/docs"},
		{ID: 2, Name: "B", Suffixes: []string{"api.other.example"}, Evidence: server.URL + "/gone"},
	}}
	lab := &Catalog{V: 1, Services: []Service{{ID: 9, Name: "L", Suffixes: []string{"x.vendor.example"},
		Evidence: []Evidence{{URL: "https://lab.example/src", Covers: []string{"x.vendor.example"}}}}}}
	r := v.AuditShield(context.Background(), sc, lab)
	if r.Services != 2 || r.Suffixes != 3 || r.VerifiedSuffixes != 1 || r.FullyVerifiedServices != 0 || r.UnreachableEvidence != 1 {
		t.Fatalf("%+v", r)
	}
	a := r.Entries[0]
	if !slices.Equal(a.Verified, []string{"collect.vendor.example"}) || !slices.Equal(a.Unverified, []string{"vendor.example"}) || a.Lab["x.vendor.example"] == "" {
		t.Fatalf("%+v", a)
	}
}

func TestPromote(t *testing.T) {
	catalog := []byte("{\"v\":1,\"services\":[\n" +
		`{"id":1,"name":"A","cat":"ads","suffixes":["vendor.example"],"evidence":"https://docs.vendor.example/","breaks":"","ack":false},` + "\n" +
		`{"id":2,"name":"B","cat":"ads","suffixes":["b.example"],"evidence":"https://b.example/","breaks":"","ack":false}` + "\n]}\n")
	m := &ShieldMap{V: 1, Services: []MappedService{{ID: 1, Name: "A", Sources: []Evidence{{URL: "https://src.example/x", Covers: []string{"collect.vendor.example"}}}}}}
	out, done, err := Promote(catalog, m)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(out), "\n")
	if lines[1] != `{"id":1,"name":"A","cat":"ads","suffixes":["collect.vendor.example"],"evidence":"https://src.example/x","breaks":"","ack":false,"tier":"verified","sources":[{"url":"https://src.example/x","names":["collect.vendor.example"]}],"documented":["vendor.example"]},` {
		t.Fatalf("promoted line %s", lines[1])
	}
	if lines[2] != strings.Split(string(catalog), "\n")[2] || len(done) != 1 || !slices.Equal(done[0].Documented, []string{"vendor.example"}) {
		t.Fatalf("other lines or report changed: %v", done)
	}
	// A source naming "*.zone" verifies the shield names inside the zone, as written.
	zoned := &ShieldMap{V: 1, Services: []MappedService{{ID: 1, Sources: []Evidence{{URL: "https://src.example/csp", Covers: []string{"*.vendor.example"}}}}}}
	out, done, err = Promote(catalog, zoned)
	if err != nil || !strings.Contains(strings.Split(string(out), "\n")[1], `"suffixes":["vendor.example"]`) ||
		!strings.Contains(string(out), `"names":["*.vendor.example"]`) || len(done[0].Documented) != 0 {
		t.Fatalf("zone source: %v %s", err, out)
	}
	if _, ok := FindName("allow https://*.vendor.example in connect-src", "*.vendor.example"); !ok {
		t.Fatal("a wildcard zone on the page was not found")
	}
	if _, ok := FindName("allow https://collect.vendor.example", "*.vendor.example"); ok {
		t.Fatal("a host was taken for a wildcard zone")
	}
	// A must-block name is never dropped; an id missing from the catalogue is an error.
	mb := []byte("{\"v\":1,\"services\":[\n" + `{"id":3,"name":"G","cat":"ads","suffixes":["doubleclick.net"],"evidence":"https://g.example/","breaks":"","ack":false}` + "\n]}\n")
	if _, _, err := Promote(mb, &ShieldMap{V: 1, Services: []MappedService{{ID: 3, Sources: []Evidence{{URL: "https://s.example", Covers: []string{"g.doubleclick.net"}}}}}}); err == nil {
		t.Fatal("a must-block name was moved to documented")
	}
	if _, _, err := Promote(catalog, &ShieldMap{V: 1, Services: []MappedService{{ID: 9, Sources: []Evidence{{URL: "https://s.example", Covers: []string{"x.example"}}}}}}); err == nil {
		t.Fatal("a missing id was accepted")
	}
}

func TestLintMap(t *testing.T) {
	sc := &ShieldCatalog{V: 1, Services: []ShieldService{
		{ID: 1, Name: "A", Suffixes: []string{"vendor.example"}},
		{ID: 2, Name: "B", Suffixes: []string{"b.example"}, Documented: []string{"old.b.example"}},
	}}
	never := []string{"login.vendor.example"}
	ok := &ShieldMap{V: 1, Services: []MappedService{
		{ID: 1, Sources: []Evidence{{URL: "https://docs.vendor.example/sdk", Covers: []string{"collect.vendor.example"}}}},
		{ID: 2, Sources: []Evidence{{URL: "https://b.example/csp", Covers: []string{"*.b.example"}}}},
	}}
	if problems := LintMap(ok, sc, never); len(problems) != 0 {
		t.Fatalf("a valid map: %v", problems)
	}
	for name, m := range map[string]MappedService{
		"unknown id":        {ID: 9, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"x.example"}}}},
		"outside its names": {ID: 1, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"other.example"}}}},
		"new zone":          {ID: 1, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"*.example"}}}},
		"never-block":       {ID: 1, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"login.vendor.example"}}}},
		"covered twice":     {ID: 1, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"a.vendor.example", "x.a.vendor.example"}}}},
		"not https":         {ID: 1, Sources: []Evidence{{URL: "http://s.example/", Covers: []string{"collect.vendor.example"}}}},
		"no name":           {ID: 1, Sources: []Evidence{{URL: "https://s.example/"}}},
		"invalid name":      {ID: 1, Sources: []Evidence{{URL: "https://s.example/", Covers: []string{"bad name.vendor.example"}}}},
	} {
		if problems := LintMap(&ShieldMap{V: 1, Services: []MappedService{m}}, sc, never); len(problems) == 0 {
			t.Errorf("%s: no lint problem", name)
		}
	}
	repeated := &ShieldMap{V: 1, Services: []MappedService{ok.Services[0], ok.Services[0]}}
	if problems := LintMap(repeated, sc, never); len(problems) == 0 {
		t.Error("a repeated id: no lint problem")
	}
}

func TestExportConflicts(t *testing.T) {
	c := &Catalog{V: 1, Services: []Service{{ID: 1, Name: "A"}}}
	n := &NeverList{Entries: []NeverName{{Name: "login.vendor.example"}}}
	catalog := []byte(`{"v":1,"services":[{"id":1,"name":"A","cat":"ads","suffixes":["a.example"],"evidence":"https://a.example/","breaks":"","ack":false}]}`)
	if p := ExportConflicts(nil, nil, c, n); len(p) != 0 {
		t.Fatalf("an empty dir: %v", p)
	}
	if p := ExportConflicts(catalog, []byte("# header\nlogin.vendor.example\n"), c, n); len(p) != 0 {
		t.Fatalf("the same data: %v", p)
	}
	more := []byte(`{"v":1,"services":[{"id":1,"name":"A","cat":"ads","suffixes":["a.example"],"evidence":"https://a.example/","breaks":"","ack":false},` +
		`{"id":7,"name":"Z","cat":"ads","suffixes":["z.example"],"evidence":"https://z.example/","breaks":"","ack":false}]}`)
	if p := ExportConflicts(more, []byte("login.vendor.example\npay.shop.example\n"), c, n); len(p) != 2 {
		t.Fatalf("a shield dir with more: %v", p)
	}
	if p := ExportConflicts([]byte("{"), nil, c, n); len(p) != 1 {
		t.Fatalf("an unreadable catalog: %v", p)
	}
}
