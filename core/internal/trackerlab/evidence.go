//go:build trackerlab

package trackerlab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Limits of the evidence verifier.
const (
	maxEvidencePage = 8 << 20
	quoteRadius     = 40
	userAgent       = "cuven-tracker-lab/1 (evidence verifier; rate-limited)"
)

// EvidenceRecord is one verified page in data/evidence.lock.json.
type EvidenceRecord struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Fetched string `json:"fetched"` // YYYY-MM-DD
	// Found maps each covered suffix to a short quote of the page around it.
	Found map[string]string `json:"found"`
	// Missing lists covered suffixes the page does not name.
	Missing []string `json:"missing,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// Verifier fetches evidence pages, one request at a time, at most one per Interval to the same host.
type Verifier struct {
	Client   *http.Client
	Interval time.Duration
	Now      func() time.Time
	last     map[string]time.Time
	sleep    func(time.Duration)
}

// NewVerifier returns a verifier with a 30 s timeout and one request per 2 s per host. It follows a redirect only to
// https on the same host, so the page verified is the vendor's own.
func NewVerifier() *Verifier {
	return &Verifier{Client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: sameHostHTTPS}, Interval: 2 * time.Second, Now: time.Now}
}

func sameHostHTTPS(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
		return fmt.Errorf("redirect to %s refused", req.URL.Redacted())
	}
	return nil
}

func (v *Verifier) wait(host string) {
	if v.last == nil {
		v.last = map[string]time.Time{}
	}
	if v.sleep == nil {
		v.sleep = time.Sleep
	}
	if t, ok := v.last[host]; ok {
		if d := v.Interval - v.Now().Sub(t); d > 0 {
			v.sleep(d)
		}
	}
	v.last[host] = v.Now()
}

// Verify fetches url and checks that the page names every suffix in covers.
func (v *Verifier) Verify(ctx context.Context, rawURL string, covers []string) EvidenceRecord {
	rec := EvidenceRecord{URL: rawURL, Fetched: v.Now().UTC().Format("2006-01-02"), Found: map[string]string{}}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		rec.Error = "not an https URL"
		rec.Missing = append([]string(nil), covers...)
		return rec
	}
	// A transport error without a response, or a 5xx, is retried twice at the per-host interval; a 4xx or a
	// refused redirect fails at once.
	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		v.wait(u.Host)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		req.Header.Set("User-Agent", userAgent)
		resp, err = v.Client.Do(req)
		// A refused redirect returns the redirect response with its error: final, like any 4xx.
		if (err == nil && resp.StatusCode < 500) || (err != nil && resp != nil) {
			break
		}
		if err == nil && attempt < 2 {
			resp.Body.Close()
		}
	}
	if err != nil {
		rec.Error = err.Error()
		rec.Missing = append([]string(nil), covers...)
		return rec
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidencePage+1))
	if err == nil && len(body) > maxEvidencePage {
		err = fmt.Errorf("page larger than %d bytes", maxEvidencePage)
	}
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err != nil {
		rec.Error = err.Error()
		rec.Missing = append([]string(nil), covers...)
		return rec
	}
	sum := sha256.Sum256(body)
	rec.SHA256 = hex.EncodeToString(sum[:])
	text := VisibleText(body, resp.Header.Get("Content-Type"))
	for _, suffix := range covers {
		if q, ok := FindName(text, suffix); ok {
			rec.Found[suffix] = q
		} else {
			rec.Missing = append(rec.Missing, suffix)
		}
	}
	sort.Strings(rec.Missing)
	return rec
}

// FindName finds name in page as a whole host name (not part of a longer label: the characters around it are not
// letters, digits, hyphens or dots; "*." on the left is allowed) and returns a short quote around it.
// HTML-escaped and JSON-escaped dots ("&#46;", ".") are not decoded: a page must spell the name.
func FindName(page, name string) (string, bool) {
	if name == "" {
		return "", false
	}
	lower := asciiLower(page)
	for from := 0; ; {
		i := strings.Index(lower[from:], name)
		if i < 0 {
			return "", false
		}
		i += from
		j := i + len(name)
		// The name must stand alone or as the zone of a wildcard ("*.example.com" names every host of the zone). A
		// longer host ("a.example.com") does not name example.com: it says nothing about the rest of the zone.
		leftOK := i == 0 || !hostByte(lower[i-1])
		if i >= 2 && lower[i-1] == '.' && lower[i-2] == '*' {
			leftOK = true
		}
		rightOK := j == len(lower) || !hostByte(lower[j]) || (lower[j] == '.' && (j+1 == len(lower) || !hostByte(lower[j+1])))
		if leftOK && rightOK {
			start, end := max(0, i-quoteRadius), min(len(page), j+quoteRadius)
			return strings.Join(strings.Fields(page[start:end]), " "), true
		}
		from = i + 1
	}
}

// VisibleText returns what a reader sees of a page: for HTML, the text outside tags, with script, style, noscript
// and template elements removed and entities left as they are; other content types as they are. So a name that
// appears only in the page's own markup (a preconnect link, an analytics script of the documentation site itself)
// is not evidence.
func VisibleText(body []byte, contentType string) string {
	page := string(body)
	head := asciiLower(strings.TrimSpace(page[:min(len(page), 512)]))
	if !strings.Contains(asciiLower(contentType), "html") && !strings.HasPrefix(head, "<!doctype html") && !strings.HasPrefix(head, "<html") {
		return withoutComments(page)
	}
	lower := asciiLower(page)
	var out strings.Builder
	skipTo := func(i int, marker string) int {
		end := strings.Index(lower[i:], marker)
		if end < 0 {
			return len(page)
		}
		return i + end + len(marker)
	}
	for i := 0; i < len(page); {
		switch {
		case page[i] != '<' || i+1 == len(page) || !(isLetter(lower[i+1]) || lower[i+1] == '/' || lower[i+1] == '!' || lower[i+1] == '?'):
			// Text, including a bare "<" that opens no tag.
			if page[i] == '<' {
				out.WriteByte('<')
				i++
				continue
			}
			j := strings.IndexByte(page[i:], '<')
			if j < 0 {
				j = len(page) - i
			}
			out.WriteString(page[i : i+j])
			i += j
		case strings.HasPrefix(lower[i:], "<!--"):
			i = skipTo(i, "-->")
		default:
			raw := ""
			for _, el := range []string{"script", "style", "noscript", "template"} {
				if strings.HasPrefix(lower[i:], "<"+el) && (len(lower) == i+1+len(el) || !isLetter(lower[i+1+len(el)])) {
					raw = el
				}
			}
			if raw != "" {
				i = skipTo(skipTo(i, "</"+raw), ">")
			} else {
				i = skipTo(i, ">")
			}
			out.WriteByte(' ')
		}
	}
	return out.String()
}

// withoutComments drops source-code comments from a plain-text page, so a host named only in a comment (an example
// in documentation of an option, say) is not evidence of what the code does: block comments /* … */ (also across
// lines and inside a line), HTML comments <!-- … --> (Markdown), lines starting with //, * or "# ", and the rest of
// a line after a "//" that follows whitespace ("https://" keeps its colon, so URLs survive). It does not parse string
// literals: a "/*" inside a string starts a comment here, which can only hide a name, never invent one. Text inside
// tags and attributes of a non-HTML page (a Markdown file or source code) still counts: there it is content or code.
func withoutComments(page string) string {
	var b strings.Builder
	for i := 0; i < len(page); {
		switch {
		case strings.HasPrefix(page[i:], "/*"):
			end := strings.Index(page[i+2:], "*/")
			if end < 0 {
				return withoutLineComments(b.String())
			}
			i += 2 + end + 2
			b.WriteByte(' ')
		case strings.HasPrefix(page[i:], "<!--"):
			end := strings.Index(page[i+4:], "-->")
			if end < 0 {
				return withoutLineComments(b.String())
			}
			i += 4 + end + 3
			b.WriteByte(' ')
		default:
			b.WriteByte(page[i])
			i++
		}
	}
	return withoutLineComments(b.String())
}

// withoutLineComments drops line comments: lines starting with //, * or "# " ("#define" and "#import" are C code),
// and the rest of a line after " //" or "\t//".
func withoutLineComments(page string) string {
	lines := strings.Split(page, "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		hash := strings.HasPrefix(t, "#") && (len(t) == 1 || t[1] == ' ' || t[1] == '#' || t[1] == '\t')
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "*") || hash {
			lines[i] = ""
			continue
		}
		for _, marker := range []string{" //", "\t//"} {
			if j := strings.Index(line, marker); j >= 0 {
				line = line[:j]
			}
		}
		lines[i] = line
	}
	return strings.Join(lines, "\n")
}

// asciiLower lowercases ASCII letters only, so byte offsets in the result are offsets in s.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' }

func hostByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.'
}

// VerifyCatalog verifies every evidence page of the catalogue and the never-block list. It returns the records
// in a stable order and the problems: suffixes whose page does not name them and pages that failed.
func (v *Verifier) VerifyCatalog(ctx context.Context, c *Catalog, never *NeverList) ([]EvidenceRecord, []string) {
	type job struct {
		url    string
		covers []string
	}
	pages := map[string]*job{}
	var order []string
	add := func(u string, names ...string) {
		j, ok := pages[u]
		if !ok {
			j = &job{url: u}
			pages[u] = j
			order = append(order, u)
		}
		j.covers = append(j.covers, names...)
	}
	for _, s := range c.Services {
		for _, e := range s.Evidence {
			add(e.URL, e.Covers...)
		}
	}
	if never != nil {
		for _, n := range never.Entries {
			add(n.Evidence, n.Name)
		}
	}
	sort.Strings(order)
	var records []EvidenceRecord
	var problems []string
	for _, u := range order {
		j := pages[u]
		sort.Strings(j.covers)
		rec := v.Verify(ctx, u, j.covers)
		records = append(records, rec)
		if rec.Error != "" {
			problems = append(problems, fmt.Sprintf("%s: %s", u, rec.Error))
		}
		for _, m := range rec.Missing {
			problems = append(problems, fmt.Sprintf("%s: does not name %s", u, m))
		}
	}
	return records, problems
}
