package cuventransport

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"html"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"testing/fstest"
	"time"
)

// DESIGN19 PROBE-2, the believable default site: a relay with no -decoy-dir and no -decoy-url, given a per-install
// seed (-decoy-site-seed), serves a small static website generated from that seed instead of an empty site. Every
// install gets different pages (archetype, names, text, layout, colours, page set, sizes and dates), so there are no
// fleet-wide bytes: a prober cannot hash one page and find every default relay. The site is served by the persona's
// file server (personaStatic), so its headers, ETags, redirects and method answers are the reference's on HTTP/1.1,
// HTTP/2 and HTTP/3 alike, and a missing path gets the site's own 404 page (an HTML body, as a site with an error
// page gives it) instead of an empty 404.
//
// Honest limit: a generated site is not a real one. It removes the "serves nothing" and "empty 404" tells of a bare
// install; it does not make a bare IP look like a known website (a domain with the operator's own site does).

// decoySiteMaxSeed bounds the seed's entropy; 32 bytes is what the installer writes.
const decoySiteMaxSeed = 64

// Decoy-site generator versions. A v2 seed is EXACTLY decoySiteV2Len (33) bytes: a leading version byte decoySiteV2
// (0x02) then 32 entropy bytes — the form the installer and loadDecoySite write for a new install. Every other seed
// (a legacy 32-byte seed file, or any 16..decoySiteMaxSeed-byte seed) is read as the v1 generator, keyed on the
// WHOLE seed exactly as before, so a deployed v1 site and its page dates stay put and a short seed still starts. A
// newer default therefore never silently rewrites a deployed v1 site, and the strict form means no legacy seed is
// mistaken for v2 (whatever its first byte happens to be).
//   - v1 (DESIGN19 PROBE-2): 10 fixed sentence templates, fixed title/opener/404 phrases, a fixed class="posts".
//   - v2: every sentence, title, heading and 404 line assembled from independent ≤2-word pools, no fleet-wide class
//     or id, so no 4-word phrase, markup token or 404 line recurs across the fleet (decoy_site_v2_test.go, 10k seeds).
const (
	decoySiteV1      = 1  // an explicit v1 marker for tests; the generator reads any non-v2 seed as v1 regardless
	decoySiteV2      = 2  // the version byte that marks a v2 seed
	decoySiteV2Len   = 33 // a v2 seed is exactly this long: the version byte plus 32 entropy bytes
	decoySiteMinSeed = 16
)

// isV2Seed reports whether seed is the exact v2 form (decoySiteV2Len bytes whose first byte is decoySiteV2). Every
// other seed is read as legacy v1.
func isV2Seed(seed []byte) bool { return len(seed) == decoySiteV2Len && seed[0] == decoySiteV2 }

// V2Seed builds a deterministic generator-v2 seed from s: the version byte decoySiteV2 then sha256(s)[:32], the
// exact 33-byte v2 form. The tell lab and its tests use it so they serve the v2 site the fleet serves, pinned to an
// explicit version byte rather than relying on s's first byte.
func V2Seed(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return append([]byte{decoySiteV2}, h[:]...)
}

// GeneratedSite is a decoy website generated from a seed: its files, and the body of its 404 page.
type GeneratedSite struct {
	FS       fs.FS
	NotFound []byte
}

// GenerateDecoySite builds the site for seed. A v2 seed (isV2Seed) selects generator v2 and keys it on the 32 bytes
// after the version byte; any other seed selects v1 and keys it on the whole seed (16..decoySiteMaxSeed bytes).
// built is the site's newest modification time (the installer's seed file time); the files' times spread back from
// it. The same seed and time always give the same site.
func GenerateDecoySite(seed []byte, built time.Time) (*GeneratedSite, error) {
	v2 := isV2Seed(seed)
	entropy := seed
	if v2 {
		entropy = seed[1:] // the version byte is not key material
	}
	if len(entropy) < decoySiteMinSeed || len(entropy) > decoySiteMaxSeed {
		return nil, fmt.Errorf("decoy site seed must be %d to %d bytes (or a %d-byte v2 seed starting 0x%02x)",
			decoySiteMinSeed, decoySiteMaxSeed, decoySiteV2Len, decoySiteV2)
	}
	var key [32]byte
	copy(key[:], entropy)
	for i := 32; i < len(entropy); i++ {
		key[i%32] ^= entropy[i]
	}
	g := &siteGen{r: rand.New(rand.NewChaCha8(key)), files: fstest.MapFS{}, built: built.Truncate(time.Second)}
	if v2 {
		g.buildV2()
	} else {
		g.buildV1()
	}
	return &GeneratedSite{FS: g.files, NotFound: g.notFound}, nil
}

type siteGen struct {
	r        *rand.Rand
	files    fstest.MapFS
	built    time.Time
	notFound []byte

	kind     int
	title    string
	owner    string
	css      string
	cssName  string
	nav      [][2]string // href, label
	lang     string
	year     int
	pageWrap int // layout variant
}

func (g *siteGen) pick(list []string) string { return list[g.r.IntN(len(list))] }

func (g *siteGen) between(lo, hi int) int { return lo + g.r.IntN(hi-lo+1) }

var (
	siteFirstNames = []string{"Anna", "Ben", "Clara", "David", "Elena", "Felix", "Grace", "Henry", "Iris", "Jonas",
		"Kate", "Leo", "Maya", "Nora", "Oliver", "Paula", "Quentin", "Rosa", "Sam", "Tara", "Victor", "Wen", "Yuki",
		"Zoe", "Lukas", "Mila", "Hugo", "Lena", "Theo", "Ines", "Marek", "Sofia", "Aiden", "Hana", "Ravi", "Eva"}
	siteLastNames = []string{"Becker", "Lindqvist", "Moreau", "Novak", "Okafor", "Petrov", "Rossi", "Schmidt",
		"Tanaka", "Varga", "Walsh", "Yilmaz", "Costa", "Dubois", "Eriksen", "Fischer", "Haas", "Jansen", "Keller",
		"Larsen", "Meyer", "Nielsen", "Ortega", "Park", "Quinn", "Reyes", "Sato", "Vogel", "Weber", "Brandt"}
	siteNouns = []string{"garden", "harbor", "lantern", "meadow", "orbit", "pine", "river", "signal", "stone",
		"thread", "valley", "willow", "atlas", "beacon", "cedar", "delta", "ember", "fjord", "grove", "kite", "maple",
		"north", "pixel", "quartz", "ridge", "sparrow", "tide", "copper", "field", "hollow", "lark", "moss"}
	siteAdjectives = []string{"quiet", "small", "bright", "slow", "open", "little", "clear", "plain", "early", "late",
		"steady", "simple", "careful", "patient", "honest", "minimal", "curious", "spare", "gentle", "humble"}
	siteTopics = [][]string{
		{"home networking", "self-hosting", "backups", "a small Raspberry Pi cluster", "DNS", "monitoring", "IPv6 at home", "a NAS rebuild"},
		{"sourdough", "fermentation", "weeknight dinners", "coffee brewing", "bread flour", "a cast iron pan", "pickles"},
		{"film photography", "darkroom printing", "street photography", "old lenses", "scanning negatives", "night shots"},
		{"cycling", "trail running", "a long walk", "mountain huts", "bike maintenance", "winter training"},
		{"reading notes", "a book club", "short fiction", "poetry", "translation", "secondhand bookshops"},
		{"woodworking", "hand tools", "a workbench", "sharpening", "joinery", "finishing oils"},
		{"gardening", "tomatoes", "composting", "seed saving", "a balcony garden", "fruit trees"},
	}
	siteVerbs    = []string{"wrote about", "kept notes on", "spent the weekend on", "finally fixed", "tried", "revisited", "learned more about", "changed my mind about"}
	siteOpeners  = []string{"This is", "Welcome to", "You found", "Hello, this is", ""}
	siteSentence = []string{
		"I %s %s and it took longer than I expected.",
		"These are mostly notes for myself, about %s and %s.",
		"Nothing here is new, but writing about %s helps me remember it.",
		"Last month I %s %s again.",
		"If you are interested in %s, the older posts may help.",
		"The short version: %s is easier than it looks, and %s is harder.",
		"Some of this is out of date; %s changes quickly.",
		"Most weekends go to %s, the rest to %s.",
		"A few people asked about %s, so here is what I know.",
		"I keep coming back to %s.",
	}
	siteFonts = []string{
		`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`,
		`Georgia, "Times New Roman", serif`,
		`"Helvetica Neue", Helvetica, Arial, sans-serif`,
		`system-ui, sans-serif`,
		`Charter, "Bitstream Charter", serif`,
		`Verdana, Geneva, sans-serif`,
		`"Iowan Old Style", Palatino, serif`,
	}
	siteMonospace = []string{`ui-monospace, Menlo, monospace`, `"SFMono-Regular", Consolas, monospace`, `monospace`}
)

func (g *siteGen) sentence(topics []string) string {
	t := g.pick(siteSentence)
	args := []any{}
	for range strings.Count(t, "%s") {
		if strings.HasPrefix(t, "I %s") || strings.HasPrefix(t, "Last month I %s") {
			if len(args) == 0 {
				args = append(args, g.pick(siteVerbs))
				continue
			}
		}
		args = append(args, g.pick(topics))
	}
	return fmt.Sprintf(t, args...)
}

func (g *siteGen) paragraph(topics []string) string {
	n := g.between(2, 5)
	parts := make([]string, n)
	for i := range parts {
		parts[i] = g.sentence(topics)
	}
	return strings.Join(parts, " ")
}

func (g *siteGen) slug(words ...string) string {
	s := strings.ToLower(strings.Join(words, "-"))
	var b strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == ' ' || c == '-':
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

func (g *siteGen) colour(lightness int) string {
	return fmt.Sprintf("hsl(%d, %d%%, %d%%)", g.r.IntN(360), g.between(10, 60), lightness)
}

func (g *siteGen) buildV1() {
	topics := siteTopics[g.r.IntN(len(siteTopics))]
	first, last := g.pick(siteFirstNames), g.pick(siteLastNames)
	g.owner = first + " " + last
	g.kind = g.r.IntN(3)
	g.lang = g.pick([]string{"en", "en", "en", "en-GB", "en-US"})
	g.year = g.built.Year() - g.r.IntN(6)
	g.pageWrap = g.r.IntN(3)
	switch g.kind {
	case 0: // a personal blog
		g.title = g.pick([]string{first + "'s notes", g.owner, strings.ToLower(first) + ".log",
			cap1(g.pick(siteAdjectives)) + " " + g.pick(siteNouns), "Notes from the " + g.pick(siteNouns)})
	case 1: // a hobby project page
		g.title = cap1(g.pick(siteNouns)) + g.pick([]string{"", " Lab", " Works", " Notes", " Club"})
	default: // a small studio or workshop
		g.title = cap1(g.pick(siteNouns)) + " " + g.pick([]string{"Studio", "Workshop", "& Co.", "House", "Collective"})
	}
	g.cssName = g.pick([]string{"style.css", "main.css", "site.css", "css/style.css", "assets/main.css"})
	g.css = g.stylesheet()

	type post struct {
		title, slug string
		date        time.Time
		body        string
	}
	var posts []post
	n := g.between(3, 9)
	date := g.built.Add(-time.Duration(g.between(1, 40)) * 24 * time.Hour)
	used := map[string]bool{}
	for range n {
		topic := g.pick(topics)
		title := cap1(g.pick([]string{
			"notes on " + topic, "more about " + topic, topic + ", again", "a " + g.pick(siteAdjectives) + " look at " + topic,
			"what I learned from " + topic, topic + " in " + strconv.Itoa(date.Year()), "on " + topic,
		}))
		if used[g.slug(title)] {
			continue
		}
		used[g.slug(title)] = true
		var body strings.Builder
		for range g.between(2, 6) {
			fmt.Fprintf(&body, "<p>%s</p>\n", html.EscapeString(g.paragraph(topics)))
		}
		posts = append(posts, post{title: title, slug: g.slug(title), date: date, body: body.String()})
		date = date.Add(-time.Duration(g.between(5, 70)) * 24 * time.Hour)
	}

	postDir := g.pick([]string{"posts", "blog", "notes", "writing", "journal"})
	aboutDir := g.pick([]string{"about", "about-me", "info", "contact"})
	g.nav = [][2]string{{"/", g.pick([]string{"Home", "Index", "Start"})}, {"/" + postDir + "/", cap1(postDir)}, {"/" + aboutDir + "/", cap1(strings.ReplaceAll(aboutDir, "-", " "))}}
	if g.r.IntN(2) == 0 {
		g.nav[1], g.nav[2] = g.nav[2], g.nav[1]
	}

	// Front page.
	var front strings.Builder
	if opener := g.pick(siteOpeners); opener != "" {
		fmt.Fprintf(&front, "<p>%s %s. %s</p>\n", opener, html.EscapeString(g.title), html.EscapeString(g.sentence(topics)))
	} else {
		fmt.Fprintf(&front, "<p>%s</p>\n", html.EscapeString(g.paragraph(topics)))
	}
	heading := g.pick([]string{"Recent", "Latest posts", "Recently", "New here", "Writing"})
	fmt.Fprintf(&front, "<h2>%s</h2>\n<ul class=\"posts\">\n", heading)
	shown := min(len(posts), g.between(3, 6))
	for _, p := range posts[:shown] {
		fmt.Fprintf(&front, "  <li><time datetime=\"%s\">%s</time> <a href=\"/%s/%s/\">%s</a></li>\n",
			p.date.Format("2006-01-02"), g.dateLabel(p.date), postDir, p.slug, html.EscapeString(p.title))
	}
	front.WriteString("</ul>\n")
	g.add("index.html", g.page(g.title, front.String()), posts[0].date.Add(time.Duration(g.r.IntN(86400))*time.Second))

	// Posts and their list.
	var list strings.Builder
	fmt.Fprintf(&list, "<h1>%s</h1>\n<ul class=\"posts\">\n", cap1(postDir))
	for _, p := range posts {
		fmt.Fprintf(&list, "  <li><time datetime=\"%s\">%s</time> <a href=\"/%s/%s/\">%s</a></li>\n",
			p.date.Format("2006-01-02"), g.dateLabel(p.date), postDir, p.slug, html.EscapeString(p.title))
		article := fmt.Sprintf("<article>\n<h1>%s</h1>\n<p class=\"meta\"><time datetime=\"%s\">%s</time></p>\n%s</article>\n",
			html.EscapeString(p.title), p.date.Format("2006-01-02"), g.dateLabel(p.date), p.body)
		g.add(postDir+"/"+p.slug+"/index.html", g.page(p.title+" - "+g.title, article), p.date.Add(time.Duration(g.r.IntN(86400))*time.Second))
	}
	list.WriteString("</ul>\n")
	g.add(postDir+"/index.html", g.page(cap1(postDir)+" - "+g.title, list.String()), posts[0].date.Add(time.Duration(g.r.IntN(3600))*time.Second))

	// About page.
	var about strings.Builder
	fmt.Fprintf(&about, "<h1>%s</h1>\n<p>%s</p>\n<p>%s</p>\n", cap1(strings.ReplaceAll(aboutDir, "-", " ")),
		html.EscapeString(fmt.Sprintf("%s by %s. %s", g.title, g.owner, g.sentence(topics))), html.EscapeString(g.paragraph(topics)))
	if g.r.IntN(2) == 0 {
		fmt.Fprintf(&about, "<p>%s</p>\n", g.pick([]string{"There are no comments here; nothing is tracked.",
			"This site has no analytics and no cookies.", "Pages are plain HTML, built by hand.", "Corrections are welcome."}))
	}
	g.add(aboutDir+"/index.html", g.page(cap1(strings.ReplaceAll(aboutDir, "-", " "))+" - "+g.title, about.String()), g.past(30, 400))

	g.add(g.cssName, []byte(g.css), g.past(60, 700))
	if g.r.IntN(3) != 0 {
		robots := "User-agent: *\n" + g.pick([]string{"Disallow:\n", "Allow: /\n", "Disallow: /drafts/\n", "Disallow: /tmp/\n"})
		g.add("robots.txt", []byte(robots), g.past(60, 900))
	}
	if g.r.IntN(2) == 0 {
		var sm strings.Builder
		sm.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n")
		for _, p := range posts {
			fmt.Fprintf(&sm, "  <url><loc>/%s/%s/</loc><lastmod>%s</lastmod></url>\n", postDir, p.slug, p.date.Format("2006-01-02"))
		}
		sm.WriteString("</urlset>\n")
		g.add("sitemap.xml", []byte(sm.String()), posts[0].date.Add(time.Duration(g.r.IntN(7200))*time.Second))
	}
	missing := fmt.Sprintf("<h1>%s</h1>\n<p>%s <a href=\"/\">%s</a>.</p>\n",
		g.pick([]string{"Not found", "404", "Page not found", "Nothing here"}),
		g.pick([]string{"This page does not exist, or it moved.", "There is no page at this address.", "Sorry, that page is gone."}),
		g.pick([]string{"Back to the front page", "Go home", "Start again"}))
	g.notFound = g.page(g.pick([]string{"Not found", "404 Not Found", "Page not found"})+" - "+g.title, missing)
}

func cap1(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// past is a time between lo and hi days before the site was built.
func (g *siteGen) past(lo, hi int) time.Time {
	return g.built.Add(-time.Duration(g.between(lo, hi))*24*time.Hour - time.Duration(g.r.IntN(86400))*time.Second)
}

func (g *siteGen) dateLabel(t time.Time) string {
	switch g.pageWrap {
	case 0:
		return t.Format("2006-01-02")
	case 1:
		return t.Format("2 Jan 2006")
	default:
		return t.Format("January 2, 2006")
	}
}

func (g *siteGen) add(name string, data []byte, modTime time.Time) {
	if modTime.After(g.built) {
		modTime = g.built
	}
	g.files[name] = &fstest.MapFile{Data: data, Mode: 0o644, ModTime: modTime}
}

func (g *siteGen) stylesheet() string {
	bg, fg, accent := g.colour(g.between(94, 99)), g.colour(g.between(10, 22)), g.colour(g.between(30, 45))
	width := g.between(36, 52)
	var b strings.Builder
	fmt.Fprintf(&b, "body {\n  margin: 0 auto;\n  max-width: %dem;\n  padding: %drem %drem;\n  font-family: %s;\n  font-size: %dpx;\n  line-height: 1.%d;\n  color: %s;\n  background: %s;\n}\n",
		width, g.between(1, 3), g.between(1, 2), g.pick(siteFonts), g.between(15, 19), g.between(45, 75), fg, bg)
	fmt.Fprintf(&b, "a {\n  color: %s;\n%s}\n", accent, g.pick([]string{"", "  text-decoration: none;\n", "  text-underline-offset: 2px;\n"}))
	fmt.Fprintf(&b, "header nav a {\n  margin-right: %.1fem;\n}\n", float64(g.between(5, 15))/10)
	fmt.Fprintf(&b, "h1, h2 {\n  line-height: 1.2;\n  font-weight: %d;\n}\n", g.pick2(400, 600, 700))
	fmt.Fprintf(&b, "time, .meta {\n  color: %s;\n  font-size: 0.%dem;\n}\n", g.colour(g.between(40, 55)), g.between(8, 9))
	fmt.Fprintf(&b, "ul.posts {\n  list-style: none;\n  padding: 0;\n}\nul.posts li {\n  margin: 0.%dem 0;\n}\n", g.between(3, 8))
	if g.r.IntN(2) == 0 {
		fmt.Fprintf(&b, "code, pre {\n  font-family: %s;\n}\n", g.pick(siteMonospace))
	}
	fmt.Fprintf(&b, "footer {\n  margin-top: %drem;\n  font-size: 0.%dem;\n  color: %s;\n}\n", g.between(2, 4), g.between(8, 9), g.colour(g.between(40, 55)))
	if g.r.IntN(2) == 0 {
		fmt.Fprintf(&b, "@media (prefers-color-scheme: dark) {\n  body {\n    color: %s;\n    background: %s;\n  }\n  a {\n    color: %s;\n  }\n}\n",
			g.colour(g.between(85, 92)), g.colour(g.between(8, 14)), g.colour(g.between(65, 78)))
	}
	return b.String()
}

func (g *siteGen) pick2(v ...int) int { return v[g.r.IntN(len(v))] }

func (g *siteGen) page(title, body string) []byte {
	var b bytes.Buffer
	indent := g.pageWrap == 2
	b.WriteString("<!DOCTYPE html>\n")
	fmt.Fprintf(&b, "<html lang=\"%s\">\n<head>\n", g.lang)
	in := ""
	if indent {
		in = "  "
	}
	fmt.Fprintf(&b, "%s<meta charset=\"utf-8\">\n", in)
	fmt.Fprintf(&b, "%s<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n", in)
	fmt.Fprintf(&b, "%s<title>%s</title>\n", in, html.EscapeString(title))
	if g.kind != 1 {
		fmt.Fprintf(&b, "%s<meta name=\"author\" content=\"%s\">\n", in, html.EscapeString(g.owner))
	}
	fmt.Fprintf(&b, "%s<link rel=\"stylesheet\" href=\"/%s\">\n", in, g.cssName)
	b.WriteString("</head>\n<body>\n")
	fmt.Fprintf(&b, "<header>\n%s<a href=\"/\"><strong>%s</strong></a>\n%s<nav>", in, html.EscapeString(g.title), in)
	for _, n := range g.nav[1:] {
		fmt.Fprintf(&b, " <a href=\"%s\">%s</a>", n[0], n[1])
	}
	b.WriteString(" </nav>\n</header>\n<main>\n")
	b.WriteString(body)
	b.WriteString("</main>\n")
	years := strconv.Itoa(g.year)
	if g.year != g.built.Year() {
		years += "–" + strconv.Itoa(g.built.Year())
	}
	fmt.Fprintf(&b, "<footer>%s</footer>\n</body>\n</html>\n", html.EscapeString(g.pick([]string{
		"© " + years + " " + g.owner, "© " + g.owner + ", " + years, years + " · " + g.owner, "Written by " + g.owner + ".",
	})))
	return b.Bytes()
}

// generatedSiteHandler serves site with the persona's file server and answers a missing path with the site's 404 page.
func generatedSiteHandler(site *GeneratedSite) http.Handler {
	files := personaStatic(site.FS)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		files.ServeHTTP(&notFoundPage{ResponseWriter: w, body: site.NotFound, head: r.Method == http.MethodHead}, r)
	})
}

// notFoundPage turns the file server's empty 404 into the site's 404 page.
type notFoundPage struct {
	http.ResponseWriter
	body    []byte
	head    bool
	written bool
}

func (p *notFoundPage) WriteHeader(code int) {
	if code != http.StatusNotFound || p.written {
		p.written = true
		p.ResponseWriter.WriteHeader(code)
		return
	}
	p.written = true
	h := p.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(p.body)))
	p.ResponseWriter.WriteHeader(code)
	if !p.head {
		p.ResponseWriter.Write(p.body)
	}
}

func (p *notFoundPage) Write(b []byte) (int, error) {
	if !p.written {
		p.WriteHeader(http.StatusOK)
	}
	return p.ResponseWriter.Write(b)
}

func (p *notFoundPage) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// Handler serves the site as the relay's decoy does (the lab's tell check serves it over TLS on TCP too).
func (s *GeneratedSite) Handler() http.Handler { return generatedSiteHandler(s) }
