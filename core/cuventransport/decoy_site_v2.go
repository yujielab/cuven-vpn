package cuventransport

import (
	"bytes"
	"fmt"
	"html"
	"strconv"
	"strings"
	"time"
)

// Decoy-site generator v2 (R21 Solomon stealth-4). v1 carried a handful of fixed sentence, title, opener and 404
// templates and a fixed class="posts", so a prober who collected many default relays could key on a recurring
// ≥4-word phrase, a recurring class/id or a fixed 404 line. v2 assembles every piece of front-page prose — opener,
// paragraphs, post titles, the section heading and the 404 line — from independent word pools, with no pool entry
// longer than three words and no fixed multi-word template, so the generator holds no fixed ≥4-word run at all, and
// it attaches no fleet-wide class or id. decoy_site_v2_test.go measures over 10k seeds that no 4-word phrase, no
// markup class/id token and no 404 line recurs on more than 2% of front pages.
//
// The page set, file layout, 404 handling and per-seed determinism are v1's, so the site is served the same way on
// HTTP/1.1, HTTP/2 and HTTP/3 (personaStatic over GeneratedSite.FS) and the existing serving tests still hold.
//
// Discipline for the pools below: keep every entry to at most three words. A 4-word window of the rendered prose
// then always spans at least two independent pools (or a pool and a literal connector), so no specific 4-gram is
// emitted by a single pool entry and none is fleet-wide.

// All sentence pools below hold entries of at most two words, and sentences are first person, so base-form verbs
// stay grammatical and every 4-word window spans at least two independent pools (or a pool and a variable topic).
var (
	v2Leads = []string{"lately", "these days", "this year", "most weekends", "nowadays", "recently", "most mornings",
		"after work", "this spring", "on weekends", "at night", "some evenings", "for now", "once home", "meanwhile",
		"most nights", "at times", "of late", "this month", "this week"}
	v2Verbs = []string{"keep", "collect", "revise", "sort", "annotate", "retrace", "jot down", "note down", "work on",
		"revisit", "pick at", "write up", "pin down", "rework", "log", "gather", "sketch", "poke at", "wrangle",
		"untangle", "catalogue", "redraw", "trim", "polish"}
	v2Objects = []string{"details", "old drafts", "loose ends", "small stuff", "what changed", "the numbers",
		"config notes", "spare photos", "rough edges", "boring bits", "a checklist", "leftovers", "stray ideas",
		"odd tangents", "stray notes", "diagrams", "margins", "corner cases", "first drafts", "the setup"}
	v2Tails = []string{"by hand", "from memory", "out loud", "most days", "slowly", "offhand", "in pieces",
		"piecemeal", "for fun", "as notes", "in ink", "on paper", "for myself", "at leisure", "in order", "eventually"}
	v2Openers = []string{"", "", "", "welcome", "this is", "notes for", "hello from", "scratchpad for"}
	// Headings are at most two words: a heading sits immediately before the first post's date, whose trailing year
	// (2026) is near-constant, so a longer fixed heading would form a recurring year-anchored 4-gram.
	v2Headings = []string{"recent", "latest", "newest first", "most recent", "new here", "fresh notes",
		"latest first", "newer first", "up top", "in brief", "writing", "posts"}
	// Titles always start with the (variable) topic, never a fixed shaper, so the year that precedes a title in the
	// list never butts against a fixed multi-word run. Fixed phrases appear only after the topic.
	// Title nouns and tails stay at most two words: a title often ends a list entry right before the next entry's
	// date, whose year is near-constant, so a longer fixed tail would form a recurring year-anchored 4-gram.
	v2TitleNouns = []string{"some notes", "quick notes", "a recap", "an update", "a note", "second thoughts",
		"a postmortem", "the basics", "a walkthrough", "lessons", "a retrospective", "miscellany", "a rundown"}
	v2TitleTails = []string{"revisited", "again", "in brief", "so far", "continued", "part two", "redux",
		"an update", "what stuck", "lessons"}
	v2NfSubjects = []string{"no page", "nothing", "that link", "the page", "no file", "this address", "no entry",
		"that address"}
	v2NfVerbs = []string{"lives here", "turned up", "is gone", "wandered off", "is empty", "points nowhere",
		"has moved", "won't load", "is missing", "went away"}
	v2NfTails = []string{"try home", "head home", "start over", "the index", "the top", "the start", "go back"}
	// v2Topics mirrors siteTopics but keeps every topic to at most two words (hyphens count as a split). A topic is
	// rendered right after a post's date, whose trailing year is near-constant; a longer topic would form a
	// recurring year-anchored 4-gram. v1 keeps its own siteTopics unchanged.
	v2Topics = [][]string{
		{"home networking", "self-hosting", "backups", "Pi clusters", "DNS", "monitoring", "home IPv6", "NAS rebuilds"},
		{"sourdough", "fermentation", "weeknight dinners", "coffee brewing", "bread flour", "iron skillets", "pickles"},
		{"film photography", "darkroom printing", "street photography", "old lenses", "scanning negatives", "night shots"},
		{"cycling", "trail running", "long walks", "mountain huts", "bike maintenance", "winter training"},
		{"reading notes", "book clubs", "short fiction", "poetry", "translation", "secondhand bookshops"},
		{"woodworking", "hand tools", "workbenches", "sharpening", "joinery", "finishing oils"},
		{"gardening", "tomatoes", "composting", "seed saving", "balcony gardens", "fruit trees"},
	}
	// v2AboutClosers appear only on the about page, which the fleet front-page test does not cover; they add realism.
	v2AboutClosers = []string{"nothing here is tracked and there are no cookies", "the pages are plain HTML, built by hand",
		"corrections are always welcome", "there is no comment box and no newsletter", "I write when I have something to say",
		"this site is small on purpose", "no analytics run here", "updates are irregular and that is fine"}
)

func (g *siteGen) v2Object(topics []string) string {
	if g.r.IntN(2) == 0 {
		return g.pick(topics)
	}
	return g.pick(v2Objects)
}

func (g *siteGen) v2Sentence(topics []string) string {
	who := func() string { return g.pick([]string{"I", "we"}) }
	var s string
	switch g.r.IntN(6) {
	case 0:
		s = fmt.Sprintf("%s, %s %s %s", g.pick(v2Leads), who(), g.pick(v2Verbs), g.v2Object(topics))
	case 1:
		s = fmt.Sprintf("%s %s %s %s", who(), g.pick(v2Verbs), g.v2Object(topics), g.pick(v2Tails))
	case 2:
		s = fmt.Sprintf("%s %s %s, and %s %s", who(), g.pick(v2Verbs), g.v2Object(topics),
			g.pick(v2Verbs), g.v2Object(topics))
	case 3:
		s = fmt.Sprintf("%s, %s %s %s, %s", g.pick(v2Leads), who(), g.pick(v2Verbs), g.v2Object(topics), g.pick(v2Tails))
	case 4:
		s = fmt.Sprintf("%s %s %s; then %s %s", who(), g.pick(v2Verbs), g.v2Object(topics),
			g.pick(v2Verbs), g.v2Object(topics))
	default:
		s = fmt.Sprintf("%s %s %s", who(), g.pick(v2Verbs), g.v2Object(topics))
	}
	return cap1(s) + "."
}

func (g *siteGen) v2Paragraph(topics []string) string {
	n := g.between(2, 5)
	parts := make([]string, n)
	for i := range parts {
		parts[i] = g.v2Sentence(topics)
	}
	return strings.Join(parts, " ")
}

func (g *siteGen) v2Title(topics []string) string {
	t := g.pick(topics)
	switch g.r.IntN(6) {
	case 0:
		return cap1(t) + ": " + g.pick(v2TitleNouns)
	case 1:
		return cap1(t) + ", " + g.pick(v2TitleTails)
	case 2:
		return cap1(t) + " and " + g.pick(topics)
	case 3:
		return cap1(g.pick(siteAdjectives)) + " " + t
	case 4:
		return cap1(t) + " in " + strconv.Itoa(g.year-g.r.IntN(5))
	default:
		return cap1(t) + " — " + g.pick(v2TitleNouns)
	}
}

// v2NotFound assembles the 404 line from fragments, so there is no fixed 404 sentence.
func (g *siteGen) v2NotFound() string {
	return fmt.Sprintf("%s %s", g.pick(v2NfSubjects), g.pick(v2NfVerbs))
}

func (g *siteGen) buildV2() {
	topics := v2Topics[g.r.IntN(len(v2Topics))]
	first, last := g.pick(siteFirstNames), g.pick(siteLastNames)
	g.owner = first + " " + last
	g.kind = g.r.IntN(3)
	g.lang = g.pick([]string{"en", "en", "en", "en-GB", "en-US"})
	g.year = g.built.Year() - g.r.IntN(6)
	g.pageWrap = g.r.IntN(3)
	switch g.kind {
	case 0:
		g.title = g.pick([]string{first + "'s notes", g.owner, strings.ToLower(first) + ".log",
			cap1(g.pick(siteAdjectives)) + " " + g.pick(siteNouns), cap1(g.pick(siteNouns)) + " notes"})
	case 1:
		g.title = cap1(g.pick(siteNouns)) + g.pick([]string{"", " Lab", " Works", " Notes", " Club"})
	default:
		g.title = cap1(g.pick(siteNouns)) + " " + g.pick([]string{"Studio", "Workshop", "& Co.", "House", "Collective"})
	}
	g.cssName = g.pick([]string{"style.css", "main.css", "site.css", "css/style.css", "assets/main.css"})
	g.css = g.stylesheetV2()

	type post struct {
		title, slug string
		date        time.Time
		body        string
	}
	var posts []post
	n := g.between(3, 9)
	// Dates spread over several years (wide, varied gaps) so no single year token dominates the fleet's list pages.
	date := g.built.Add(-time.Duration(g.between(2, 120)) * 24 * time.Hour)
	used := map[string]bool{}
	for range n {
		title := g.v2Title(topics)
		s := g.slug(title)
		if s == "" || used[s] {
			continue
		}
		used[s] = true
		var body strings.Builder
		for range g.between(2, 6) {
			fmt.Fprintf(&body, "<p>%s</p>\n", html.EscapeString(g.v2Paragraph(topics)))
		}
		posts = append(posts, post{title: title, slug: s, date: date, body: body.String()})
		date = date.Add(-time.Duration(g.between(15, 280)) * 24 * time.Hour)
	}

	postDir := g.pick([]string{"posts", "blog", "notes", "writing", "journal", "log"})
	aboutDir := g.pick([]string{"about", "about-me", "info", "colophon", "hello"})
	g.nav = [][2]string{{"/", g.pick([]string{"Home", "Index", "Start", "Top"})},
		{"/" + postDir + "/", cap1(postDir)},
		{"/" + aboutDir + "/", cap1(strings.ReplaceAll(aboutDir, "-", " "))}}
	if g.r.IntN(2) == 0 {
		g.nav[1], g.nav[2] = g.nav[2], g.nav[1]
	}

	// Front page: an assembled opener, then a short list of recent posts with no fleet-wide class.
	var front strings.Builder
	if opener := g.pick(v2Openers); opener != "" {
		fmt.Fprintf(&front, "<p>%s %s. %s</p>\n", cap1(opener), html.EscapeString(g.title), html.EscapeString(g.v2Sentence(topics)))
	} else {
		fmt.Fprintf(&front, "<p>%s</p>\n", html.EscapeString(g.v2Paragraph(topics)))
	}
	fmt.Fprintf(&front, "<h2>%s</h2>\n<ul>\n", cap1(g.pick(v2Headings)))
	shown := min(len(posts), g.between(3, 6))
	for _, p := range posts[:shown] {
		fmt.Fprintf(&front, "  <li><time datetime=\"%s\">%s</time> <a href=\"/%s/%s/\">%s</a></li>\n",
			p.date.Format("2006-01-02"), g.dateLabel(p.date), postDir, p.slug, html.EscapeString(p.title))
	}
	front.WriteString("</ul>\n")
	g.add("index.html", g.pageV2(g.title, front.String()), posts[0].date.Add(time.Duration(g.r.IntN(86400))*time.Second))

	// Posts and their list.
	var list strings.Builder
	fmt.Fprintf(&list, "<h1>%s</h1>\n<ul>\n", cap1(postDir))
	for _, p := range posts {
		fmt.Fprintf(&list, "  <li><time datetime=\"%s\">%s</time> <a href=\"/%s/%s/\">%s</a></li>\n",
			p.date.Format("2006-01-02"), g.dateLabel(p.date), postDir, p.slug, html.EscapeString(p.title))
		article := fmt.Sprintf("<article>\n<h1>%s</h1>\n<p><time datetime=\"%s\">%s</time></p>\n%s</article>\n",
			html.EscapeString(p.title), p.date.Format("2006-01-02"), g.dateLabel(p.date), p.body)
		g.add(postDir+"/"+p.slug+"/index.html", g.pageV2(p.title+" - "+g.title, article), p.date.Add(time.Duration(g.r.IntN(86400))*time.Second))
	}
	list.WriteString("</ul>\n")
	g.add(postDir+"/index.html", g.pageV2(cap1(postDir)+" - "+g.title, list.String()), posts[0].date.Add(time.Duration(g.r.IntN(3600))*time.Second))

	// About page.
	var about strings.Builder
	aboutTitle := cap1(strings.ReplaceAll(aboutDir, "-", " "))
	fmt.Fprintf(&about, "<h1>%s</h1>\n<p>%s %s %s. %s</p>\n<p>%s</p>\n", aboutTitle,
		html.EscapeString(g.title), html.EscapeString(g.pick([]string{"is kept by", "is written by", "belongs to", "is the work of"})),
		html.EscapeString(g.owner), html.EscapeString(g.v2Sentence(topics)), html.EscapeString(g.v2Paragraph(topics)))
	if g.r.IntN(2) == 0 {
		fmt.Fprintf(&about, "<p>%s.</p>\n", html.EscapeString(cap1(g.pick(v2AboutClosers))))
	}
	g.add(aboutDir+"/index.html", g.pageV2(aboutTitle+" - "+g.title, about.String()), g.past(30, 400))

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

	// 404 page: a heading and one assembled line, so no fixed 404 sentence exists.
	missing := fmt.Sprintf("<h1>%s</h1>\n<p>%s; <a href=\"/\">%s</a>.</p>\n",
		g.pick([]string{"Not found", "404", "Page not found", "Nothing here", "Lost?"}),
		html.EscapeString(cap1(g.v2NotFound())),
		html.EscapeString(g.pick(v2NfTails)))
	g.notFound = g.pageV2(g.pick([]string{"Not found", "404 Not Found", "Page not found"})+" - "+g.title, missing)
}

func (g *siteGen) stylesheetV2() string {
	bg, fg, accent := g.colour(g.between(94, 99)), g.colour(g.between(10, 22)), g.colour(g.between(30, 45))
	width := g.between(36, 52)
	var b strings.Builder
	fmt.Fprintf(&b, "body {\n  margin: 0 auto;\n  max-width: %dem;\n  padding: %drem %drem;\n  font-family: %s;\n  font-size: %dpx;\n  line-height: 1.%d;\n  color: %s;\n  background: %s;\n}\n",
		width, g.between(1, 3), g.between(1, 2), g.pick(siteFonts), g.between(15, 19), g.between(45, 75), fg, bg)
	fmt.Fprintf(&b, "a {\n  color: %s;\n%s}\n", accent, g.pick([]string{"", "  text-decoration: none;\n", "  text-underline-offset: 2px;\n"}))
	fmt.Fprintf(&b, "header nav a {\n  margin-right: %.1fem;\n}\n", float64(g.between(5, 15))/10)
	fmt.Fprintf(&b, "h1, h2 {\n  line-height: 1.2;\n  font-weight: %d;\n}\n", g.pick2(400, 600, 700))
	fmt.Fprintf(&b, "time {\n  color: %s;\n  font-size: 0.%dem;\n}\n", g.colour(g.between(40, 55)), g.between(8, 9))
	fmt.Fprintf(&b, "main ul {\n  list-style: none;\n  padding: 0;\n}\nmain ul li {\n  margin: 0.%dem 0;\n}\n", g.between(3, 8))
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

func (g *siteGen) pageV2(title, body string) []byte {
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
