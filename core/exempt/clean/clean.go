// Package clean turns a capture's observations into 例外网络 rule candidates (DESIGN6-capture §6): it drops junk,
// groups names by registrable domain, hard-blocks names that can never be exempt, flags suspicious ones (random-looking,
// look-alike, typo, tracker, dynamic DNS, abnormal shape) and noise (one burst, background, system services, names an
// app resolves itself), and pre-checks only clean suggestions. It is deterministic: the same input gives the same
// output in the same order, with no clock and no randomness. It runs in the app; names never leave the device.
package clean

import (
	"embed"
	"sort"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/net/idna"

	"github.com/yujielab/cuven-vpn/core/exempt/capture"
	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

const (
	maxCandidates      = 150
	maxMembers         = 20
	maxPrechecked      = 20
	oneOffSpan         = 10 // seconds
	activeCap          = 600
	typoTargets        = 2000
	minTypoLength      = 6
	abnormalNameLength = 100
	abnormalLabel      = 40
	abnormalDepth      = 6
)

// Sections, in display order.
const (
	SectionSuggested = "suggested"
	SectionOther     = "other"
	SectionSystem    = "system"
	SectionBlocked   = "blocked"
)

// Input is what the app passes: the capture's observations, the rules in effect and the VPN servers' hosts.
type Input struct {
	Observations []capture.Observation `json:"obs"`
	Rules        []names.Rule          `json:"rules"`
	ServerHosts  []string              `json:"serverHosts"`
}

// Flag is a risk flag with its parameter (the look-alike or typo target, or the model's strongest feature).
type Flag struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Member is one captured name under a candidate.
type Member struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Candidate is one rule the user may add.
type Candidate struct {
	Domain   string   `json:"domain"`
	Exact    bool     `json:"exact"`
	Section  string   `json:"section"`
	Checked  bool     `json:"checked"`
	Hard     string   `json:"hard,omitempty"`
	Risks    []Flag   `json:"risks,omitempty"`
	Cautions []string `json:"cautions,omitempty"`
	// CarvedOut counts members that can never be exempt (public resolvers, STUN, address echo) and were left out.
	CarvedOut int      `json:"carvedOut,omitempty"`
	Members   []Member `json:"members"`
	Events    int      `json:"events"`
	Active    int      `json:"active"`
	First     int      `json:"first"`
	Last      int      `json:"last"`
	Sources   uint8    `json:"sources"`
}

// Output is the cleaner's result.
type Output struct {
	V             int         `json:"v"`
	Candidates    []Candidate `json:"candidates"`
	Ignored       int         `json:"ignored"`
	AlreadyExempt int         `json:"alreadyExempt"`
	Capacity      int         `json:"capacity"`
	Truncated     int         `json:"truncated"`
	// ModelUnavailable is set when no random-name model is loaded (the built-in failed its checks), for the app to
	// show 「随机域名检查不可用」 instead of silently scoring nothing.
	ModelUnavailable bool `json:"modelUnavailable,omitempty"`
}

type group struct {
	candidate     Candidate
	members       []capture.Observation
	allBackground bool
	tlsOnlyNew    bool
	otherDNSOnly  bool
}

// Run cleans a capture.
func Run(input Input) Output {
	l := load()
	rules := names.NewRuleSet(input.Rules)
	out := Output{V: 1, Capacity: max(0, names.MaxRules-rules.Len()), ModelUnavailable: l.model == nil}
	groups := map[string]*group{}
	observations := append([]capture.Observation(nil), input.Observations...)
	sort.Slice(observations, func(i, j int) bool { return observations[i].Name < observations[j].Name })
	for _, o := range observations {
		name, _, code := names.Normalize(o.Name)
		if code != names.OK {
			out.Ignored++
			continue
		}
		switch names.Check(name, true, nil) {
		case names.SpecialUse, names.UnknownTLD, names.TooDeep, names.TooLong, names.Invalid, names.IPLiteral:
			out.Ignored++
			continue
		}
		if rules.Match(name) {
			out.AlreadyExempt++
			continue
		}
		o.Name = name
		key, exact, hard := groupKey(name, input.ServerHosts)
		id := key
		if exact {
			id = "=" + key
		}
		g, ok := groups[id]
		if !ok {
			g = &group{candidate: Candidate{Domain: key, Exact: exact, Hard: hard, First: 1 << 30}, allBackground: true, tlsOnlyNew: true, otherDNSOnly: true}
			if exact && hard == "" {
				g.candidate.Cautions = append(g.candidate.Cautions, "exactOnly")
			}
			groups[id] = g
		}
		if names.IsCarvedOut(name) {
			g.candidate.CarvedOut++
			continue
		}
		g.members = append(g.members, o)
	}

	var candidates []*group
	for _, g := range groups {
		c := &g.candidate
		if len(g.members) == 0 {
			if c.CarvedOut > 0 && c.Hard == "" {
				c.Hard = "carveOut"
			}
			if c.Hard == "" {
				continue
			}
		}
		for _, m := range g.members {
			c.Events += int(m.Count)
			c.Active = min(c.Active+int(m.Seconds), 65535)
			c.First = min(c.First, int(m.First))
			c.Last = max(c.Last, int(m.Last))
			c.Sources |= m.Sources
			if m.Baseline != capture.BaselineBackground {
				g.allBackground = false
			}
			if m.Sources&(capture.SourceDNS|capture.SourceOtherDNS) != 0 || m.Baseline != capture.BaselineNone {
				g.tlsOnlyNew = false
			}
			if m.Sources != capture.SourceOtherDNS {
				g.otherDNSOnly = false
			}
		}
		if c.First == 1<<30 {
			c.First = 0
		}
		sort.Slice(g.members, func(i, j int) bool {
			if g.members[i].Count != g.members[j].Count {
				return g.members[i].Count > g.members[j].Count
			}
			return g.members[i].Name < g.members[j].Name
		})
		for i, m := range g.members {
			if i == maxMembers {
				break
			}
			c.Members = append(c.Members, Member{Name: m.Name, Count: int(m.Count)})
		}
		if c.Hard == "" {
			c.Risks = risks(l, c.Domain, c.Exact, g.members)
			c.Cautions = append(c.Cautions, cautions(l, g)...)
		}
		candidates = append(candidates, g)
	}

	for _, g := range candidates {
		g.candidate.Section = section(&g.candidate)
	}
	sort.Slice(candidates, func(i, j int) bool { return less(&candidates[i].candidate, &candidates[j].candidate) })
	if len(candidates) > maxCandidates {
		out.Truncated = len(candidates) - maxCandidates
		candidates = candidates[:maxCandidates]
	}
	prechecked := 0
	for _, g := range candidates {
		c := &g.candidate
		if c.Section == SectionSuggested && prechecked < maxPrechecked && prechecked < out.Capacity {
			c.Checked = true
			prechecked++
		}
		out.Candidates = append(out.Candidates, *c)
	}
	if out.Candidates == nil {
		out.Candidates = []Candidate{}
	}
	return out
}

// groupKey returns the rule a name groups under: its registrable domain as a suffix rule, or the name itself as an
// exact rule where the registrable domain is shared by many tenants. hard is the code of a rule that can never be
// added.
func groupKey(name string, serverHosts []string) (key string, exact bool, hard string) {
	main := names.Main(name)
	switch code := names.Check(main, false, serverHosts); code {
	case names.OK:
		return main, false, ""
	case names.MultiTenant:
		if code := names.Check(name, true, serverHosts); code != names.OK {
			return name, true, string(code)
		}
		return name, true, ""
	default:
		return main, false, string(code)
	}
}

func section(c *Candidate) string {
	switch {
	case c.Hard != "":
		return SectionBlocked
	case len(c.Risks) == 0 && (has(c.Cautions, "system") || has(c.Cautions, "background")):
		return SectionSystem
	case len(c.Risks) > 0 || len(withoutExactOnly(c.Cautions)) > 0:
		return SectionOther
	default:
		return SectionSuggested
	}
}

func withoutExactOnly(cautions []string) []string {
	var out []string
	for _, c := range cautions {
		if c != "exactOnly" {
			out = append(out, c)
		}
	}
	return out
}

var sectionOrder = map[string]int{SectionSuggested: 0, SectionOther: 1, SectionSystem: 2, SectionBlocked: 3}

// less is the total order of DESIGN6-capture §6.9 within the section order.
func less(a, b *Candidate) bool {
	if sectionOrder[a.Section] != sectionOrder[b.Section] {
		return sectionOrder[a.Section] < sectionOrder[b.Section]
	}
	aa, ba := min(a.Active, activeCap), min(b.Active, activeCap)
	if aa != ba {
		return aa > ba
	}
	if a.Events != b.Events {
		return a.Events > b.Events
	}
	if a.First != b.First {
		return a.First < b.First
	}
	if a.Domain != b.Domain {
		return a.Domain < b.Domain
	}
	return !a.Exact && b.Exact
}

func has(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

// risks returns the risk flags of a candidate (DESIGN6-capture §6.6).
func risks(l *lists, domain string, exact bool, members []capture.Observation) []Flag {
	var flags []Flag
	registrable := names.Main(domain)
	if l.trackers[registrable] {
		flags = append(flags, Flag{Code: "tracker"})
	}
	for suffix := range l.dynamic {
		if registrable == suffix || strings.HasSuffix(registrable, "."+suffix) {
			flags = append(flags, Flag{Code: "dynamic"})
			break
		}
	}
	if len(members) > 0 {
		abnormal := 0
		for _, m := range members {
			if abnormalShape(m.Name, registrable) {
				abnormal++
			}
		}
		if abnormal == len(members) {
			flags = append(flags, Flag{Code: "shape"})
		}
	}
	if l.wellKnown[registrable] {
		return flags
	}
	label := scoredLabel(domain, registrable, exact)
	if strings.HasPrefix(label, "xn--") {
		if target, ok := l.lookalike(label); ok {
			flags = append(flags, Flag{Code: "lookalike", Detail: target})
		}
		return flags
	}
	if l.model != nil {
		if flagged, feature := l.model.Flag(label); flagged {
			flags = append(flags, Flag{Code: "dga", Detail: feature})
		}
	}
	if target, ok := l.typo(label); ok {
		flags = append(flags, Flag{Code: "typo", Detail: target})
	}
	return flags
}

// scoredLabel is the label of a candidate that the DGA model, the typo and the look-alike checks score: the first
// label of its registrable domain, or of the name itself for an exact rule.
func scoredLabel(domain, registrable string, exact bool) string {
	if exact {
		return domain[:strings.IndexByte(domain+".", '.')]
	}
	return registrable[:strings.IndexByte(registrable+".", '.')]
}

func abnormalShape(name, registrable string) bool {
	if len(name) > abnormalNameLength {
		return true
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) > abnormalLabel {
			return true
		}
	}
	rest := strings.TrimSuffix(strings.TrimSuffix(name, registrable), ".")
	return rest != "" && strings.Count(rest, ".")+1 > abnormalDepth
}

// cautions returns the caution flags of a candidate (DESIGN6-capture §6.7).
func cautions(l *lists, g *group) []string {
	var out []string
	c := &g.candidate
	if c.Last-c.First <= oneOffSpan && len(g.members) > 0 {
		out = append(out, "oneOff")
	}
	if g.allBackground && len(g.members) > 0 {
		out = append(out, "background")
	}
	if l.system[names.Main(c.Domain)] {
		out = append(out, "system")
	}
	if len(g.members) > 0 && (g.tlsOnlyNew || g.otherDNSOnly) {
		out = append(out, "noEffect")
	}
	return out
}

//go:embed data/*.txt
var data embed.FS

type lists struct {
	model      *dga.Model
	wellKnown  map[string]bool
	labels     map[string]string // well-known label -> its registrable domain
	trackers   map[string]bool
	dynamic    map[string]bool
	system     map[string]bool
	confusable map[rune]string
	typoIndex  map[string][]string // deletion -> target labels
	targets    map[string]bool
	skeletons  map[string]string // ASCII skeleton of a well-known label -> its registrable domain
}

// load returns the reference data in effect (UseReference).
func load() *lists {
	if r := activeReference.Load(); r != nil {
		return r.l
	}
	return builtinLists()
}

var builtinLists = sync.OnceValue(func() *lists {
	// A built-in model that fails dga.Load leaves model nil: rules still run, and Output.ModelUnavailable says
	// the random-name check is off.
	model, err := dga.Default()
	if err != nil {
		model = nil
	}
	return buildLists(model, func(file string) []string { return read("data/" + file) })
})

// buildLists prepares the reference data from the model and the list files that read returns.
func buildLists(model *dga.Model, read func(file string) []string) *lists {
	l := &lists{
		model:      model,
		wellKnown:  map[string]bool{},
		labels:     map[string]string{},
		trackers:   set(read("trackers.txt")),
		dynamic:    set(read("dynamic.txt")),
		system:     set(read("system.txt")),
		confusable: map[rune]string{},
		typoIndex:  map[string][]string{},
		targets:    map[string]bool{},
		skeletons:  map[string]string{},
	}
	for i, domain := range read("wellknown.txt") {
		l.wellKnown[domain] = true
		label := domain[:strings.IndexByte(domain+".", '.')]
		if _, seen := l.labels[label]; !seen {
			l.labels[label] = domain
		}
		if _, seen := l.skeletons[asciiSkeleton(label)]; !seen {
			l.skeletons[asciiSkeleton(label)] = domain
		}
		if i < typoTargets && len(label) >= minTypoLength && !l.targets[label] {
			l.targets[label] = true
			for _, d := range deletions(label) {
				l.typoIndex[d] = append(l.typoIndex[d], label)
			}
		}
	}
	for _, line := range read("confusables.txt") {
		parts := strings.Split(line, "\t")
		runes := []rune(parts[0])
		if len(parts) == 2 && len(runes) == 1 {
			l.confusable[runes[0]] = parts[1]
		}
	}
	return l
}

func read(path string) []string {
	content, err := data.ReadFile(path)
	if err != nil {
		return nil
	}
	return lines(content)
}

// lines returns the lines of a list file, trimmed, without blank lines and lines starting with #.
func lines(content []byte) []string {
	var out []string
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func set(items []string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[strings.ToLower(item)] = true
	}
	return out
}

// deletions returns every string with one character removed.
func deletions(s string) []string {
	out := make([]string, 0, len(s))
	for i := range s {
		out = append(out, s[:i]+s[i+1:])
	}
	return out
}

// typo reports a well-known label at Damerau–Levenshtein distance 1 from label (or with the same ASCII skeleton).
func (l *lists) typo(label string) (string, bool) {
	if len(label) < minTypoLength || l.targets[label] {
		return "", false
	}
	if targets, ok := l.typoIndex[label]; ok { // one insertion relative to a target
		return l.labels[targets[0]], true
	}
	for _, d := range deletions(label) {
		if l.targets[d] { // one deletion relative to a target
			return l.labels[d], true
		}
		if targets, ok := l.typoIndex[d]; ok { // one substitution
			for _, target := range targets {
				if len(target) == len(label) {
					return l.labels[target], true
				}
			}
		}
	}
	for i := 0; i+1 < len(label); i++ { // one adjacent swap
		if label[i] == label[i+1] {
			continue
		}
		swapped := label[:i] + string(label[i+1]) + string(label[i]) + label[i+2:]
		if l.targets[swapped] {
			return l.labels[swapped], true
		}
	}
	if target, ok := l.skeletons[asciiSkeleton(label)]; ok && target[:strings.IndexByte(target+".", '.')] != label {
		return target, true // a look-alike in ASCII ("rn" for "m", "0" for "o", …)
	}
	return "", false
}

var asciiFolds = []struct{ from, to string }{{"rn", "m"}, {"vv", "w"}, {"0", "o"}, {"1", "l"}, {"i", "l"}}

func asciiSkeleton(label string) string {
	for _, fold := range asciiFolds {
		label = strings.ReplaceAll(label, fold.from, fold.to)
	}
	return label
}

// lookalike checks an IDN label: mixed scripts in one label, or a skeleton equal to a well-known label's.
func (l *lists) lookalike(label string) (string, bool) {
	unicodeLabel, err := idna.Lookup.ToUnicode(label)
	if err != nil {
		return "", false
	}
	unicodeLabel = strings.ToLower(unicodeLabel)
	latin, other := false, false
	var skeleton strings.Builder
	for _, r := range unicodeLabel {
		switch {
		case r == '-' || unicode.IsDigit(r):
		case unicode.In(r, unicode.Latin):
			latin = true
		case unicode.In(r, unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee):
			other = true
		}
		if mapped, ok := l.confusable[r]; ok {
			skeleton.WriteString(mapped)
		} else {
			skeleton.WriteRune(r)
		}
	}
	if target, ok := l.skeletons[asciiSkeleton(skeleton.String())]; ok {
		return target, true
	}
	if latin && other {
		return "", true
	}
	return "", false
}
