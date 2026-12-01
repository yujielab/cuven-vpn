package names

import (
	"sort"
	"strings"
)

// Rule is one exemption: Domain (a normalized name) and, unless Exact, every name below it.
type Rule struct {
	Domain string `json:"domain"`
	Exact  bool   `json:"exact"`
}

// Covers reports whether the rule covers name, ignoring carve-outs.
func (r Rule) Covers(name string) bool {
	if r.Exact {
		return name == r.Domain
	}
	return covers(r.Domain, name)
}

// RuleSet answers "is this name exempt?" in O(labels). It is immutable once built.
type RuleSet struct {
	suffix map[string]struct{}
	exact  map[string]struct{}
	rules  []Rule
}

// NewRuleSet builds a set from rules that already passed Check; it canonicalizes them.
func NewRuleSet(rules []Rule) *RuleSet {
	canonical := Canonical(rules)
	set := &RuleSet{
		suffix: make(map[string]struct{}),
		exact:  make(map[string]struct{}),
		rules:  canonical,
	}
	for _, rule := range canonical {
		if rule.Exact {
			set.exact[rule.Domain] = struct{}{}
		} else {
			set.suffix[rule.Domain] = struct{}{}
		}
	}
	return set
}

// Len is the number of canonical rules.
func (s *RuleSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.rules)
}

// Rules returns the canonical rules.
func (s *RuleSet) Rules() []Rule {
	if s == nil {
		return nil
	}
	return append([]Rule(nil), s.rules...)
}

// Match reports whether name (normalized: lowercase, no trailing dot) is exempt. Carved-out names never are.
func (s *RuleSet) Match(name string) bool {
	if s == nil || len(s.rules) == 0 || name == "" {
		return false
	}
	if _, ok := s.exact[name]; ok {
		return !IsCarvedOut(name)
	}
	for rest := name; ; {
		if _, ok := s.suffix[rest]; ok {
			return !IsCarvedOut(name)
		}
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return false
		}
		rest = rest[i+1:]
	}
}

// Canonical removes duplicates and rules another rule already covers (an exact rule under a suffix rule, a suffix
// rule under another suffix rule), and sorts the rest by domain.
func Canonical(rules []Rule) []Rule {
	suffixes := make(map[string]bool)
	for _, rule := range rules {
		if !rule.Exact && rule.Domain != "" {
			suffixes[rule.Domain] = true
		}
	}
	coveredBySuffix := func(domain string, self bool) bool {
		rest := domain
		if self {
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				return false
			}
			rest = rest[i+1:]
		}
		for {
			if suffixes[rest] {
				return true
			}
			i := strings.IndexByte(rest, '.')
			if i < 0 {
				return false
			}
			rest = rest[i+1:]
		}
	}
	seen := make(map[Rule]bool)
	out := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if rule.Domain == "" || seen[rule] {
			continue
		}
		seen[rule] = true
		if rule.Exact && coveredBySuffix(rule.Domain, false) {
			continue
		}
		if !rule.Exact && coveredBySuffix(rule.Domain, true) {
			continue
		}
		out = append(out, rule)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain != out[j].Domain {
			return out[i].Domain < out[j].Domain
		}
		return !out[i].Exact && out[j].Exact
	})
	return out
}

// Merge adds additions to existing and canonicalizes the result. It reports how many of the additions changed the
// set (were not already covered).
func Merge(existing, additions []Rule) ([]Rule, int) {
	before := NewRuleSet(existing)
	added := 0
	for _, rule := range additions {
		if rule.Exact && before.coversRule(rule) {
			continue
		}
		if !rule.Exact && before.coversRule(rule) {
			continue
		}
		added++
	}
	return Canonical(append(append([]Rule(nil), existing...), additions...)), added
}

// coversRule reports whether the set already covers everything rule covers.
func (s *RuleSet) coversRule(rule Rule) bool {
	if rule.Exact {
		if _, ok := s.exact[rule.Domain]; ok {
			return true
		}
	}
	for rest := rule.Domain; ; {
		if _, ok := s.suffix[rest]; ok {
			return true
		}
		i := strings.IndexByte(rest, '.')
		if i < 0 {
			return false
		}
		rest = rest[i+1:]
	}
}
