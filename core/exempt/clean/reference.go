package clean

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/yujielab/cuven-vpn/core/exempt/clean/dga"
	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

// ReferenceFiles names the cleaner's list files, in data/ and in the domain-risk module, which also carries the
// DGA model (model.bin).
var ReferenceFiles = []string{"confusables.txt", "dynamic.txt", "system.txt", "trackers.txt", "wellknown.txt"}

// Limits on a reference's lists.
const (
	MaxWellKnown     = 50000
	MaxReferenceList = 10000
)

// Reference is the cleaner's reference data: the DGA model and the lists of well-known, tracker, dynamic-DNS and
// system domains and of confusable characters. The embedded data is the built-in reference; the domain-risk module
// (core/modules) may replace it. A Reference is immutable.
type Reference struct{ l *lists }

// NewReference checks a model and the list files (every one of ReferenceFiles and no other) and prepares them.
// Domain entries are lowercase host names; a confusables line is one character, a tab and its ASCII skeleton.
func NewReference(model *dga.Model, files map[string][]byte) (*Reference, error) {
	if model == nil {
		return nil, errors.New("domain-risk reference has no model")
	}
	parsed := map[string][]string{}
	for _, file := range ReferenceFiles {
		content, ok := files[file]
		if !ok {
			return nil, fmt.Errorf("domain-risk list %s is missing", file)
		}
		entries := lines(content)
		limit := MaxReferenceList
		if file == "wellknown.txt" {
			limit = MaxWellKnown
		}
		if len(entries) > limit {
			return nil, fmt.Errorf("domain-risk list %s has too many entries", file)
		}
		for _, entry := range entries {
			if !validReferenceEntry(file, entry) {
				return nil, fmt.Errorf("domain-risk list %s has an invalid entry", file)
			}
		}
		parsed[file] = entries
	}
	if len(files) != len(ReferenceFiles) {
		return nil, errors.New("unexpected domain-risk list file")
	}
	return &Reference{l: buildLists(model, func(file string) []string { return parsed[file] })}, nil
}

func validReferenceEntry(file, entry string) bool {
	if file == "confusables.txt" {
		parts := strings.Split(entry, "\t")
		if len(parts) != 2 || utf8.RuneCountInString(parts[0]) != 1 || parts[1] == "" || len(parts[1]) > 8 {
			return false
		}
		for i := 0; i < len(parts[1]); i++ {
			if c := parts[1][i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
		}
		return true
	}
	if len(entry) > names.MaxNameLength || !strings.Contains(entry, ".") {
		return false
	}
	for _, label := range strings.Split(entry, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// BuiltinReference returns the embedded reference data.
func BuiltinReference() *Reference { return &Reference{l: builtinLists()} }

// Model returns the reference's DGA model.
func (r *Reference) Model() *dga.Model { return r.l.model }

// Risks returns the risk flags the cleaner gives the candidate a captured name groups under (DESIGN6-capture
// §6.6), ignoring the shape of its members. label is the label the DGA model scored, empty when it scored none (a
// well-known or punycode domain); the model's verdict on it is Model().Logit(label) against its threshold. A name
// that does not normalize has no flags.
func (r *Reference) Risks(name string) (flags []Flag, label string) {
	normalized, _, code := names.Normalize(name)
	if code != names.OK {
		return nil, ""
	}
	key, exact, _ := groupKey(normalized, nil)
	flags = risks(r.l, key, exact, nil)
	registrable := names.Main(key)
	if r.l.wellKnown[registrable] {
		return flags, ""
	}
	if label = scoredLabel(key, registrable, exact); strings.HasPrefix(label, "xn--") {
		return flags, ""
	}
	return flags, label
}

var activeReference atomic.Pointer[Reference]

// UseReference makes r the reference data Run uses; nil restores the built-in data. The module registry calls it
// when the active domain-risk module changes.
func UseReference(r *Reference) { activeReference.Store(r) }

// RuleRisks returns the risk flags of a rule the user entered or saved (DESIGN12-U2: 「风险」 at manual entry and on
// saved rules), with the reference data in effect, and whether the random-name model is available. A domain that
// does not normalize has no flags. Flags only advise: they never block a rule.
func RuleRisks(domain string, exact bool) (flags []Flag, modelAvailable bool) {
	l := load()
	normalized, _, code := names.Normalize(domain)
	if code != names.OK {
		return nil, l.model != nil
	}
	return risks(l, normalized, exact, nil), l.model != nil
}
