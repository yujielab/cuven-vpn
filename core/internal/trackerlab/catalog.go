//go:build trackerlab

package trackerlab

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Categories of a service (DESIGN13 §3.2): 广告, 统计分析, 归因, 指纹与数据平台.
const (
	CatAds         = "ads"
	CatAnalytics   = "analytics"
	CatAttribution = "attribution"
	CatFingerprint = "fingerprint"
)

var categories = []string{CatAds, CatAnalytics, CatAttribution, CatFingerprint}

// Bounds of the built-in catalogue (DESIGN13 §6, bounds v1; v2 raises them once KTX ships).
const (
	MaxServices = 256
	MaxSuffixes = 4096
)

// Catalog is data/catalog.json.
type Catalog struct {
	V        int       `json:"v"`
	Services []Service `json:"services"`
}

// Service is one vendor's collection endpoints.
type Service struct {
	// ID is append-only: a service keeps its id forever, and a removed service's id is never reused.
	ID   uint16 `json:"id"`
	Name string `json:"name"`
	Cat  string `json:"cat"`
	// Suffixes are endpoint names (a listed name blocks itself and its subdomains), at endpoint granularity:
	// the collection host, not the vendor's whole domain unless the whole domain only serves collection.
	Suffixes []string `json:"suffixes"`
	// Evidence names, for every suffix, a page of the vendor's own public documentation that contains it.
	Evidence []Evidence `json:"evidence"`
	// Breaks says what stops working when the service is blocked, if anything is known.
	Breaks string `json:"breaks,omitempty"`
	// Ack marks a Lab-verified accept-and-discard entry (DESIGN13 C10); always false until the Lab proves one.
	Ack bool `json:"ack"`
	// HeldOut marks a vendor kept out of model training and candidate mining, for held-out recall.
	HeldOut bool `json:"heldOut,omitempty"`
}

// Evidence is one documentation page and the suffixes it names.
type Evidence struct {
	URL    string   `json:"url"`
	Covers []string `json:"covers"`
}

// NeverList is data/never.json: names that must never be blocked (sign-in, payment and purchases, push, deep links,
// crash reporting), each with a vendor source that names it. Captcha and the app's own hosts (relay, module source,
// speed test, DoH presets) are never-block in the shield's code, not here.
type NeverList struct {
	V       int         `json:"v"`
	Entries []NeverName `json:"entries"`
}

// NeverName is one never-block name and why.
type NeverName struct {
	Name     string `json:"name"`
	Why      string `json:"why"`
	Evidence string `json:"evidence"`
}

// ParseCatalog decodes a catalogue strictly.
func ParseCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	if err := decodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	return &c, nil
}

// ParseNever decodes a never-block list strictly.
func ParseNever(data []byte) (*NeverList, error) {
	var n NeverList
	if err := decodeStrict(data, &n); err != nil {
		return nil, fmt.Errorf("never: %w", err)
	}
	return &n, nil
}

func decodeStrict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// validName checks a catalogue or never-block name: lowercase ASCII host name, at least two labels, not an IP
// literal, not a public suffix (or a name the PSL treats as one, such as a multi-tenant zone), no wildcard.
func validName(name string) error {
	if name == "" || len(name) > 253 || strings.ContainsAny(name, "*/ :") || name != strings.ToLower(name) {
		return fmt.Errorf("%q: not a lowercase host name", name)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return fmt.Errorf("%q: IP literal", name)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%q: fewer than two labels", name)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("%q: bad label", name)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return fmt.Errorf("%q: bad character", name)
			}
		}
	}
	if suffix, _ := publicsuffix.PublicSuffix(name); suffix == name {
		return fmt.Errorf("%q: a public suffix", name)
	}
	if _, err := publicsuffix.EffectiveTLDPlusOne(name); err != nil {
		return fmt.Errorf("%q: %v", name, err)
	}
	return nil
}

// covers reports whether suffix blocks name: name equals suffix or lies below it.
func covers(suffix, name string) bool {
	return name == suffix || strings.HasSuffix(name, "."+suffix)
}

// Lint checks a catalogue against the never-block list and, when previous is not nil, against the catalogue it
// replaces. It returns every problem found.
func Lint(c *Catalog, never *NeverList, previous *Catalog) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	if c.V != 1 {
		add("catalog version %d", c.V)
	}
	if len(c.Services) == 0 || len(c.Services) > MaxServices {
		add("%d services", len(c.Services))
	}
	ids := map[uint16]string{}
	names := map[string]bool{}
	owner := map[string]uint16{}
	total := 0
	for _, s := range c.Services {
		where := fmt.Sprintf("service %d %q", s.ID, s.Name)
		if s.ID == 0 {
			add("%s: id 0", where)
		}
		if other, dup := ids[s.ID]; dup {
			add("%s: id also used by %q", where, other)
		}
		ids[s.ID] = s.Name
		if s.Name == "" || names[s.Name] {
			add("%s: empty or repeated name", where)
		}
		names[s.Name] = true
		if !slices.Contains(categories, s.Cat) {
			add("%s: category %q", where, s.Cat)
		}
		if len(s.Suffixes) == 0 {
			add("%s: no suffix", where)
		}
		if !sort.StringsAreSorted(s.Suffixes) {
			add("%s: suffixes not sorted", where)
		}
		if s.Ack {
			add("%s: ack needs a Lab verification, which no entry has yet", where)
		}
		evidenced := map[string]bool{}
		for _, e := range s.Evidence {
			if !strings.HasPrefix(e.URL, "https://") {
				add("%s: evidence %q is not https", where, e.URL)
			}
			for _, name := range e.Covers {
				if !slices.Contains(s.Suffixes, name) {
					add("%s: evidence covers %q, not a suffix of the service", where, name)
				}
				evidenced[name] = true
			}
		}
		for _, suffix := range s.Suffixes {
			total++
			if err := validName(suffix); err != nil {
				add("%s: %v", where, err)
			}
			if !evidenced[suffix] {
				add("%s: %q has no evidence", where, suffix)
			}
			if other, dup := owner[suffix]; dup {
				add("%s: %q also listed by service %d", where, suffix, other)
			}
			owner[suffix] = s.ID
		}
	}
	if total > MaxSuffixes {
		add("%d suffixes", total)
	}
	// A suffix inside another suffix of the catalogue is redundant.
	for suffix, id := range owner {
		for other := range owner {
			if other != suffix && covers(other, suffix) {
				add("service %d: %q is already covered by %q", id, suffix, other)
			}
		}
	}
	if never != nil {
		if never.V != 1 {
			add("never-block version %d", never.V)
		}
		seen := map[string]bool{}
		for _, n := range never.Entries {
			if err := validName(n.Name); err != nil {
				add("never-block: %v", err)
			}
			if seen[n.Name] {
				add("never-block: %q repeated", n.Name)
			}
			seen[n.Name] = true
			if n.Why == "" || !strings.HasPrefix(n.Evidence, "https://") {
				add("never-block %q: needs a reason and https evidence", n.Name)
			}
			// The floor: no catalogue suffix may cover a never-block name, nor sit below one (that would block a
			// part of a host the never-block list protects as a whole).
			for suffix, id := range owner {
				if covers(suffix, n.Name) || covers(n.Name, suffix) {
					add("service %d: %q collides with never-block %q", id, suffix, n.Name)
				}
			}
		}
	}
	if previous != nil {
		// Ids are append-only: a kept id keeps its name; churn stays below 10 % of the previous suffixes.
		prev := map[uint16]string{}
		kept, before := 0, 0
		current := map[string]bool{}
		for suffix := range owner {
			current[suffix] = true
		}
		for _, s := range previous.Services {
			prev[s.ID] = s.Name
			for _, suffix := range s.Suffixes {
				before++
				if current[suffix] {
					kept++
				}
			}
		}
		for _, s := range c.Services {
			if name, ok := prev[s.ID]; ok && name != s.Name {
				add("service %d renamed from %q to %q: ids are append-only", s.ID, name, s.Name)
			}
		}
		if before > 0 && kept*10 < before*9 {
			add("churn: only %d of %d previous suffixes kept (≥ 90 %% required)", kept, before)
		}
	}
	sort.Strings(problems)
	return problems
}

// ShieldCatalog is the format core/shield/trackerdata reads (DESIGN13 §6): one evidence URL per service.
type ShieldCatalog struct {
	V        int             `json:"v"`
	Services []ShieldService `json:"services"`
}

// ShieldService is one service in the shield's format.
type ShieldService struct {
	ID       uint16   `json:"id"`
	Name     string   `json:"name"`
	Cat      string   `json:"cat"`
	Suffixes []string `json:"suffixes"`
	Evidence string   `json:"evidence"`
	Breaks   string   `json:"breaks"`
	Ack      bool     `json:"ack"`
}

// Export returns the catalogue in the shield's format, services by id, and the never-block names as allow.txt.
func Export(c *Catalog, never *NeverList) (catalog []byte, allow []byte, err error) {
	out := ShieldCatalog{V: 1}
	for _, s := range c.Services {
		evidence := ""
		if len(s.Evidence) > 0 {
			evidence = s.Evidence[0].URL
		}
		out.Services = append(out.Services, ShieldService{ID: s.ID, Name: s.Name, Cat: s.Cat, Suffixes: s.Suffixes,
			Evidence: evidence, Breaks: s.Breaks, Ack: s.Ack})
	}
	sort.Slice(out.Services, func(i, j int) bool { return out.Services[i].ID < out.Services[j].ID })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, nil, err
	}
	var a bytes.Buffer
	a.WriteString("# Never-block names (Cuven Tracker Lab, data/never.json): sign-in, payment and purchases, push, deep\n")
	a.WriteString("# links and crash reporting. No catalogue entry may cover one.\n")
	allowNames := make([]string, 0)
	if never != nil {
		for _, n := range never.Entries {
			allowNames = append(allowNames, n.Name)
		}
	}
	sort.Strings(allowNames)
	for _, n := range allowNames {
		a.WriteString(n + "\n")
	}
	return buf.Bytes(), a.Bytes(), nil
}
