// Package trackerdata holds the tracker catalogue of the shield (DESIGN13 C2, module tracker-core) and checks its
// structural bounds. The built-in version is embedded; an update arrives as module files and passes the same Load.
//
// Load checks what can be checked without the network packages (TestShieldImports): syntax, sizes, ids, the
// compiled floors and the overlap rules. The policy checks that need the public suffix list (no public suffix, no
// special-use or multi-tenant name) run in core/modules' tracker-core kind and in this package's tests.
package trackerdata

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// File names of the tracker-core module.
const (
	CatalogFile = "catalog.json"
	AllowFile   = "allow.txt"
	CloakFile   = "cloak.json"
)

// Files lists the module's files.
var Files = []string{CatalogFile, AllowFile, CloakFile}

// Bounds v1 (DESIGN13 §6) and v2 (D-17, accepted: KTX carries larger payloads).
const (
	MaxSuffixesV1 = 4096
	MaxServicesV1 = 256
	MaxCloakV1    = 256
	MaxSuffixesV2 = 16384
	MaxServicesV2 = 1024
	MaxCloakV2    = 1024
	MaxAllow      = 4096
	// MinChurn: an update keeps at least this share (per mille) of the previous version's suffixes.
	MinChurnPermille = 900
	maxFileSize      = 1 << 20
)

// Category is a service's kind of collection.
type Category uint8

const (
	Ads Category = 1 + iota
	Analytics
	Attribution
	Fingerprint
	// Cloaked counts hits on a site's own subdomain aliased to a vendor (C5); never a catalogue category.
	Cloaked
	// Lookalike counts IDN look-alikes of brands (C9); never a catalogue category.
	Lookalike
	// Suspect counts blocks of unlisted names by the experimental C7 signal; never a catalogue category.
	Suspect
)

// Categories in report order; the strings are the catalogue's and the report's codes.
var categoryCodes = map[string]Category{"ads": Ads, "analytics": Analytics, "attribution": Attribution, "fingerprint": Fingerprint}

// Code returns the category's code.
func (c Category) Code() string {
	switch c {
	case Ads:
		return "ads"
	case Analytics:
		return "analytics"
	case Attribution:
		return "attribution"
	case Fingerprint:
		return "fingerprint"
	case Cloaked:
		return "cloaked"
	case Lookalike:
		return "lookalike"
	case Suspect:
		return "suspect"
	}
	return ""
}

// Service is one catalogue entry.
type Service struct {
	ID       uint16   `json:"id"`
	Name     string   `json:"name"`
	Cat      string   `json:"cat"`
	Suffixes []string `json:"suffixes"`
	Evidence string   `json:"evidence"`
	Breaks   string   `json:"breaks"`
	Ack      bool     `json:"ack"`
	// Tier is the evidence tier: "verified" (the Tracker Lab's verifier found every suffix named in Sources) or
	// "documented" (vendor documentation that names no host, or hosts broader than it names). A missing tier loads
	// as documented. Verified services block; documented ones are counted only (「疑似追踪（未核实）」).
	Tier string `json:"tier"`
	// Sources are the pinned pages and the names each one shows; a verified service's every suffix is among them.
	Sources []Source `json:"sources,omitempty"`
	// Documented are names of a verified service that no source names yet: they are counted only (Decision
	// Observed), still listed for the 例外网络 carve-out. Never in Suffixes as well.
	Documented []string `json:"documented,omitempty"`
	// Category is Cat parsed.
	Category Category `json:"-"`
}

// Evidence tiers.
const (
	TierVerified   = "verified"
	TierDocumented = "documented"
)

// Source is one evidence page and the names it shows.
type Source struct {
	URL   string   `json:"url"`
	Names []string `json:"names"`
}

// Verified reports whether the service blocks.
func (s *Service) Verified() bool { return s.Tier == TierVerified }

// CloakTarget is a zone a vendor tells customers to alias their own subdomain to.
type CloakTarget struct {
	Suffix   string `json:"suffix"`
	Service  uint16 `json:"service"`
	Evidence string `json:"evidence"`
}

// Catalog is a loaded, checked tracker-core payload.
type Catalog struct {
	Services []Service
	// Allow is the never-block list beyond the compiled floor.
	Allow []string
	Cloak []CloakTarget
	// Bounds is the bounds version the catalogue was checked against.
	Bounds int
}

// Service returns the entry with id, or nil.
func (c *Catalog) Service(id uint16) *Service {
	i, ok := slices.BinarySearchFunc(c.Services, id, func(s Service, id uint16) int { return int(s.ID) - int(id) })
	if !ok {
		return nil
	}
	return &c.Services[i]
}

// TierCounts returns the services and names per tier: what blocks (the verified services' suffixes) and what is
// counted only (documented services' suffixes and verified services' documented names; documentedServices counts
// only fully documented services).
func (c *Catalog) TierCounts() (verifiedServices, verifiedSuffixes, documentedServices, documentedSuffixes int) {
	for _, s := range c.Services {
		if s.Verified() {
			verifiedServices++
			verifiedSuffixes += len(s.Suffixes)
			documentedSuffixes += len(s.Documented)
		} else {
			documentedServices++
			documentedSuffixes += len(s.Suffixes)
		}
	}
	return
}

// SuffixCount returns the number of catalogue suffixes.
func (c *Catalog) SuffixCount() int {
	n := 0
	for _, s := range c.Services {
		n += len(s.Suffixes) + len(s.Documented)
	}
	return n
}

// MustBlock is the compiled must-block floor: a catalogue that does not list each of these names is refused, so a bad
// update cannot silently empty the shield (DESIGN13 I4).
var MustBlock = []string{
	"doubleclick.net", "googlesyndication.com", "googleadservices.com", "google-analytics.com", "app-measurement.com",
	"inapps.appsflyer.com", "app.adjust.com", "an.facebook.com", "gdt.qq.com", "hm.baidu.com", "ulogs.umeng.com",
	"api.mixpanel.com", "api2.amplitude.com",
}

// NeverBlock is the compiled never-block floor: the hosts the app itself needs (the module source, the speed test,
// the DNS-over-HTTPS presets) and those whose loss breaks sign-in, payment, push or the system. No catalogue may cover
// one of them, and the shield passes them whatever the catalogue says (DESIGN13 I4, §5.4). The session adds its own
// relay, DoH and module hosts at run time.
var NeverBlock = []string{
	"apple.com", "icloud.com", "icloud-content.com", "mzstatic.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com",
	"raw.githubusercontent.com", "speed.cloudflare.com",
	"cloudflare-dns.com", "one.one.one.one", "dns.google", "dns.quad9.net", "doh.pub", "dns.alidns.com",
	"accounts.google.com", "appleid.cdn-apple.com", "open.weixin.qq.com", "api.weixin.qq.com",
	"mapi.alipay.com", "openapi.alipay.com",
}

// Errors are plain: a refused update keeps the built-in, and the reason is shown on the module card.
var (
	ErrFormat = errors.New("trackerdata: format")
	ErrBounds = errors.New("trackerdata: bounds")
)

func formatf(f string, a ...any) error {
	return fmt.Errorf("%w: "+f, append([]any{ErrFormat}, a...)...)
}
func boundsf(f string, a ...any) error {
	return fmt.Errorf("%w: "+f, append([]any{ErrBounds}, a...)...)
}

// Load parses and checks the module files against bounds version 1 or 2.
func Load(files map[string][]byte, bounds int) (*Catalog, error) {
	maxSuffixes, maxServices, maxCloak := MaxSuffixesV1, MaxServicesV1, MaxCloakV1
	switch bounds {
	case 1:
	case 2:
		maxSuffixes, maxServices, maxCloak = MaxSuffixesV2, MaxServicesV2, MaxCloakV2
	default:
		return nil, boundsf("unknown bounds version %d", bounds)
	}
	for name, data := range files {
		if !slices.Contains(Files, name) {
			return nil, formatf("unknown file %q", name)
		}
		if len(data) > maxFileSize {
			return nil, boundsf("%s too large", name)
		}
	}
	c := &Catalog{Bounds: bounds}
	if err := strictJSON(files[CatalogFile], &struct {
		V        int        `json:"v"`
		Services *[]Service `json:"services"`
	}{Services: &c.Services}, CatalogFile); err != nil {
		return nil, err
	}
	if len(c.Services) == 0 || len(c.Services) > maxServices {
		return nil, boundsf("%d services", len(c.Services))
	}
	slices.SortFunc(c.Services, func(a, b Service) int { return int(a.ID) - int(b.ID) })
	listed := map[string]uint16{}
	for i := range c.Services {
		s := &c.Services[i]
		if s.ID == 0 || i > 0 && c.Services[i-1].ID == s.ID {
			return nil, formatf("service id %d", s.ID)
		}
		if s.Name == "" || len(s.Name) > 64 || len(s.Breaks) > 256 || !strings.HasPrefix(s.Evidence, "https://") {
			return nil, formatf("service %d: name, breaks or evidence", s.ID)
		}
		cat, ok := categoryCodes[s.Cat]
		if !ok {
			return nil, formatf("service %d: category %q", s.ID, s.Cat)
		}
		s.Category = cat
		if s.Ack {
			return nil, boundsf("service %d: ack needs lab evidence (bounds v2 and a lab id)", s.ID)
		}
		switch s.Tier {
		case "":
			s.Tier = TierDocumented
		case TierDocumented:
		case TierVerified:
			// A source name "*.zone" (the vendor's own documentation naming its SDK's collection domain as a zone)
			// verifies the suffix zone and every name inside it (lead decision).
			named, zones := map[string]bool{}, map[string]bool{}
			for _, src := range s.Sources {
				if !strings.HasPrefix(src.URL, "https://") {
					return nil, formatf("service %d: source URL", s.ID)
				}
				for _, n := range src.Names {
					if zone, ok := strings.CutPrefix(n, "*."); ok {
						if !ValidName(zone) {
							return nil, formatf("service %d: source zone %q", s.ID, n)
						}
						zones[zone] = true
						continue
					}
					named[n] = true
				}
			}
			covered := func(name string) bool {
				if named[name] {
					return true
				}
				for parent := range Suffixes(name) {
					if zones[parent] {
						return true
					}
				}
				return false
			}
			for _, suffix := range s.Suffixes {
				if !covered(suffix) {
					return nil, boundsf("service %d is verified but no source names %s", s.ID, suffix)
				}
			}
			for _, name := range s.Documented {
				if !ValidName(name) {
					return nil, formatf("service %d: documented %q", s.ID, name)
				}
				if _, dup := listed[name]; dup {
					return nil, formatf("documented %q listed twice", name)
				}
				listed[name] = s.ID
			}
		default:
			return nil, formatf("service %d: tier %q", s.ID, s.Tier)
		}
		if s.Tier != TierVerified && len(s.Documented) > 0 {
			return nil, formatf("service %d: documented names belong to a verified service", s.ID)
		}
		if len(s.Suffixes) == 0 {
			return nil, formatf("service %d: no suffixes", s.ID)
		}
		for _, suffix := range s.Suffixes {
			if !ValidName(suffix) {
				return nil, formatf("service %d: suffix %q", s.ID, suffix)
			}
			if _, dup := listed[suffix]; dup {
				return nil, formatf("suffix %q listed twice", suffix)
			}
			listed[suffix] = s.ID
		}
	}
	if len(listed) > maxSuffixes {
		return nil, boundsf("%d suffixes", len(listed))
	}
	// A counted-only name under a verified suffix would decide for that subtree (the longest listed suffix wins) and
	// stop blocking names inside a verified zone: refused.
	verified := map[string]bool{}
	for i := range c.Services {
		if c.Services[i].Verified() {
			for _, suffix := range c.Services[i].Suffixes {
				verified[suffix] = true
			}
		}
	}
	for i := range c.Services {
		if name, parent := c.Services[i].UnderVerified(verified); name != "" {
			return nil, boundsf("service %d: counted-only %s is inside verified %s", c.Services[i].ID, name, parent)
		}
	}
	for _, name := range MustBlock {
		if _, ok := listed[name]; !ok {
			return nil, boundsf("must-block %s missing", name)
		}
	}
	allow, err := parseAllow(files[AllowFile])
	if err != nil {
		return nil, err
	}
	c.Allow = allow
	for _, name := range append(slices.Clone(NeverBlock), allow...) {
		for suffix := range Suffixes(name) {
			if _, ok := listed[suffix]; ok {
				return nil, boundsf("never-block %s is covered by a catalogue suffix", name)
			}
		}
	}
	never := map[string]bool{}
	for _, name := range append(slices.Clone(NeverBlock), allow...) {
		never[name] = true
	}
	for suffix := range listed {
		for parent := range Suffixes(suffix) {
			if never[parent] {
				return nil, boundsf("catalogue suffix %s lies under never-block %s", suffix, parent)
			}
		}
	}
	if data := files[CloakFile]; data != nil {
		if err := strictJSON(data, &struct {
			V       int            `json:"v"`
			Targets *[]CloakTarget `json:"targets"`
		}{Targets: &c.Cloak}, CloakFile); err != nil {
			return nil, err
		}
	}
	if len(c.Cloak) > maxCloak {
		return nil, boundsf("%d cloak targets", len(c.Cloak))
	}
	for _, t := range c.Cloak {
		if !ValidName(t.Suffix) || c.Service(t.Service) == nil || !strings.HasPrefix(t.Evidence, "https://") {
			return nil, formatf("cloak target %q", t.Suffix)
		}
		for parent := range Suffixes(t.Suffix) {
			if never[parent] {
				return nil, boundsf("cloak target %s lies under never-block %s", t.Suffix, parent)
			}
		}
	}
	return c, nil
}

func strictJSON(data []byte, v any, file string) error {
	if data == nil {
		return formatf("%s missing", file)
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return formatf("%s: %v", file, err)
	}
	if d.More() {
		return formatf("%s: trailing data", file)
	}
	var probe struct {
		V int `json:"v"`
	}
	if json.Unmarshal(data, &probe) != nil || probe.V != 1 {
		return formatf("%s: version", file)
	}
	return nil
}

func parseAllow(data []byte) ([]string, error) {
	if data == nil {
		return nil, formatf("%s missing", AllowFile)
	}
	var out []string
	seen := map[string]bool{}
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !ValidName(line) || seen[line] {
			return nil, formatf("%s: entry %q", AllowFile, line)
		}
		seen[line] = true
		out = append(out, line)
	}
	if len(out) > MaxAllow {
		return nil, boundsf("%d never-block entries", len(out))
	}
	return out, nil
}

// ValidName reports whether name is a lowercase ASCII host name of at least two labels, as catalogue entries are:
// labels of letters, digits, hyphens (not at either end) and underscores, at most 63 bytes, at most 253 in all, and
// not all digits in the last label (no IP literal).
func ValidName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	labels := 0
	last := ""
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
		labels++
		last = label
	}
	if labels < 2 {
		return false
	}
	return strings.Trim(last, "0123456789") != ""
}

// Suffixes yields name and each of its parent names of at least two labels, longest first.
func Suffixes(name string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for {
			if !yield(name) {
				return
			}
			dot := strings.IndexByte(name, '.')
			if dot < 0 || strings.IndexByte(name[dot+1:], '.') < 0 {
				return
			}
			name = name[dot+1:]
		}
	}
}

//go:embed data/catalog.json data/allow.txt data/cloak.json
var builtinFS embed.FS

// BuiltinVersion is the version of the embedded catalogue (the module's built-in version).
const BuiltinVersion = 1

// BuiltinFiles returns the embedded module files.
func BuiltinFiles() map[string][]byte {
	files := map[string][]byte{}
	for _, name := range Files {
		data, err := builtinFS.ReadFile("data/" + name)
		if err != nil {
			panic("trackerdata: built-in " + name + " missing")
		}
		files[name] = data
	}
	return files
}

// Builtin loads the embedded catalogue. It panics if the built-in fails its own bounds: a test proves it does not.
func Builtin() *Catalog {
	c, err := Load(BuiltinFiles(), 1)
	if err != nil {
		panic(err)
	}
	return c
}

// Churn reports whether next keeps at least MinChurnPermille of prev's names (suffixes and documented names: an
// update replaces, never empties; narrowing a name to documented keeps it).
func Churn(prev, next *Catalog) bool {
	have := map[string]bool{}
	for _, s := range next.Services {
		for _, name := range s.Names() {
			have[name] = true
		}
	}
	kept, total := 0, 0
	for _, s := range prev.Services {
		for _, name := range s.Names() {
			total++
			if have[name] {
				kept++
			}
		}
	}
	return total == 0 || kept*1000 >= total*MinChurnPermille
}

// UnderVerified returns the first of the service's counted-only names (a documented service's suffixes, a verified
// service's Documented names) that is inside a zone of verified, and that zone; "" when none is.
func (s *Service) UnderVerified(verified map[string]bool) (name, zone string) {
	counted := s.Documented
	if !s.Verified() {
		counted = s.Suffixes
	}
	for _, n := range counted {
		for parent := range Suffixes(n) {
			if verified[parent] {
				return n, parent
			}
		}
	}
	return "", ""
}

// Names returns every name the service lists: its suffixes, then its documented names.
func (s *Service) Names() []string {
	if len(s.Documented) == 0 {
		return s.Suffixes
	}
	return append(append([]string(nil), s.Suffixes...), s.Documented...)
}
