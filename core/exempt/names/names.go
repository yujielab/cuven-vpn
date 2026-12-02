// Package names normalizes, checks and matches the domain names of 例外网络 (exemption) rules. The app (manual add,
// edit, capture review) and the tunnel extension (on receipt and at match time) share it, so both agree on what a
// rule may name and what it covers. Nothing here logs a name or puts one in an error.
package names

import (
	"embed"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// Limits on rules and names.
const (
	// MaxNameLength is the DNS limit on a name without its trailing dot.
	MaxNameLength = 253
	// MaxLabels is the deepest name a rule may have; deeper names are abnormal.
	MaxLabels = 10
	// MaxRules is the most rules a rule set holds.
	MaxRules = 200
	// maxInput bounds what Normalize reads, so pasted text cannot make it slow.
	maxInput = 2048
)

// Code is the outcome of normalizing or checking a name. The app maps each code to Chinese text.
type Code string

// Codes. Every code but OK is a hard block: such a name can never be a rule.
const (
	OK           Code = "ok"
	Invalid      Code = "invalid"      // not a host name
	IPLiteral    Code = "ipLiteral"    // an IP address, not a name
	TooLong      Code = "tooLong"      // longer than 253 bytes
	TooDeep      Code = "tooDeep"      // more than MaxLabels labels
	SpecialUse   Code = "specialUse"   // .local, .test, .onion, .home.arpa and other non-public names
	UnknownTLD   Code = "unknownTLD"   // a top-level domain that does not exist
	PublicSuffix Code = "publicSuffix" // a public suffix such as com or co.uk: would cover unrelated sites
	MultiTenant  Code = "multiTenant"  // covers many customers of one hosting service
	PathTenant   Code = "pathTenant"   // a host whose customers differ only by URL path
	WildcardIP   Code = "wildcardIP"   // a DNS service that maps names to any address
	ResolverHost Code = "resolverHost" // a public DNS-over-HTTPS or HTTPDNS host
	STUNHost     Code = "stunHost"     // a STUN or TURN host (WebRTC would reveal the real address)
	IPEcho       Code = "ipEcho"       // a service that echoes the caller's address
	ServerHost   Code = "serverHost"   // the VPN server's own host
)

// profile converts names to ASCII the way a resolver lookup does, and enforces host-name syntax.
var profile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.ValidateLabels(true),
	idna.StrictDomainName(true),
	idna.VerifyDNSLength(true),
	idna.Transitional(false),
)

// Normalize turns user input or a captured name into the canonical form of a rule: lowercase A-labels, no trailing
// dot. It accepts pasted URLs ("https://www.example.com/path"), a host with a port or path, and a leading "*."
// wildcard, which it reports in wildcard. It does not apply the policy checks of Check.
func Normalize(input string) (name string, wildcard bool, code Code) {
	s := strings.TrimSpace(input)
	if s == "" || len(s) > maxInput {
		return "", false, Invalid
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return "", false, Invalid
		}
		s = u.Hostname()
	} else {
		if i := strings.IndexAny(s, "/?#"); i >= 0 {
			s = s[:i]
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
	}
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		s = s[2:]
	}
	s = strings.TrimSuffix(strings.Trim(s, "[]"), ".")
	if s == "" {
		return "", wildcard, Invalid
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", wildcard, IPLiteral
	}
	ascii, err := profile.ToASCII(s)
	if err != nil || ascii == "" {
		return "", wildcard, Invalid
	}
	ascii = strings.ToLower(ascii)
	if len(ascii) > MaxNameLength {
		return "", wildcard, TooLong
	}
	labels := strings.Split(ascii, ".")
	if len(labels) < 2 {
		if _, icann := publicsuffix.PublicSuffix(ascii); icann {
			// A bare top-level domain such as "com" would cover every site under it.
			return ascii, wildcard, PublicSuffix
		}
		return "", wildcard, Invalid
	}
	if len(labels) > MaxLabels {
		return "", wildcard, TooDeep
	}
	// A numeric last label is how WHATWG URL parsing recognizes an IPv4 address ("1.2.3", "0x7f.1").
	if numericLabel(labels[len(labels)-1]) {
		return "", wildcard, IPLiteral
	}
	return ascii, wildcard, OK
}

func numericLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") {
		return true
	}
	for _, c := range label {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Check applies the policy to a normalized name: exact reports whether the rule covers only the name itself rather
// than the name and its subdomains. serverHosts are the VPN servers' host names (normalized or not), which a rule
// may not cover. It returns OK or the first hard block. It uses the guard lists in effect (UseGuard).
func Check(name string, exact bool, serverHosts []string) Code {
	return current().Check(name, exact, serverHosts)
}

// Check is the package function Check with g's lists.
func (g *Guard) Check(name string, exact bool, serverHosts []string) Code {
	if name == "" {
		return Invalid
	}
	l := &g.set
	labels := strings.Split(name, ".")
	if l.special[labels[len(labels)-1]] || name == "home.arpa" || strings.HasSuffix(name, ".home.arpa") {
		return SpecialUse
	}
	suffix, icann := publicsuffix.PublicSuffix(name)
	if !icann && !strings.Contains(suffix, ".") {
		// Go's table answers an unknown top-level domain with its implicit "*" rule.
		return UnknownTLD
	}
	if suffix == name {
		return PublicSuffix
	}
	for _, zone := range l.wildcardIP {
		if covers(name, zone) || covers(zone, name) {
			return WildcardIP
		}
	}
	for _, zone := range l.tenants {
		switch {
		case name == zone:
			return MultiTenant
		case !exact && (covers(name, zone) || covers(zone, name)):
			// A suffix rule at, above or below a tenant zone covers many customers.
			return MultiTenant
		}
	}
	for _, pattern := range l.pathTenants {
		if globMatch(pattern, name) || (!exact && coversPattern(name, pattern)) {
			return PathTenant
		}
	}
	switch {
	case l.resolvers[name]:
		return ResolverHost
	case l.stun[name]:
		return STUNHost
	case l.ipEcho[name]:
		return IPEcho
	}
	for _, host := range serverHosts {
		server, _, code := Normalize(host)
		if code != OK {
			continue
		}
		if name == server || (!exact && covers(name, server)) {
			return ServerHost
		}
	}
	return OK
}

// CheckInput normalizes input and checks it. A leading "*." sets the rule to cover subdomains.
func CheckInput(input string, exact bool, serverHosts []string) (string, bool, Code) {
	name, wildcard, code := Normalize(input)
	if code != OK {
		return "", exact, code
	}
	if wildcard {
		exact = false
	}
	return name, exact, Check(name, exact, serverHosts)
}

// covers reports whether name is parent or equal to child on a label boundary.
func covers(parent, child string) bool {
	return child == parent || strings.HasSuffix(child, "."+parent)
}

// coversPattern reports whether a suffix rule on name covers a host that pattern can match.
func coversPattern(name, pattern string) bool {
	nameLabels := strings.Split(name, ".")
	patternLabels := strings.Split(pattern, ".")
	if len(nameLabels) > len(patternLabels) {
		return false
	}
	offset := len(patternLabels) - len(nameLabels)
	for i, label := range nameLabels {
		if !labelMatch(patternLabels[offset+i], label) {
			return false
		}
	}
	return true
}

// globMatch reports whether name matches pattern label by label; `*` in a pattern label matches any run of
// characters inside that label.
func globMatch(pattern, name string) bool {
	patternLabels := strings.Split(pattern, ".")
	nameLabels := strings.Split(name, ".")
	if len(patternLabels) != len(nameLabels) {
		return false
	}
	for i := range patternLabels {
		if !labelMatch(patternLabels[i], nameLabels[i]) {
			return false
		}
	}
	return true
}

func labelMatch(pattern, label string) bool {
	star := strings.IndexByte(pattern, '*')
	if star < 0 {
		return pattern == label
	}
	prefix, suffix := pattern[:star], pattern[star+1:]
	return len(label) >= len(prefix)+len(suffix) && strings.HasPrefix(label, prefix) && strings.HasSuffix(label, suffix)
}

// Main returns the name a capture groups name under: its registrable domain, treating the in-house tenant zones
// like public suffixes. It returns name itself when there is no registrable domain.
func Main(name string) string {
	for _, zone := range lists().tenants {
		if strings.HasSuffix(name, "."+zone) {
			rest := strings.TrimSuffix(name, "."+zone)
			if i := strings.LastIndexByte(rest, '.'); i >= 0 {
				rest = rest[i+1:]
			}
			return rest + "." + zone
		}
	}
	main, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return name
	}
	return main
}

// IsCarvedOut reports whether name may never be exempt even when a rule covers it: public resolvers, STUN and
// address-echo hosts and their subdomains. Matching enforces this. It uses the guard lists in effect (UseGuard).
func IsCarvedOut(name string) bool {
	return current().IsCarvedOut(name)
}

// IsCarvedOut is the package function IsCarvedOut with g's lists.
func (g *Guard) IsCarvedOut(name string) bool {
	l := &g.set
	for {
		if l.resolvers[name] || l.stun[name] || l.ipEcho[name] {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
}

//go:embed data/*.txt
var data embed.FS

type listSet struct {
	special     map[string]bool
	resolvers   map[string]bool
	stun        map[string]bool
	ipEcho      map[string]bool
	tenants     []string
	pathTenants []string
	wildcardIP  []string
}

// lists returns the guard lists in effect.
func lists() *listSet { return &current().set }

func readList(path string) []string {
	content, err := data.ReadFile(path)
	if err != nil {
		panic("names: missing embedded list")
	}
	return ParseList(content)
}

// ParseList reads one guard list file: one entry per line, lowercased, with blank lines and lines starting with #
// ignored.
func ParseList(content []byte) []string {
	var out []string
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.ToLower(line))
	}
	return out
}

func toSet(items []string) map[string]bool {
	set := make(map[string]bool, len(items))
	for _, item := range items {
		set[item] = true
	}
	return set
}
