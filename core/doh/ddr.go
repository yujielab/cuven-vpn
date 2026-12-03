package doh

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Verified discovery of designated resolvers (RFC 9462, DESIGN13 §3.4): a custom plain DNS server is asked, inside
// the tunnel, for SVCB records at _dns.resolver.arpa; a DoH designation is used only when the designated resolver's
// certificate also covers the plain server's IP address (§4.2), which Client checks after the handshake (VerifyIP).
// Without a verified designation the profile keeps plain DNS inside the tunnel, as today. DoT designations are not
// used yet (no DoT client): they are counted, not followed.

// Designation is a verified-discovery candidate: a DoH endpoint and the addresses to reach it.
type Designation struct {
	URL       string
	Bootstrap []netip.Addr
	// VerifyIP is the plain server's address, which the designated resolver's certificate must cover.
	VerifyIP netip.Addr
}

const (
	// maxHints and maxDesignations bound what a plain server's answer can make the client try.
	maxHints        = 4
	maxDesignations = 4
)

var (
	errNoDesignation = errors.New("doh: no DoH designation")
	errPrivateServer = errors.New("doh: no verified discovery for a private address")
)

// Discover asks the plain server for its designated resolvers and returns the DoH candidates in priority order. The
// candidates are not verified yet: a Client built with VerifyIP verifies at its first handshake.
func Discover(ctx context.Context, plain *Plain) ([]Designation, error) {
	if a := plain.server.Addr(); a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
		// RFC 9462 §4.2: no certificate can prove it speaks for a private address; only opportunistic discovery
		// would apply there, and we never use an unverified designation.
		return nil, errPrivateServer
	}
	query, err := ddrQuery()
	if err != nil {
		return nil, err
	}
	answer, err := plain.Exchange(ctx, query, nil)
	if err != nil {
		return nil, err
	}
	return parseDesignations(answer, plain.server.Addr())
}

func ddrQuery() ([]byte, error) {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("_dns.resolver.arpa."), Type: dnsmessage.TypeSVCB, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return b.Finish()
}

type candidate struct {
	priority uint16
	d        Designation
}

// parseDesignations reads the SVCB answer for _dns.resolver.arpa from server and returns its DoH designations.
func parseDesignations(answer []byte, server netip.Addr) ([]Designation, error) {
	var p dnsmessage.Parser
	h, err := p.Start(answer)
	if err != nil || !h.Response || h.RCode != dnsmessage.RCodeSuccess {
		return nil, errNoDesignation
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, errNoDesignation
	}
	var found []candidate
	for {
		rh, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if rh.Type != dnsmessage.TypeSVCB || rh.Class != dnsmessage.ClassINET {
			if p.SkipAnswer() != nil {
				break
			}
			continue
		}
		r, err := p.SVCBResource()
		if err != nil {
			break
		}
		if d, ok := designation(r, server); ok {
			found = append(found, candidate{priority: r.Priority, d: d})
		}
	}
	if len(found) == 0 {
		return nil, errNoDesignation
	}
	slices.SortStableFunc(found, func(a, b candidate) int { return int(a.priority) - int(b.priority) })
	if len(found) > maxDesignations {
		found = found[:maxDesignations]
	}
	out := make([]Designation, len(found))
	for i, c := range found {
		out[i] = c.d
	}
	return out, nil
}

// designation turns one ServiceMode SVCB record into a DoH designation: "h2" in alpn, a dohpath, a target name.
func designation(r dnsmessage.SVCBResource, server netip.Addr) (Designation, bool) {
	if r.Priority == 0 {
		return Designation{}, false // AliasMode: not used for designated resolvers
	}
	alpn, ok := r.GetParam(dnsmessage.SVCParamALPN)
	if !ok || !hasALPN(alpn, "h2") {
		return Designation{}, false
	}
	path, ok := r.GetParam(dnsmessage.SVCParamDOHPath)
	if !ok {
		return Designation{}, false
	}
	template := string(path)
	// RFC 9461: a URI template with a "dns" variable; POST uses the path without it.
	if i := strings.Index(template, "{"); i >= 0 {
		template = template[:i]
	}
	if !strings.HasPrefix(template, "/") || strings.ContainsAny(template, "?#{} ") {
		return Designation{}, false
	}
	target := strings.TrimSuffix(r.Target.String(), ".")
	if target == "" || target == "." {
		return Designation{}, false
	}
	if _, err := netip.ParseAddr(target); err == nil {
		return Designation{}, false // a designation names its resolver; an IP-literal target is not one
	}
	port := uint16(443)
	if v, ok := r.GetParam(dnsmessage.SVCParamPort); ok && len(v) == 2 {
		port = binary.BigEndian.Uint16(v)
	}
	url := "https://" + target
	if port != 443 {
		url += ":" + itoa(int(port))
	}
	url += template
	if _, err := ParseURL(url); err != nil {
		return Designation{}, false
	}
	bootstrap := []netip.Addr{server}
	for _, hint := range [...]struct {
		key  dnsmessage.SVCParamKey
		size int
	}{{dnsmessage.SVCParamIPv4Hint, 4}, {dnsmessage.SVCParamIPv6Hint, 16}} {
		v, _ := r.GetParam(hint.key)
		kept := 0
		for size := hint.size; len(v) >= size && kept < maxHints; v = v[size:] {
			a, _ := netip.AddrFromSlice(v[:size])
			a = a.Unmap()
			// Only public unicast hints: a designation must not steer the client stack to a local address.
			if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || specialHint(a) || slices.Contains(bootstrap, a) {
				continue
			}
			bootstrap = append(bootstrap, a)
			kept++
		}
	}
	return Designation{URL: url, Bootstrap: bootstrap, VerifyIP: server}, true
}

// notPublic are IPv4 ranges IsPrivate misses that no public resolver uses: shared address space (RFC 6598), the
// benchmarking range that holds our own resolver and exemption pool (198.18.0.0/15) and the reserved 240.0.0.0/4.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func specialHint(a netip.Addr) bool {
	for _, p := range notPublic {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func hasALPN(v []byte, want string) bool {
	for len(v) > 0 {
		n := int(v[0])
		if 1+n > len(v) {
			return false
		}
		if string(v[1:1+n]) == want {
			return true
		}
		v = v[1+n:]
	}
	return false
}
