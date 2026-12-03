package exempt

import (
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// dnsQuery is the part of a system DNS query the resolver decides on.
type dnsQuery struct {
	header   dnsmessage.Header
	question dnsmessage.Question
	name     string // normalized: lowercase, no trailing dot
}

// parseQuery reads a standard query with exactly one IN question. ok is false for anything else (which is then
// forwarded through the tunnel unchanged).
func parseQuery(message []byte) (dnsQuery, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil || header.Response || header.OpCode != 0 {
		return dnsQuery{}, false
	}
	questions, err := parser.AllQuestions()
	if err != nil || len(questions) != 1 || questions[0].Class != dnsmessage.ClassINET {
		return dnsQuery{}, false
	}
	name := strings.ToLower(strings.TrimSuffix(questions[0].Name.String(), "."))
	if name == "" {
		return dnsQuery{}, false
	}
	return dnsQuery{header: header, question: questions[0], name: name}, true
}

// reply builds an answer to q. rcode is the response code; addr, when valid, becomes a single A record; ptr, when
// set, becomes a single PTR record; nodata adds a synthetic SOA so the empty answer is cached briefly.
func (q dnsQuery) reply(rcode dnsmessage.RCode, addr netip.Addr, ptr string, nodata bool) ([]byte, error) {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{
		ID:                 q.header.ID,
		Response:           true,
		OpCode:             q.header.OpCode,
		RecursionDesired:   q.header.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(q.question); err != nil {
		return nil, err
	}
	if err := builder.StartAnswers(); err != nil {
		return nil, err
	}
	switch {
	case addr.IsValid():
		head := dnsmessage.ResourceHeader{Name: q.question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: syntheticTTL}
		if err := builder.AResource(head, dnsmessage.AResource{A: addr.As4()}); err != nil {
			return nil, err
		}
	case ptr != "":
		target, err := dnsmessage.NewName(ptr + ".")
		if err != nil {
			return nil, err
		}
		head := dnsmessage.ResourceHeader{Name: q.question.Name, Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: syntheticTTL}
		if err := builder.PTRResource(head, dnsmessage.PTRResource{PTR: target}); err != nil {
			return nil, err
		}
	}
	if nodata {
		if err := builder.StartAuthorities(); err != nil {
			return nil, err
		}
		mbox := dnsmessage.MustNewName("hostmaster.invalid.")
		ns := dnsmessage.MustNewName("ns.invalid.")
		head := dnsmessage.ResourceHeader{Name: q.question.Name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: syntheticTTL}
		soa := dnsmessage.SOAResource{NS: ns, MBox: mbox, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: syntheticTTL}
		if err := builder.SOAResource(head, soa); err != nil {
			return nil, err
		}
	}
	return builder.Finish()
}

// poolPTR returns the pool address a reverse-lookup name asks for ("4.3.19.198.in-addr.arpa").
func poolPTR(name string) (netip.Addr, bool) {
	const suffix = ".in-addr.arpa"
	if !strings.HasSuffix(name, suffix) {
		return netip.Addr{}, false
	}
	parts := strings.Split(strings.TrimSuffix(name, suffix), ".")
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var octets [4]byte
	for i, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil || value < 0 || value > 255 || (len(part) > 1 && part[0] == '0') {
			return netip.Addr{}, false
		}
		octets[3-i] = byte(value)
	}
	addr := netip.AddrFrom4(octets)
	if !PoolPrefix.Contains(addr) {
		return netip.Addr{}, false
	}
	return addr, true
}

// suppressedType reports query types an exempt name answers with no data: AAAA (the pool is IPv4-only) and
// HTTPS/SVCB, whose address hints would bypass the pool and whose ECH keys would hide the name from the guard.
func suppressedType(t dnsmessage.Type) bool {
	return t == dnsmessage.TypeAAAA || t == dnsmessage.Type(64) || t == dnsmessage.Type(65)
}
