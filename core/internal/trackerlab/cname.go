//go:build trackerlab

package trackerlab

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
)

// CNAME crawling (DESIGN12 U9c, DESIGN13 §3.5): a site's own subdomain aliased to a tracker vendor is a cloaked
// tracker. DNS cannot enumerate subdomains, so the candidates come from Lab traces and CT logs; the crawler asks a
// resolver for each candidate's CNAME chain (and HTTPS AliasMode target) and reports chains that end inside a
// catalogue endpoint. Every finding is a candidate for human review with vendor evidence, never an entry by itself.

// Exchanger sends one DNS query and returns the response.
type Exchanger func(ctx context.Context, query []byte) ([]byte, error)

// UDPExchanger asks server (host:port) over UDP with a timeout.
func UDPExchanger(server string, timeout time.Duration) Exchanger {
	return func(ctx context.Context, query []byte) ([]byte, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "udp", server)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		// A stray or late datagram (another id) is skipped; the deadline ends the wait.
		buf := make([]byte, 4096)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return nil, err
			}
			if n >= 2 && len(query) >= 2 && buf[0] == query[0] && buf[1] == query[1] {
				return buf[:n], nil
			}
		}
	}
}

// maxChain bounds the alias chain the crawler follows (DESIGN13 C5: ≤ 8 links).
const maxChain = 8

// Chain asks for name's CNAME and follows aliases (CNAME, then HTTPS AliasMode) up to maxChain links. It returns the
// names after name, in order; a loop or an over-long chain is an error.
func Chain(ctx context.Context, ask Exchanger, name string) ([]string, error) {
	var chain []string
	seen := map[string]bool{name: true}
	current := name
	for {
		next, err := alias(ctx, ask, current)
		if err != nil {
			return chain, err
		}
		if next == "" {
			return chain, nil
		}
		if len(chain) == maxChain {
			return chain, fmt.Errorf("%s: more than %d aliases", name, maxChain)
		}
		if seen[next] {
			return chain, fmt.Errorf("%s: alias loop at %s", name, next)
		}
		seen[next] = true
		chain = append(chain, next)
		current = next
	}
}

// alias returns the target of name's CNAME, or of its HTTPS AliasMode record, or "".
func alias(ctx context.Context, ask Exchanger, name string) (string, error) {
	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeCNAME, dnsmessage.TypeHTTPS} {
		target, err := query(ctx, ask, name, qtype)
		if err != nil || target != "" {
			return target, err
		}
	}
	return "", nil
}

func query(ctx context.Context, ask Exchanger, name string, qtype dnsmessage.Type) (string, error) {
	qname, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		return "", err
	}
	var idb [2]byte
	rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: qtype, Class: dnsmessage.ClassINET}},
	}
	// EDNS0 with a 4096-byte UDP size, so large HTTPS answers are not cut at 512 bytes.
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false); err != nil {
		return "", err
	}
	msg.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	packed, err := msg.Pack()
	if err != nil {
		return "", err
	}
	raw, err := ask(ctx, packed)
	if err != nil {
		return "", err
	}
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return "", err
	}
	if h.ID != id || !h.Response {
		return "", errors.New("mismatched response")
	}
	if h.Truncated {
		// No TCP fallback here: a truncated answer is a failure, never "no alias".
		return "", fmt.Errorf("%s: truncated answer", name)
	}
	if h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return "", fmt.Errorf("%s: %v", name, h.RCode)
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return "", err
	}
	if len(questions) != 1 || !strings.EqualFold(questions[0].Name.String(), qname.String()) || questions[0].Type != qtype {
		return "", errors.New("response to another question")
	}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		if !strings.EqualFold(ah.Name.String(), qname.String()) {
			if err := p.SkipAnswer(); err != nil {
				return "", err
			}
			continue
		}
		switch {
		case ah.Type == dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return "", err
			}
			return strings.ToLower(strings.TrimSuffix(r.CNAME.String(), ".")), nil
		case ah.Type == dnsmessage.TypeHTTPS:
			r, err := p.HTTPSResource()
			if err != nil {
				return "", err
			}
			if r.Priority == 0 && r.Target.String() != "." {
				return strings.ToLower(strings.TrimSuffix(r.Target.String(), ".")), nil
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return "", err
			}
		}
	}
}

// MinQueryInterval is the crawler's floor: at most 20 DNS queries per second.
const MinQueryInterval = 50 * time.Millisecond

// CloakFinding is a candidate whose alias chain passes through a catalogue endpoint of another registrable domain
// (the tracker's link need not be the last: its own CDN often follows). Service is the first such link's.
type CloakFinding struct {
	Name    string   `json:"name"`
	Chain   []string `json:"chain"`
	Service uint16   `json:"service"`
}

// Crawl resolves each candidate's chain, sending at most one DNS query per interval (each link costs one or two),
// and returns the cloaking candidates and the names that failed.
func Crawl(ctx context.Context, c *Catalog, ask Exchanger, names []string, interval time.Duration, sleep func(time.Duration)) ([]CloakFinding, map[string]string) {
	if sleep == nil {
		sleep = time.Sleep
	}
	// Never faster than 20 queries per second, whatever the caller asks.
	interval = max(interval, MinQueryInterval)
	sent := 0
	limited := func(ctx context.Context, q []byte) ([]byte, error) {
		if sent > 0 {
			sleep(interval)
		}
		sent++
		return ask(ctx, q)
	}
	var found []CloakFinding
	failed := map[string]string{}
	for _, name := range names {
		if err := validName(name); err != nil {
			failed[name] = err.Error()
			continue
		}
		chain, err := Chain(ctx, limited, name)
		if err != nil {
			failed[name] = err.Error()
		}
		own, _ := publicsuffix.EffectiveTLDPlusOne(name)
		for _, link := range chain {
			linkDomain, _ := publicsuffix.EffectiveTLDPlusOne(link)
			if id := Blocks(c, link); id != 0 && Blocks(c, name) == 0 && linkDomain != own {
				found = append(found, CloakFinding{Name: name, Chain: chain, Service: id})
				break
			}
		}
	}
	return found, failed
}
