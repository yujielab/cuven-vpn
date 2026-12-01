package exempt

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Direct resolution of exempt names. Only names that match a rule are ever looked up here. The system resolver
// (getaddrinfo from the provider process, which the system scopes to the physical network) goes first because it
// gives the local network's answers, including DNS64 on NAT64 networks. If it fails, loops back into the tunnel or
// returns nothing usable, the profile's DNS server is asked directly from a provider socket.

const (
	systemLookupTimeout   = 2 * time.Second
	fallbackLookupTimeout = 2 * time.Second
	maxConcurrentLookups  = 8
	systemAnswerTTL       = 60 * time.Second
	maxFallbackTTL        = 300 * time.Second
	minFallbackTTL        = 30 * time.Second
)

var (
	errNXDomain   = errors.New("name does not exist")
	errNoAnswer   = errors.New("no usable address")
	errLookupBusy = errors.New("too many lookups")

	benchmarkingPrefix = netip.MustParsePrefix("198.18.0.0/15")
	reservedIPv4       = netip.MustParsePrefix("240.0.0.0/4")
	testNetIPv4        = []netip.Prefix{
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	documentationIPv6 = netip.MustParsePrefix("2001:db8::/32")
	uniqueLocalIPv6   = netip.MustParsePrefix("fc00::/7")
)

// neverDirect is NeverDirect; tests replace it to reach local test servers.
var neverDirect = NeverDirect

// NeverDirect reports whether a direct flow may never go to address: local, private, shared (CGNAT), loopback,
// link-local, multicast, documentation, benchmarking (which includes the pool and the placeholders) and reserved
// ranges, in every IPv4-mapped or NAT64 form the policy recognizes. An exempt name that resolves only to such
// addresses is not treated as exempt (DNS-rebinding guard).
func NeverDirect(address netip.Addr) bool {
	address = address.Unmap()
	if !address.IsValid() || tunnel.IsLocalDestination(address) {
		return true
	}
	if address.Is6() {
		// The well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) NAT64 forms are handled by the tunnel policy.
		// Network-specific NAT64 prefixes cannot be told apart from ordinary addresses, so they are not guessed at.
		return documentationIPv6.Contains(address) || uniqueLocalIPv6.Contains(address)
	}
	return neverDirectIPv4(address)
}

func neverDirectIPv4(address netip.Addr) bool {
	if tunnel.IsLocalDestination(address) || benchmarkingPrefix.Contains(address) || reservedIPv4.Contains(address) {
		return true
	}
	for _, prefix := range testNetIPv4 {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// resolver looks exempt names up outside the tunnel.
type resolver struct {
	upstream []netip.Addr // the profile's DNS servers, asked directly when the system resolver cannot help
	hint     func() netpath.Hint

	sem      chan struct{}
	mu       sync.Mutex
	inflight map[string]*lookup
	system   map[string]int // names with a system lookup in flight

	// systemLooping is set once a system lookup came back to the core resolver: the system resolver uses the
	// tunnel's DNS for the provider too, so only the direct fallback is used from then on.
	systemLooping atomic.Bool
	loops         atomic.Int64
	lookupSystem  func(context.Context, string) ([]netip.Addr, error)
	lookupDirect  func(context.Context, netip.Addr, string) ([]netip.Addr, time.Duration, error)
}

type lookup struct {
	done  chan struct{}
	addrs []netip.Addr
	ttl   time.Duration
	err   error
}

func newResolver(upstream []netip.Addr, hint func() netpath.Hint) *resolver {
	r := &resolver{
		upstream: upstream,
		hint:     hint,
		sem:      make(chan struct{}, maxConcurrentLookups),
		inflight: make(map[string]*lookup),
		system:   make(map[string]int),
	}
	r.lookupSystem = func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
	}
	r.lookupDirect = r.queryDirect
	return r
}

// systemInFlight reports whether the core's own system lookup for name is running. A query for that name arriving
// at the core resolver is then most likely the lookup looping back through the tunnel's DNS.
func (r *resolver) systemInFlight(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.system[name] > 0
}

// noteLoop records that the system resolver loops into the tunnel.
func (r *resolver) noteLoop() {
	r.loops.Add(1)
	r.systemLooping.Store(true)
}

// resolve returns name's usable addresses (never-direct ones removed) and how long they may be cached.
// Concurrent calls for one name share a lookup.
func (r *resolver) resolve(ctx context.Context, name string) ([]netip.Addr, time.Duration, error) {
	r.mu.Lock()
	if l, ok := r.inflight[name]; ok {
		r.mu.Unlock()
		select {
		case <-l.done:
			return l.addrs, l.ttl, l.err
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	l := &lookup{done: make(chan struct{})}
	r.inflight[name] = l
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		delete(r.inflight, name)
		r.mu.Unlock()
		close(l.done)
	}()
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	default:
		l.err = errLookupBusy
		return nil, 0, l.err
	}
	l.addrs, l.ttl, l.err = r.resolveNow(ctx, name)
	return l.addrs, l.ttl, l.err
}

func (r *resolver) resolveNow(ctx context.Context, name string) ([]netip.Addr, time.Duration, error) {
	if !r.systemLooping.Load() {
		r.mu.Lock()
		r.system[name]++
		r.mu.Unlock()
		systemCtx, cancel := context.WithTimeout(ctx, systemLookupTimeout)
		addrs, err := r.lookupSystem(systemCtx, name)
		cancel()
		r.mu.Lock()
		if r.system[name]--; r.system[name] <= 0 {
			delete(r.system, name)
		}
		r.mu.Unlock()
		if err == nil {
			for _, addr := range addrs {
				if IsPoolAddress(addr) || ResolverPrefix.Contains(addr.Unmap()) {
					// The system answered from the tunnel's resolver (our own synthetic answer).
					r.noteLoop()
					addrs = nil
					break
				}
			}
			if usable := usableAddrs(addrs); len(usable) > 0 {
				return usable, systemAnswerTTL, nil
			}
			if len(addrs) > 0 {
				return nil, 0, errNoAnswer
			}
		} else if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
			return nil, 0, errNXDomain
		}
	}
	var lastErr error = errNoAnswer
	for _, server := range r.upstream {
		fallbackCtx, cancel := context.WithTimeout(ctx, fallbackLookupTimeout)
		addrs, ttl, err := r.lookupDirect(fallbackCtx, server, name)
		cancel()
		if err != nil {
			lastErr = err
			if errors.Is(err, errNXDomain) {
				return nil, 0, err
			}
			continue
		}
		usable := usableAddrs(addrs)
		if len(usable) == 0 {
			return nil, 0, errNoAnswer
		}
		return usable, ttl, nil
	}
	return nil, 0, lastErr
}

func usableAddrs(addrs []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(addrs))
	seen := make(map[netip.Addr]bool, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if neverDirect(addr) || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

// queryDirect asks server for name's A and AAAA records over UDP from a provider socket, outside the tunnel.
func (r *resolver) queryDirect(ctx context.Context, server netip.Addr, name string) ([]netip.Addr, time.Duration, error) {
	fqdn, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, errNoAnswer
	}
	hint := netpath.Hint{}
	if r.hint != nil {
		hint = r.hint()
		hint.Index = 0 // direct sockets stay unbound: with includeAllNetworks only the default interface is allowed
	}
	conn, err := netpath.DialUDP(ctx, netip.AddrPortFrom(server, 53), hint)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	var addrs []netip.Addr
	ttl := maxFallbackTTL
	answered := false
	for i, qtype := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		id := uint16(time.Now().UnixNano()>>8) + uint16(i)
		query, err := buildQuery(id, fqdn, qtype)
		if err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write(query); err != nil {
			return nil, 0, err
		}
		buf := make([]byte, 1500)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if answered {
					return addrs, clampTTL(ttl), nil
				}
				return nil, 0, err
			}
			found, recordTTL, rcode, ok := parseAnswer(buf[:n], id, qtype)
			if !ok {
				continue
			}
			if rcode == dnsmessage.RCodeNameError {
				return nil, 0, errNXDomain
			}
			answered = true
			addrs = append(addrs, found...)
			if recordTTL > 0 && recordTTL < ttl {
				ttl = recordTTL
			}
			break
		}
	}
	return addrs, clampTTL(ttl), nil
}

func clampTTL(ttl time.Duration) time.Duration {
	return min(max(ttl, minFallbackTTL), maxFallbackTTL)
}

func buildQuery(id uint16, name dnsmessage.Name, qtype dnsmessage.Type) ([]byte, error) {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		return nil, err
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: qtype, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	return builder.Finish()
}

// parseAnswer reads the addresses of a reply to query id. ok is false for an unrelated or malformed message.
func parseAnswer(message []byte, id uint16, qtype dnsmessage.Type) ([]netip.Addr, time.Duration, dnsmessage.RCode, bool) {
	var parser dnsmessage.Parser
	header, err := parser.Start(message)
	if err != nil || header.ID != id || !header.Response {
		return nil, 0, 0, false
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, 0, 0, false
	}
	var addrs []netip.Addr
	ttl := time.Duration(0)
	for {
		answer, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, 0, false
		}
		recordTTL := time.Duration(answer.TTL) * time.Second
		switch {
		case answer.Type == dnsmessage.TypeA && qtype == dnsmessage.TypeA:
			record, err := parser.AResource()
			if err != nil {
				return nil, 0, 0, false
			}
			addrs = append(addrs, netip.AddrFrom4(record.A))
		case answer.Type == dnsmessage.TypeAAAA && qtype == dnsmessage.TypeAAAA:
			record, err := parser.AAAAResource()
			if err != nil {
				return nil, 0, 0, false
			}
			addrs = append(addrs, netip.AddrFrom16(record.AAAA))
		default:
			if err := parser.SkipAnswer(); err != nil {
				return nil, 0, 0, false
			}
			continue
		}
		if ttl == 0 || recordTTL < ttl {
			ttl = recordTTL
		}
	}
	return addrs, ttl, header.RCode, true
}
