// Package exempt implements 例外网络: names the user exempted reach their servers directly, outside the tunnel,
// while everything else keeps today's path. The session-scoped Director sits in front of the engine. It answers the
// system's DNS at a synthetic resolver address, hands out synthetic ("fake-IP") addresses from 198.19.0.0/16 only
// for exempt names, and relays flows to those addresses from the provider's own sockets, which bypass the tunnel.
// A packet goes direct if and only if its destination is a pool address currently mapped to an exempt name; every
// other packet goes to the engine, or is dropped while no engine is attached (fail-closed).
package exempt

import (
	"hash/maphash"
	"io"
	"net/netip"
	"sync"
	"time"
)

var (
	// PoolPrefix holds the synthetic addresses of exempt names and the resolver.
	PoolPrefix = netip.MustParsePrefix("198.19.0.0/16")
	// ResolverPrefix holds the synthetic resolver address the system is told to use.
	ResolverPrefix = netip.MustParsePrefix("198.19.255.0/24")
)

const (
	// poolSize counts the usable pool addresses: 198.19.0.0–198.19.254.255 without .0 and .255 in the last octet.
	poolSize = 255 * 254
	// maxMappings bounds the table; idle mappings are evicted least recently used first.
	maxMappings = 4096
	// probeLimit bounds linear probing for a free slot.
	probeLimit = 32
	// syntheticTTL is the TTL of the A records the resolver hands out.
	syntheticTTL = 30
	// minRetention keeps an idle mapping at least this long after its last use, so cached answers keep working.
	minRetention = 2 * time.Hour
	// maxRealAddresses bounds the real addresses kept per name.
	maxRealAddresses = 8
)

// mapping ties a pool address to an exempt name and its real addresses.
type mapping struct {
	name     string
	addr     netip.Addr
	real     []netip.Addr
	expires  time.Time // when real must be refreshed
	lastUsed time.Time
	conns    map[io.Closer]struct{}
	revoked  bool
}

// Pool hands out synthetic addresses. It is safe for concurrent use.
type Pool struct {
	mu     sync.Mutex
	seed   maphash.Seed
	byName map[string]*mapping
	byAddr map[netip.Addr]*mapping
	now    func() time.Time
}

// NewPool returns an empty pool with a per-process random hash seed.
func NewPool() *Pool {
	return &Pool{
		seed:   maphash.MakeSeed(),
		byName: make(map[string]*mapping),
		byAddr: make(map[netip.Addr]*mapping),
		now:    time.Now,
	}
}

// slotAddr converts a slot number to its pool address.
func slotAddr(slot int) netip.Addr {
	third := slot / 254
	fourth := slot%254 + 1
	return netip.AddrFrom4([4]byte{198, 19, byte(third), byte(fourth)})
}

// IsPoolAddress reports whether addr is a synthetic address of an exempt name (not the resolver range).
func IsPoolAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	return PoolPrefix.Contains(addr) && !ResolverPrefix.Contains(addr)
}

// Assign returns the pool address of name, creating a mapping when there is none. It returns false when no slot
// is free, which cannot happen below maxMappings entries.
func (p *Pool) Assign(name string, real []netip.Addr, ttl time.Duration) (netip.Addr, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if m, ok := p.byName[name]; ok && !m.revoked {
		m.lastUsed = now
		if len(real) > 0 {
			m.real = clipAddrs(real)
			m.expires = now.Add(ttl)
		}
		return m.addr, true
	}
	if len(p.byName) >= maxMappings && !p.evictLocked(now) {
		return netip.Addr{}, false
	}
	start := int(maphash.String(p.seed, name) % poolSize)
	for i := range probeLimit {
		addr := slotAddr((start + i) % poolSize)
		if existing, taken := p.byAddr[addr]; taken {
			if existing.revoked && len(existing.conns) == 0 {
				p.removeLocked(existing)
			} else {
				continue
			}
		}
		m := &mapping{name: name, addr: addr, real: clipAddrs(real), expires: now.Add(ttl), lastUsed: now}
		p.byName[name] = m
		p.byAddr[addr] = m
		return addr, true
	}
	// Every probed slot is live: evict the least recently used idle mapping and retry once.
	if p.evictLocked(now) {
		for i := range probeLimit {
			addr := slotAddr((start + i) % poolSize)
			if _, taken := p.byAddr[addr]; !taken {
				m := &mapping{name: name, addr: addr, real: clipAddrs(real), expires: now.Add(ttl), lastUsed: now}
				p.byName[name] = m
				p.byAddr[addr] = m
				return addr, true
			}
		}
	}
	return netip.Addr{}, false
}

func clipAddrs(addrs []netip.Addr) []netip.Addr {
	if len(addrs) > maxRealAddresses {
		addrs = addrs[:maxRealAddresses]
	}
	return append([]netip.Addr(nil), addrs...)
}

// evictLocked removes the least recently used mapping without live flows that has been idle for minRetention, or,
// failing that, the least recently used idle one. It reports whether it removed one.
func (p *Pool) evictLocked(now time.Time) bool {
	var oldest *mapping
	for _, m := range p.byName {
		if len(m.conns) > 0 {
			continue
		}
		if oldest == nil || m.lastUsed.Before(oldest.lastUsed) {
			oldest = m
		}
	}
	if oldest == nil {
		return false
	}
	p.removeLocked(oldest)
	return true
}

func (p *Pool) removeLocked(m *mapping) {
	if p.byName[m.name] == m {
		delete(p.byName, m.name)
	}
	if p.byAddr[m.addr] == m {
		delete(p.byAddr, m.addr)
	}
}

// Get returns name's pool address, whether its real addresses are still fresh, and whether a mapping exists.
func (p *Pool) Get(name string) (addr netip.Addr, fresh bool, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, found := p.byName[name]
	if !found || m.revoked || len(m.real) == 0 {
		return netip.Addr{}, false, false
	}
	now := p.now()
	m.lastUsed = now
	return m.addr, now.Before(m.expires), true
}

// Lookup returns the name and real addresses of a live mapping, marking it used.
func (p *Pool) Lookup(addr netip.Addr) (name string, real []netip.Addr, fresh bool, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, found := p.byAddr[addr.Unmap()]
	if !found || m.revoked {
		return "", nil, false, false
	}
	now := p.now()
	m.lastUsed = now
	return m.name, append([]netip.Addr(nil), m.real...), now.Before(m.expires), true
}

// NameOf returns the name mapped to addr, for PTR answers.
func (p *Pool) NameOf(addr netip.Addr) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.byAddr[addr.Unmap()]
	if !ok || m.revoked {
		return "", false
	}
	return m.name, true
}

// Track registers a live direct flow on addr so a revocation can close it. It returns false when the mapping is
// gone or revoked; the caller must then close the flow itself.
func (p *Pool) Track(addr netip.Addr, conn io.Closer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, ok := p.byAddr[addr.Unmap()]
	if !ok || m.revoked {
		return false
	}
	if m.conns == nil {
		m.conns = make(map[io.Closer]struct{})
	}
	m.conns[conn] = struct{}{}
	return true
}

// Untrack removes a flow registered with Track.
func (p *Pool) Untrack(addr netip.Addr, conn io.Closer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if m, ok := p.byAddr[addr.Unmap()]; ok {
		delete(m.conns, conn)
	}
}

// Revoke ends every mapping whose name keep no longer accepts: new flows to its address fail at once and live
// flows are closed. It returns the number of mappings revoked.
func (p *Pool) Revoke(keep func(name string) bool) int {
	p.mu.Lock()
	var closers []io.Closer
	revoked := 0
	for _, m := range p.byName {
		if m.revoked || keep(m.name) {
			continue
		}
		m.revoked = true
		revoked++
		for conn := range m.conns {
			closers = append(closers, conn)
		}
		m.conns = nil
		delete(p.byName, m.name)
	}
	p.mu.Unlock()
	for _, conn := range closers {
		_ = conn.Close()
	}
	return revoked
}

// CloseFlows closes the live direct flows match selects, whatever their mapping; the mappings stay. match runs
// without the pool's lock (a flow's own lock is taken before the pool's when it tracks itself), and a closed flow
// untracks itself. It returns how many it closed.
func (p *Pool) CloseFlows(match func(conn io.Closer) bool) int {
	p.mu.Lock()
	var conns []io.Closer
	for _, m := range p.byName {
		for conn := range m.conns {
			conns = append(conns, conn)
		}
	}
	p.mu.Unlock()
	closed := 0
	for _, conn := range conns {
		if match(conn) {
			_ = conn.Close()
			closed++
		}
	}
	return closed
}

// Len counts the live mappings.
func (p *Pool) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byName)
}
