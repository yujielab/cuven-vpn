package mobile

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

const (
	maxInterfaceName = 32
	// knownPathFlags are the flags NetworkChanged accepts.
	knownPathFlags = netpath.FlagExpensive | netpath.FlagConstrained | netpath.FlagIPv4 | netpath.FlagIPv6
	// profileCacheSize bounds the profiles whose session caches the process
	// keeps.
	profileCacheSize = 4
	// networkSaltSize and networkDigestLength shape the digest that
	// SetNetworkIdentity keeps: SHA-256 with a salt of 32 random bytes,
	// truncated to 16 hexadecimal digits.
	networkSaltSize     = 32
	networkDigestLength = 16
)

// lastHint is the latest path NetworkChanged reported, for every engine of
// the process: the next Start or StartWireGuard binds its first sockets to
// it, even when it was reported to an engine that is not running.
var lastHint atomic.Pointer[netpath.Hint]

// currentHint returns the latest reported path, or the zero Hint (unknown).
func currentHint() netpath.Hint {
	if hint := lastHint.Load(); hint != nil {
		return *hint
	}
	return netpath.Hint{}
}

var (
	// networkSalt is made on first use and kept for the life of the
	// process: one network has one digest within a process, and digests
	// cannot be compared across processes or devices.
	networkSalt = sync.OnceValue(func() []byte {
		salt := make([]byte, networkSaltSize)
		// crypto/rand.Read never returns an error; it crashes the
		// program instead.
		_, _ = rand.Read(salt)
		return salt
	})
	// networkIdentity is the digest of the latest identity
	// SetNetworkIdentity received, or nil when there is none.
	networkIdentity atomic.Pointer[string]
)

// SetNetworkIdentity identifies the network the device uses now, so carrier memory can tell two networks on one
// interface apart (home and office Wi-Fi, both en0). The extension passes the default gateway's address, or ""
// when the path has none; an empty identity clears it. Only a digest is kept: the first 16 hexadecimal digits of
// SHA-256(salt ‖ identity), where the salt is 32 random bytes made once per process. The identity itself is never
// stored, logged or returned. NetworkChanged and Bypass.NetworkChanged copy the digest into the path they record,
// so the caller sets the identity first. Setting it reaches no engine: it takes effect with the next path the caller
// reports, so a change of identity alone never moves a carrier. The extension leaves it unchanged while no path is
// usable, so a short outage on one network keeps that network's key.
func SetNetworkIdentity(identity string) {
	quiet()
	if identity == "" {
		networkIdentity.Store(nil)
		return
	}
	digest := networkDigest(identity)
	networkIdentity.Store(&digest)
}

// networkDigest is the salted, truncated digest SetNetworkIdentity keeps.
func networkDigest(identity string) string {
	h := sha256.New()
	h.Write(networkSalt())
	h.Write([]byte(identity))
	return hex.EncodeToString(h.Sum(nil))[:networkDigestLength]
}

// currentNetwork returns the digest of the latest network identity, or "".
func currentNetwork() string {
	if digest := networkIdentity.Load(); digest != nil {
		return *digest
	}
	return ""
}

// recordHint builds the path NetworkChanged's arguments describe, with the
// latest network identity, and makes it the path the next start binds to.
func recordHint(available bool, name string, index, kind, flags int64) netpath.Hint {
	hint := parseHint(available, name, index, kind, flags)
	hint.Network = currentNetwork()
	lastHint.Store(&hint)
	if available {
		pathCost.Store(hint.Flags & costFlags)
	}
	return hint
}

// pathAware is implemented by transports that follow network changes in
// place: *wg.Tunnel and *hy2.Session.
type pathAware interface {
	NetworkChanged(netpath.Hint) bool
}

// connectionChecker is implemented by transports that can verify their
// connection on request: *wg.Tunnel. HY2 sessions are judged by IdleSeconds.
type connectionChecker interface {
	CheckConnection() bool
}

// NetworkChanged reports the physical path NWPathMonitor delivered: available is false
// while iOS reports no usable path; interfaceName and interfaceIndex identify the
// interface new carrier sockets bind to ("" and 0 when unknown); interfaceType is 0 other,
// 1 Wi-Fi, 2 cellular, 3 wired; flags is a bit set: 1 expensive, 2 constrained (Low Data
// Mode), 4 IPv4 supported, 8 IPv6 supported; unknown bits are ignored. It never blocks.
// The engine remembers the latest path even when it is not running, and the next Start or
// StartWireGuard binds its first sockets to it. It returns true when a running engine
// handles the change in place (QUIC migration, an HY2 socket swap, a carrier reconnect in
// the core, a pause while no path is available, or only a cost or network identity
// change). It returns false when the engine is not running, has failed, or cannot reach
// its server's address family on the new path; the caller then restarts the engine as
// before. The path carries the identity SetNetworkIdentity set last.
func (e *Engine) NetworkChanged(available bool, interfaceName string, interfaceIndex, interfaceType, flags int64) bool {
	quiet()
	hint := recordHint(available, interfaceName, interfaceIndex, interfaceType, flags)
	// The shaper's cost switches take the latest report under e.mu, so a
	// start finishing at the same time cannot leave an older one in place.
	e.mu.Lock()
	if e.live != nil && e.live.shaper != nil {
		applyShaperCost(e.live.shaper)
	}
	e.mu.Unlock()
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if transport, ok := live.transport.(pathAware); ok {
		return transport.NetworkChanged(hint)
	}
	if stack, ok := live.tunnel.(pathAware); ok {
		return stack.NetworkChanged(hint)
	}
	return false
}

// pathRisky is implemented by transports that can pre-dial on an OS path-risk hint: *wg.Tunnel (DESIGN19 REL-2).
type pathRisky interface {
	PathAtRisk() bool
}

// PathAtRisk tells a running Cuven Solomon engine that NWPathMonitor sees its path degrading while the interface in
// use is unchanged (the path turned requires-connection, or the set of available interfaces changed, as when Wi-Fi
// Assist brings up cellular). The core pre-dials a replacement carrier and keeps it ready for the stall or path
// change that may follow; it never swaps on the hint alone. It never blocks and returns false when no running engine
// takes the hint (Hysteria 2 ignores it).
func (e *Engine) PathAtRisk() bool {
	quiet()
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if t, ok := live.transport.(pathRisky); ok {
		return t.PathAtRisk()
	}
	if t, ok := live.tunnel.(pathRisky); ok {
		return t.PathAtRisk()
	}
	return false
}

// parseHint validates NetworkChanged's arguments: names over 32 bytes and
// indexes outside [0, 1<<31) count as unknown, types outside 0..3 as other.
func parseHint(available bool, name string, index, kind, flags int64) netpath.Hint {
	hint := netpath.Hint{Available: available, Flags: flags & knownPathFlags}
	if len(name) <= maxInterfaceName {
		hint.Name = name
	}
	if index >= 0 && index < 1<<31 {
		hint.Index = int(index)
	}
	if kind >= 0 && kind <= int64(netpath.InterfaceWired) {
		hint.Type = netpath.InterfaceType(kind)
	}
	return hint
}

// CheckConnection asks a running engine to verify its connection now, for example after
// the device woke. It never blocks. It returns true when the engine sends a probe and
// recovers by itself if the probe is not answered (Cuven WG), and false when the caller
// should judge liveness from IdleSeconds (HY2, or not running).
func (e *Engine) CheckConnection() bool {
	quiet()
	live := e.current()
	if live == nil || !live.running() {
		return false
	}
	if transport, ok := live.transport.(connectionChecker); ok {
		return transport.CheckConnection()
	}
	if stack, ok := live.tunnel.(connectionChecker); ok {
		return stack.CheckConnection()
	}
	return false
}

// running reports whether the session's connection is still usable.
func (s *session) running() bool {
	if s.ctx.Err() != nil {
		return false
	}
	select {
	case <-s.closed:
		return false
	default:
		return true
	}
}

// profileCaches are one profile's resumption state, kept for the life of
// the process so a restarted engine resumes TLS and remembers which carrier
// works. Nothing is persisted.
type profileCaches struct {
	key    [sha256.Size]byte // cachesFor's key; session tickets are bound to it (tickets.go)
	wg     *wg.SessionCaches
	tls    tls.ClientSessionCache
	tokens quic.TokenStore
}

type profileEntry struct {
	key    [sha256.Size]byte
	caches *profileCaches
}

var (
	profilesMu sync.Mutex
	profiles   []profileEntry // most recently used first
)

// cachesFor returns the caches of the profile identified by label and
// fields, creating them and evicting the least recently used profile beyond
// profileCacheSize. The key is a SHA-256 digest; secrets enter it only as
// their own SHA-256 digest.
func cachesFor(label string, fields ...[]byte) *profileCaches {
	digest := sha256.New()
	for _, field := range append([][]byte{[]byte(label)}, fields...) {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		digest.Write(length[:])
		digest.Write(field)
	}
	var key [sha256.Size]byte
	digest.Sum(key[:0])

	profilesMu.Lock()
	defer profilesMu.Unlock()
	for i, entry := range profiles {
		if entry.key == key {
			copy(profiles[1:i+1], profiles[:i])
			profiles[0] = entry
			return entry.caches
		}
	}
	caches := &profileCaches{
		key:    key,
		wg:     wg.NewSessionCaches(),
		tls:    tls.NewLRUClientSessionCache(profileCacheSize),
		tokens: quic.NewLRUTokenStore(profileCacheSize, profileCacheSize),
	}
	profiles = append([]profileEntry{{key: key, caches: caches}}, profiles...)
	if len(profiles) > profileCacheSize {
		profiles = profiles[:profileCacheSize]
	}
	return caches
}

// secretDigest is the SHA-256 digest of a secret, for cache keys.
func secretDigest(secret string) []byte {
	digest := sha256.Sum256([]byte(secret))
	return digest[:]
}
