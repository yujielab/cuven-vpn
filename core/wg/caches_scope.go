package wg

import (
	"crypto/tls"
	"net/netip"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls"
)

// Resumption state per address (security review H2): every TLS session, QUIC address token and 快速恢复连接
// memory is filed under the relay address it came from, so a ticket, a PSK identity or a NEW_TOKEN issued at one
// address is never offered at another. Without this, the first packet to an alternate relay address (备用服务器地址,
// alternates.go) carried the primary's ticket and token, and anyone who had logged them at the primary found the
// alternate from that one packet. The same holds between the addresses a relay host name resolves to: each starts
// with a full handshake the first time. The cost is one full handshake per address, once.

// endpointScope is the suffix that files a cache entry under endpoint.
func endpointScope(endpoint netip.AddrPort) string { return "\x00@" + endpoint.String() }

// endpointCaches are a profile's caches as one relay address sees them.
type endpointCaches struct {
	quicTLS tls.ClientSessionCache
	tokens  quic.TokenStore
	utls    utls.ClientSessionCache
	persona personaCaches
	// scope is endpointScope(endpoint), for the 快速恢复连接 memory's key (earlyKey).
	scope string
}

// forEndpoint returns c's caches scoped to endpoint. A nil cache stays nil.
func (c *SessionCaches) forEndpoint(endpoint netip.AddrPort) endpointCaches {
	scope := endpointScope(endpoint)
	return endpointCaches{
		quicTLS: scopeTLSCache(c.quicTLS, scope),
		tokens:  scopeTokenStore(c.tokens, scope),
		utls:    scopeUTLSCache(c.utls, scope),
		persona: personaCaches{
			utls:   scopeUTLSCache(c.persona.utls, scope),
			stageB: chrometls.ScopeStageBCache(c.persona.stageB, scope),
			early:  c.persona.early,
		},
		scope: scope,
	}
}

type scopedTLSCache struct {
	inner tls.ClientSessionCache
	scope string
}

func (s scopedTLSCache) Get(key string) (*tls.ClientSessionState, bool) {
	return s.inner.Get(key + s.scope)
}
func (s scopedTLSCache) Put(key string, cs *tls.ClientSessionState) { s.inner.Put(key+s.scope, cs) }

func scopeTLSCache(c tls.ClientSessionCache, scope string) tls.ClientSessionCache {
	if c == nil {
		return nil
	}
	return scopedTLSCache{inner: c, scope: scope}
}

type scopedUTLSCache struct {
	inner utls.ClientSessionCache
	scope string
}

func (s scopedUTLSCache) Get(key string) (*utls.ClientSessionState, bool) {
	return s.inner.Get(key + s.scope)
}
func (s scopedUTLSCache) Put(key string, cs *utls.ClientSessionState) { s.inner.Put(key+s.scope, cs) }

func scopeUTLSCache(c utls.ClientSessionCache, scope string) utls.ClientSessionCache {
	if c == nil {
		return nil
	}
	return scopedUTLSCache{inner: c, scope: scope}
}

type scopedTokenStore struct {
	inner quic.TokenStore
	scope string
}

func (s scopedTokenStore) Pop(key string) *quic.ClientToken    { return s.inner.Pop(key + s.scope) }
func (s scopedTokenStore) Put(key string, t *quic.ClientToken) { s.inner.Put(key+s.scope, t) }

func scopeTokenStore(c quic.TokenStore, scope string) quic.TokenStore {
	if c == nil {
		return nil
	}
	return scopedTokenStore{inner: c, scope: scope}
}
