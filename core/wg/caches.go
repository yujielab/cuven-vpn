package wg

import (
	"crypto/tls"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/cover"
)

const (
	// sessionCacheSize bounds the TLS sessions and QUIC tokens kept per
	// profile.
	sessionCacheSize = 4
	// tcpUnsupportedFor is how long a relay that rejected the TCP carrier is
	// not asked again, unless it says otherwise first.
	tcpUnsupportedFor = time.Hour
)

// SessionCaches keeps one profile's resumption state, carrier memory and
// cover state for the life of the process, so reconnects and engine
// restarts resume TLS, reuse QUIC address tokens and remember which carrier
// works on which network. Nothing is persisted. It is safe for concurrent use.
type SessionCaches struct {
	quicTLS tls.ClientSessionCache
	tokens  quic.TokenStore
	utls    utls.ClientSessionCache
	cover   *cover.State
	memory  carrierMemory
}

// NewSessionCaches returns empty caches for one profile.
func NewSessionCaches() *SessionCaches {
	return &SessionCaches{
		quicTLS: tls.NewLRUClientSessionCache(sessionCacheSize),
		tokens:  quic.NewLRUTokenStore(sessionCacheSize, sessionCacheSize),
		utls:    utls.NewLRUClientSessionCache(sessionCacheSize),
		cover:   cover.NewState(),
		memory:  carrierMemory{quicImpaired: map[string]bool{}},
	}
}

// carrierMemory is what carrier selection learned about the relay and the
// networks it was reached from.
type carrierMemory struct {
	mu sync.Mutex
	// quicImpaired lists networks (netpath.Hint.Key) where QUIC failed while
	// TCP worked; TCP goes first there.
	quicImpaired map[string]bool
	// tcpUnsupportedUntil is when the relay may be asked for the TCP
	// carrier again.
	tcpUnsupportedUntil time.Time
	// quicStalls are recent QUIC stalls that needed a reconnect.
	quicStalls []time.Time
}

func (m *carrierMemory) impaired(network string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quicImpaired[network]
}

func (m *carrierMemory) setImpaired(network string, impaired bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if impaired {
		m.quicImpaired[network] = true
	} else {
		delete(m.quicImpaired, network)
	}
}

func (m *carrierMemory) tcpUnsupported(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return now.Before(m.tcpUnsupportedUntil)
}

func (m *carrierMemory) setTCPUnsupported(now time.Time, unsupported bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if unsupported {
		m.tcpUnsupportedUntil = now.Add(tcpUnsupportedFor)
	} else {
		m.tcpUnsupportedUntil = time.Time{}
	}
}

// quicStalled records a QUIC stall that needed a reconnect and reports
// whether it is the second within five minutes.
func (m *carrierMemory) quicStalled(now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	recent := m.quicStalls[:0]
	for _, at := range m.quicStalls {
		if now.Sub(at) < 5*time.Minute {
			recent = append(recent, at)
		}
	}
	m.quicStalls = append(recent, now)
	return len(m.quicStalls) >= 2
}
