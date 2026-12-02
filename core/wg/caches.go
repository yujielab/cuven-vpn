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
	// maxNetworkVerdicts bounds the networks the throttle controller
	// remembers; the one untouched longest is forgotten first.
	maxNetworkVerdicts = 32
)

// SessionCaches keeps one profile's resumption state, carrier memory and
// cover state for the life of the process, so reconnects and engine
// restarts resume TLS, reuse QUIC address tokens and remember which carrier
// works on which network. Nothing is persisted. It is safe for concurrent use.
type SessionCaches struct {
	quicTLS tls.ClientSessionCache
	tokens  quic.TokenStore
	utls    utls.ClientSessionCache
	persona personaCaches
	cover   *cover.State
	memory  carrierMemory
}

// NewSessionCaches returns empty caches for one profile.
func NewSessionCaches() *SessionCaches {
	return &SessionCaches{
		quicTLS: tls.NewLRUClientSessionCache(sessionCacheSize),
		tokens:  quic.NewLRUTokenStore(sessionCacheSize, sessionCacheSize),
		utls:    utls.NewLRUClientSessionCache(sessionCacheSize),
		persona: newPersonaCaches(),
		cover:   cover.NewState(),
		memory:  carrierMemory{quicImpaired: map[string]bool{}, verdicts: map[string]*networkVerdict{}},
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
	// verdicts are the throttle controller's findings per network
	// (netpath.Hint.Key).
	verdicts map[string]*networkVerdict
}

// verdictKind is what a TCP A/B of the throttle controller found.
type verdictKind uint8

const (
	verdictNone verdictKind = iota
	// verdictTCPBetter: TCP carried at least trialGain times QUIC's rate,
	// or QUIC relapsed after an upgrade that followed such a verdict.
	verdictTCPBetter
	// verdictTCPNoBetter: it did not.
	verdictTCPNoBetter
)

// networkVerdict is the throttle controller's memory of one network.
type networkVerdict struct {
	kind verdictKind
	// count is the number of consecutive verdicts of kind; it outlives
	// their expiry and is cleared by a verdict of the other kind or by a
	// healthy QUIC period (Chromium's broken-alternative-service count).
	count int
	// until is when the latest verdict expires.
	until time.Time
	// trialAt is when the latest TCP A/B started there.
	trialAt time.Time
	// touched orders the entries for eviction.
	touched time.Time
}

// verdictLifetime is base·2^(count−1), at most limit.
func verdictLifetime(count int, base, limit time.Duration) time.Duration {
	life := base
	for i := 1; i < count && life < limit; i++ {
		life *= 2
	}
	return min(life, limit)
}

func (m *carrierMemory) impaired(network string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.quicImpaired[network] {
		return true
	}
	// A TCP better verdict marks the network impaired until it expires.
	v := m.verdicts[network]
	return v != nil && v.kind == verdictTCPBetter && time.Now().Before(v.until)
}

func (m *carrierMemory) setImpaired(network string, impaired bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if impaired {
		if m.quicImpaired == nil {
			m.quicImpaired = map[string]bool{}
		}
		m.quicImpaired[network] = true
	} else {
		delete(m.quicImpaired, network)
	}
}

// verdict returns the entry for network, creating it; m.mu is held.
func (m *carrierMemory) verdict(network string, now time.Time) *networkVerdict {
	if m.verdicts == nil {
		m.verdicts = map[string]*networkVerdict{}
	}
	v := m.verdicts[network]
	if v == nil {
		if len(m.verdicts) >= maxNetworkVerdicts {
			var oldest string
			for key, entry := range m.verdicts {
				if oldest == "" || entry.touched.Before(m.verdicts[oldest].touched) {
					oldest = key
				}
			}
			delete(m.verdicts, oldest)
		}
		v = &networkVerdict{}
		m.verdicts[network] = v
	}
	v.touched = now
	return v
}

// recordVerdict records a verdict of kind on network and returns its
// lifetime: base·2^(n−1) for the n-th consecutive verdict of that kind, at
// most limit.
func (m *carrierMemory) recordVerdict(network string, kind verdictKind, now time.Time, base, limit time.Duration) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	v := m.verdict(network, now)
	if v.kind == kind {
		v.count++
	} else {
		v.kind, v.count = kind, 1
	}
	life := verdictLifetime(v.count, base, limit)
	v.until = now.Add(life)
	return life
}

// activeVerdict returns the verdict on network that is in force at now.
func (m *carrierMemory) activeVerdict(network string, now time.Time) verdictKind {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.verdicts[network]; v != nil && now.Before(v.until) {
		return v.kind
	}
	return verdictNone
}

// lastVerdict returns the latest verdict on network, expired or not, and
// how many of that kind came in a row.
func (m *carrierMemory) lastVerdict(network string) (verdictKind, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.verdicts[network]; v != nil {
		return v.kind, v.count
	}
	return verdictNone, 0
}

// tcpBetterUntil returns when the TCP better verdict on network expires, or
// the zero time without one.
func (m *carrierMemory) tcpBetterUntil(network string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.verdicts[network]; v != nil && v.kind == verdictTCPBetter {
		return v.until
	}
	return time.Time{}
}

// startTrial reports whether a TCP A/B may start on network at now, at most
// one per every, and if so records that it starts.
func (m *carrierMemory) startTrial(network string, now time.Time, every time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.verdicts[network]; v != nil && !v.trialAt.IsZero() && now.Sub(v.trialAt) < every {
		return false
	}
	m.verdict(network, now).trialAt = now
	return true
}

// clearVerdicts forgets the verdicts on network after a healthy QUIC period;
// the time of the latest A/B stays, so the A/B limit still holds.
func (m *carrierMemory) clearVerdicts(network string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v := m.verdicts[network]; v != nil {
		v.kind, v.count, v.until = verdictNone, 0, time.Time{}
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
