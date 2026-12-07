package wg

import (
	"crypto/tls"
	"net/netip"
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
// works on which network. Only ExportTickets' bytes leave it (tickets.go). It is safe for concurrent use.
type SessionCaches struct {
	quicTLS tls.ClientSessionCache
	tokens  quic.TokenStore
	utls    utls.ClientSessionCache
	persona personaCaches
	cover   *cover.State
	memory  carrierMemory
	// choices is the per-network carrier memory of mid-session switches (carrier_switch.go, R17).
	choices carrierChoices
}

// NewSessionCaches returns empty caches for one profile.
func NewSessionCaches() *SessionCaches {
	return &SessionCaches{
		quicTLS: newTLSTicketCache(tls.NewLRUClientSessionCache(sessionCacheSize)),
		tokens:  quic.NewLRUTokenStore(sessionCacheSize, sessionCacheSize),
		utls:    newUTLSTicketCache(utls.NewLRUClientSessionCache(sessionCacheSize)),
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
	// presumed is the network a start prior (DESIGN12 U4, core/startprior)
	// presumed TCP on, until presumedUntil; presumedSet makes it once per
	// caches (first network only). A presumption is a distinct kind: it
	// makes the network impaired (TCP first) and holds the return to QUIC,
	// but it is never a verdict, so it is never reported as TCP better and
	// the relapse branch of the throttle controller cannot pin TCP on it.
	presumed      string
	presumedUntil time.Time
	presumedSet   bool
	// impairedAt is when each quicImpaired network was marked, so a session
	// counts only its own findings (NetworkOutcome).
	impairedAt map[string]time.Time
	// freezes are the IP-freeze rule's findings (freezeKey: network and relay
	// address): recent freezes and whether the address is likely blocked.
	freezes map[string]*freezeLog
}

// The IP-freeze rule (owner plan §5 direction 2): a relay IP that passes a connection's first ~16–20 KB and then
// drops everything is frozen. A freeze is a confirmed stall that ends a carrier connection younger than freezeWithin
// after it received between freezeMinBytes and freezeMaxBytes from the relay; only authorized carriers count, so a
// plain UDP block (no handshake) is never one.
const (
	freezeWithin   = 10 * time.Second
	freezeMinBytes = 12 << 10
	freezeMaxBytes = 28 << 10
	// freezeWindow is how long a freeze counts; freezeBlockedAfter freezes in it, or freezes on two carrier kinds,
	// mark the address likely blocked for blockedFor (or until a sustained connection to it clears the mark).
	freezeWindow       = 10 * time.Minute
	freezeBlockedAfter = 3
	blockedFor         = time.Hour
	// sustained is a connection that clears the mark: this old and this much received.
	sustainedAge   = 10 * time.Second
	sustainedBytes = 64 << 10
)

type freezeEvent struct {
	at   time.Time
	kind Carrier
}

type freezeLog struct {
	events       []freezeEvent
	blockedUntil time.Time
}

func freezeKey(network string, addr netip.Addr) string { return network + "|" + addr.String() }

// noteFreeze records a freeze of kind on addr from network at now and reports whether the address is now likely
// blocked.
func (m *carrierMemory) noteFreeze(network string, addr netip.Addr, kind Carrier, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.freezes == nil {
		m.freezes = map[string]*freezeLog{}
	}
	key := freezeKey(network, addr)
	log := m.freezes[key]
	if log == nil {
		log = &freezeLog{}
		m.freezes[key] = log
	}
	keep := log.events[:0]
	kinds := map[Carrier]bool{kind: true}
	for _, e := range log.events {
		if now.Sub(e.at) < freezeWindow {
			keep = append(keep, e)
			kinds[e.kind] = true
		}
	}
	log.events = append(keep, freezeEvent{at: now, kind: kind})
	if len(log.events) >= freezeBlockedAfter || len(kinds) >= 2 {
		log.blockedUntil = now.Add(blockedFor)
	}
	return now.Before(log.blockedUntil)
}

// frozen reports whether addr froze recently on network (a freeze within freezeWindow, or the mark).
func (m *carrierMemory) frozen(network string, addr netip.Addr, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	log := m.freezes[freezeKey(network, addr)]
	if log == nil {
		return false
	}
	if now.Before(log.blockedUntil) {
		return true
	}
	for _, e := range log.events {
		if now.Sub(e.at) < freezeWindow {
			return true
		}
	}
	return false
}

// blocked reports whether addr is marked likely blocked on network.
func (m *carrierMemory) blocked(network string, addr netip.Addr, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	log := m.freezes[freezeKey(network, addr)]
	return log != nil && now.Before(log.blockedUntil)
}

// clearFreezes forgets addr's freezes and mark on network: a sustained connection to it worked.
func (m *carrierMemory) clearFreezes(network string, addr netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.freezes, freezeKey(network, addr))
}

// maxPresumption bounds a start presumption (DESIGN12 U4: 2 minutes).
const maxPresumption = 2 * time.Minute

// PresumeTCP makes network start on TCP and stay there for d (at most two
// minutes) unless evidence says otherwise: a start prior's guess. It acts
// only once per caches, for the first network asked, and returns whether
// it did. Carrier selection honours it only in 自动 (both carriers allowed).
func (c *SessionCaches) PresumeTCP(network string, d time.Duration) bool {
	m := &c.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.presumedSet || d <= 0 {
		return false
	}
	m.presumedSet = true
	m.presumed, m.presumedUntil = network, time.Now().Add(min(d, maxPresumption))
	return true
}

// presumedOn reports whether a start presumption holds network at now;
// m.mu is held.
func (m *carrierMemory) presumedOn(network string, now time.Time) bool {
	return m.presumedSet && network == m.presumed && now.Before(m.presumedUntil)
}

// NetworkOutcome is what the caches learned about network since since, for
// the start prior's counts: "quicFailed" when QUIC failed there while TCP
// worked, else the latest TCP A/B verdict ("tcpBetter" or "tcpNoBetter"),
// else "". Findings from before since (an earlier session of the same
// profile, which shares these caches) are not reported again. A presumption
// is not an outcome.
func (c *SessionCaches) NetworkOutcome(network string, since time.Time) string {
	m := &c.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.quicImpaired[network] && !m.impairedAt[network].Before(since) {
		return "quicFailed"
	}
	if v := m.verdicts[network]; v != nil && !v.recordedAt.Before(since) {
		switch v.kind {
		case verdictTCPBetter:
			return "tcpBetter"
		case verdictTCPNoBetter:
			return "tcpNoBetter"
		}
	}
	return ""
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
	// recordedAt is when the latest verdict was recorded.
	recordedAt time.Time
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
	now := time.Now()
	if m.quicImpaired[network] || m.presumedOn(network, now) {
		return true
	}
	// A TCP better verdict marks the network impaired until it expires.
	v := m.verdicts[network]
	return v != nil && v.kind == verdictTCPBetter && now.Before(v.until)
}

func (m *carrierMemory) setImpaired(network string, impaired bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if impaired {
		if m.quicImpaired == nil {
			m.quicImpaired = map[string]bool{}
		}
		if m.impairedAt == nil {
			m.impairedAt = map[string]time.Time{}
		}
		m.quicImpaired[network] = true
		m.impairedAt[network] = time.Now()
	} else {
		delete(m.quicImpaired, network)
		delete(m.impairedAt, network)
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
	v.until, v.recordedAt = now.Add(life), now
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

// tcpBetterUntil returns when the return to QUIC on network may come: the
// expiry of its TCP better verdict or of a start presumption on it,
// whichever is later, or the zero time without either. The supervisor's
// upgrade timer is its only reader; verdict logic reads the verdicts.
func (m *carrierMemory) tcpBetterUntil(network string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	var until time.Time
	if v := m.verdicts[network]; v != nil && v.kind == verdictTCPBetter {
		until = v.until
	}
	if m.presumedSet && network == m.presumed && m.presumedUntil.After(until) {
		until = m.presumedUntil
	}
	return until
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
