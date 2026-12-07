package wg

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Session tickets across extension restarts (DECISIONS.md #7): a profile's TLS resumption state for the HTTPS/3
// carrier (crypto/tls via quic-go, including quic-go's 0-RTT transport parameters) and the TCP carrier (uTLS), and
// which relays' HTTP/3 SETTINGS allow 快速恢复连接, exported as bytes the app keeps in the keychain and imported
// into a fresh process, so its first connect can resume (and, with 快速恢复连接 on, use 0-RTT under the unchanged
// REL-1b rules). The per-network RTTs are never exported: an imported relay has no liveness sample, so the race's
// head start applies (https3_early.go). The QUIC persona's caches are not exported (a TLS driver never resumes with
// 0-RTT). Tickets the relay no longer accepts, or past their lifetime, are refused by TLS as usual.

const (
	ticketFormat = 1
	// MaxTicketExport bounds an export, and the input an import reads.
	MaxTicketExport = 16 << 10
	ticketKindQUIC  = 1
	ticketKindTCP   = 2
	ticketKindEarly = 3
)

// tlsTicketCache is a crypto/tls session cache that remembers its latest sessions so they can be exported.
type tlsTicketCache struct {
	tls.ClientSessionCache
	latest ticketOrder[*tls.ClientSessionState]
}

func newTLSTicketCache(inner tls.ClientSessionCache) *tlsTicketCache {
	return &tlsTicketCache{ClientSessionCache: inner}
}

func (c *tlsTicketCache) Put(key string, cs *tls.ClientSessionState) {
	c.ClientSessionCache.Put(key, cs)
	c.latest.put(key, cs)
}

// utlsTicketCache is the same for uTLS.
type utlsTicketCache struct {
	utls.ClientSessionCache
	latest ticketOrder[*utls.ClientSessionState]
}

func newUTLSTicketCache(inner utls.ClientSessionCache) *utlsTicketCache {
	return &utlsTicketCache{ClientSessionCache: inner}
}

func (c *utlsTicketCache) Put(key string, cs *utls.ClientSessionState) {
	c.ClientSessionCache.Put(key, cs)
	c.latest.put(key, cs)
}

// ticketOrder keeps the latest session per key, most recent first, at most sessionCacheSize.
type ticketOrder[S comparable] struct {
	mu      sync.Mutex
	keys    []string
	session map[string]S
}

func (o *ticketOrder[S]) put(key string, s S) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.session == nil {
		o.session = map[string]S{}
	}
	for i, k := range o.keys {
		if k == key {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
	var zero S
	if s == zero {
		delete(o.session, key)
		return
	}
	o.keys = append([]string{key}, o.keys...)
	o.session[key] = s
	if len(o.keys) > sessionCacheSize {
		delete(o.session, o.keys[sessionCacheSize])
		o.keys = o.keys[:sessionCacheSize]
	}
}

func (o *ticketOrder[S]) snapshot() (keys []string, sessions []S) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, k := range o.keys {
		keys = append(keys, k)
		sessions = append(sessions, o.session[k])
	}
	return keys, sessions
}

// ExportTickets returns the caches' TLS sessions and 快速恢复连接 relays, newest first, within MaxTicketExport:
// nil when there is nothing to keep. The bytes are secret (resumption secrets).
func (c *SessionCaches) ExportTickets() []byte {
	out := []byte{ticketFormat}
	entries := 0
	add := func(kind byte, key string, ticket, state []byte) {
		size := 1 + 2 + len(key) + 2 + len(ticket) + 2 + len(state)
		if entries == 255 || len(key) > 0xffff || len(ticket) > 0xffff || len(state) > 0xffff ||
			len(out)+size > MaxTicketExport {
			return
		}
		out = append(out, kind)
		for _, field := range [][]byte{[]byte(key), ticket, state} {
			out = binary.BigEndian.AppendUint16(out, uint16(len(field)))
			out = append(out, field...)
		}
		entries++
	}
	if q, ok := c.quicTLS.(*tlsTicketCache); ok {
		keys, sessions := q.latest.snapshot()
		for i, cs := range sessions {
			if ticket, state, err := cs.ResumptionState(); err == nil && state != nil {
				if bytes, err := state.Bytes(); err == nil {
					add(ticketKindQUIC, keys[i], ticket, bytes)
				}
			}
		}
	}
	if u, ok := c.utls.(*utlsTicketCache); ok {
		keys, sessions := u.latest.snapshot()
		for i, cs := range sessions {
			if ticket, state, err := cs.ResumptionState(); err == nil && state != nil {
				if bytes, err := state.Bytes(); err == nil {
					add(ticketKindTCP, keys[i], ticket, bytes)
				}
			}
		}
	}
	for _, key := range c.persona.early.relays() {
		add(ticketKindEarly, key, nil, nil)
	}
	if entries == 0 {
		return nil
	}
	return out
}

var errTicketFormat = errors.New("wg: session ticket export: malformed")

// ImportTickets restores an export into caches that hold nothing for its keys yet, so a fresher session is never
// replaced. Malformed input imports nothing; a session TLS cannot parse is skipped.
func (c *SessionCaches) ImportTickets(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > MaxTicketExport || data[0] != ticketFormat {
		return errTicketFormat
	}
	type entry struct {
		kind               byte
		key, ticket, state []byte
	}
	var entries []entry
	rest := data[1:]
	field := func() ([]byte, bool) {
		if len(rest) < 2 {
			return nil, false
		}
		n := int(binary.BigEndian.Uint16(rest))
		if len(rest) < 2+n {
			return nil, false
		}
		f := rest[2 : 2+n]
		rest = rest[2+n:]
		return f, true
	}
	for len(rest) > 0 {
		kind := rest[0]
		rest = rest[1:]
		key, ok1 := field()
		ticket, ok2 := field()
		state, ok3 := field()
		if !ok1 || !ok2 || !ok3 || kind < ticketKindQUIC || kind > ticketKindEarly {
			return errTicketFormat
		}
		entries = append(entries, entry{kind, key, ticket, state})
	}
	// Oldest first, so the newest ends most recent in each cache.
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		key := string(e.key)
		switch e.kind {
		case ticketKindQUIC:
			if _, held := c.quicTLS.Get(key); held {
				continue
			}
			if state, err := tls.ParseSessionState(e.state); err == nil {
				if cs, err := tls.NewResumptionState(e.ticket, state); err == nil {
					c.quicTLS.Put(key, cs)
				}
			}
		case ticketKindTCP:
			if _, held := c.utls.Get(key); held {
				continue
			}
			if state, err := utls.ParseSessionState(e.state); err == nil {
				if cs, err := utls.NewResumptionState(e.ticket, state); err == nil {
					c.utls.Put(key, cs)
				}
			}
		case ticketKindEarly:
			c.persona.early.restore(key)
		}
	}
	return nil
}

// relays returns the relays whose SETTINGS allow 快速恢复连接.
func (m *earlyMemory) relays() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	keys := make([]string, 0, len(m.relay))
	for k := range m.relay {
		keys = append(keys, k)
	}
	return keys
}

// restore remembers an exported relay without any RTT sample, unless it is already known or the memory is full.
func (m *earlyMemory) restore(key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.relay[key]; ok || len(m.relay) >= maxRememberedRelays {
		return
	}
	m.relay[key] = earlyRelay{srtt: map[string]time.Duration{}}
}
