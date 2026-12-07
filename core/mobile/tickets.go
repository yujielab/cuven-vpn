package mobile

import (
	"bytes"
	"sync"
)

// Session tickets across extension restarts (DECISIONS.md #7; wg/tickets.go): the extension reads
// SessionTickets() into a keychain item (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, never synchronized) and
// hands it back with SetSessionTickets before the next Cuven Solomon start. The bytes begin with the profile's
// cache key (a SHA-256 digest of its endpoint, server name, pin and transport key digest), so an export is
// imported only into the profile it came from: a changed relay or key imports nothing. Never in 高安全模式: no
// export, no import. 快速恢复连接's early data keeps the REL-1b rules; nothing else changes.

// sessionTickets is the import waiting for the next Cuven Solomon start and the caches that start used.
type sessionTickets struct {
	mu      sync.Mutex
	pending []byte
	caches  *profileCaches
}

// SetSessionTickets keeps data (a SessionTickets export) for the next Cuven Solomon start of this engine; empty
// data clears it.
func (e *Engine) SetSessionTickets(data []byte) {
	quiet()
	e.tickets.mu.Lock()
	defer e.tickets.mu.Unlock()
	e.tickets.pending = append([]byte(nil), data...)
}

// SessionTickets returns the resumption state of the profile this engine last started outside 高安全模式, to keep
// across restarts: nil when there is none. The bytes are secret.
func (e *Engine) SessionTickets() []byte {
	quiet()
	e.tickets.mu.Lock()
	caches := e.tickets.caches
	e.tickets.mu.Unlock()
	if caches == nil {
		return nil
	}
	export := caches.wg.ExportTickets()
	if export == nil {
		return nil
	}
	return append(append([]byte(nil), caches.key[:]...), export...)
}

// useTicketCaches records the caches of a Cuven Solomon start and imports the pending export into them when it
// is theirs. The pending export is used once either way.
func (e *Engine) useTicketCaches(caches *profileCaches, highSecurity bool) {
	e.tickets.mu.Lock()
	defer e.tickets.mu.Unlock()
	pending := e.tickets.pending
	e.tickets.pending = nil
	if highSecurity {
		e.tickets.caches = nil
		return
	}
	e.tickets.caches = caches
	if len(pending) > len(caches.key) && bytes.Equal(pending[:len(caches.key)], caches.key[:]) {
		_ = caches.wg.ImportTickets(pending[len(caches.key):])
	}
}
