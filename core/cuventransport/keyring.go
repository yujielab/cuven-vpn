package cuventransport

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
)

// MaxHTTPS3RelayKeys is the most relay keys an HTTPS relay (HTTP/3 and TCP
// carriers) accepts.
const MaxHTTPS3RelayKeys = 256

// KeyRing holds the relay keys an HTTPS relay accepts and can be replaced
// while it serves.
type KeyRing struct {
	// mu serializes Replace; readers load table without it.
	mu         sync.Mutex
	table      atomic.Pointer[keyTable]
	generation uint64
}

// keyTable is one immutable set of accepted keys with their carrier routes.
type keyTable struct {
	entries []*keyEntry
	h3      map[string]*keyEntry // ConnectUDPPathForKey to entry.
	h2      map[string]*keyEntry // StreamPathForKey to entry.
	speed   map[string]*keyEntry // SpeedPathForKey to entry.
	pq      map[string]*keyEntry // PQPathForKey to entry.
}

// keyEntry is one accepted key. Replace keeps the entry of a key that stays,
// so its sessions continue, and ends the entry of a removed key: its context
// is cancelled, its sessions are ended and its key bytes are cleared.
type keyEntry struct {
	// id names the entry in takeover leases; it is unique in the process.
	id             uint64
	h3Path, h2Path string
	// ctx ends when the key is removed.
	ctx    context.Context
	cancel context.CancelFunc

	mu sync.Mutex
	// key is nil once the entry is removed.
	key      []byte
	sessions []*keySession // Oldest first.

	// speed is the key's speed test allowance. A kept key keeps it across
	// Replace.
	speed speedQuota
}

// keySession is one carrier session of a key.
type keySession struct {
	// end ends the session and closes its connection. It may be called more
	// than once and from any goroutine.
	end func()
}

// NewKeyRing copies keys (0 to MaxHTTPS3RelayKeys distinct valid keys).
func NewKeyRing(keys [][]byte) (*KeyRing, error) {
	table, _, err := buildKeyTable(nil, keys)
	if err != nil {
		return nil, err
	}
	ring := &KeyRing{}
	ring.table.Store(table)
	return ring, nil
}

// Replace swaps the accepted keys. Sessions of removed keys end at once (their
// connections are closed); sessions of kept keys continue. On error nothing
// changes.
func (k *KeyRing) Replace(keys [][]byte) (added, removed int, err error) {
	k.mu.Lock()
	old := k.current()
	table, added, err := buildKeyTable(old, keys)
	if err != nil {
		k.mu.Unlock()
		return 0, 0, err
	}
	k.table.Store(table)
	k.generation++
	k.mu.Unlock()
	for _, entry := range old.entries {
		if !slices.Contains(table.entries, entry) {
			entry.remove()
			removed++
		}
	}
	return added, removed, nil
}

// Len returns the number of accepted keys.
func (k *KeyRing) Len() int { return len(k.current().entries) }

// current returns the table in use. A zero KeyRing accepts no key.
func (k *KeyRing) current() *keyTable {
	if table := k.table.Load(); table != nil {
		return table
	}
	return &keyTable{}
}

// lookupH3 returns the entry whose CONNECT-UDP path is path, or nil.
func (k *KeyRing) lookupH3(path string) *keyEntry { return k.current().h3[path] }

// lookupH2 returns the entry whose HTTP/2 carrier path is path, or nil.
func (k *KeyRing) lookupH2(path string) *keyEntry { return k.current().h2[path] }

// lookupSpeed returns the entry whose speed test path prefix is prefix, or
// nil.
func (k *KeyRing) lookupSpeed(prefix string) *keyEntry { return k.current().speed[prefix] }

// lookupPQ returns the entry of a post-quantum rotation path (routes_pq.go).
func (k *KeyRing) lookupPQ(path string) *keyEntry { return k.current().pq[path] }

// buildKeyTable builds the table of keys, reusing the entries of old whose key
// is unchanged. It returns the number of new entries. On error it creates
// nothing that outlives the call.
func buildKeyTable(old *keyTable, keys [][]byte) (*keyTable, int, error) {
	if len(keys) > MaxHTTPS3RelayKeys {
		return nil, 0, errors.New("an HTTPS relay accepts at most 256 relay keys")
	}
	table := &keyTable{
		entries: make([]*keyEntry, 0, len(keys)),
		h3:      make(map[string]*keyEntry, len(keys)),
		h2:      make(map[string]*keyEntry, len(keys)),
		speed:   make(map[string]*keyEntry, len(keys)),
		pq:      make(map[string]*keyEntry, len(keys)),
	}
	var created []*keyEntry
	fail := func(err error) (*keyTable, int, error) {
		for _, entry := range created {
			entry.remove()
		}
		return nil, 0, err
	}
	for _, key := range keys {
		if err := validateKey(key); err != nil {
			return fail(err)
		}
		h3, h2, speed := ConnectUDPPathForKey(key), StreamPathForKey(key), SpeedPathForKey(key)
		if _, duplicate := table.h3[h3]; duplicate {
			return fail(errors.New("two relay keys share a CONNECT-UDP path"))
		}
		if _, duplicate := table.h2[h2]; duplicate {
			return fail(errors.New("two relay keys share an HTTP/2 carrier path"))
		}
		if _, duplicate := table.speed[speed]; duplicate {
			return fail(errors.New("two relay keys share a speed test path"))
		}
		var entry *keyEntry
		if old != nil {
			if kept := old.h3[h3]; kept != nil && kept.hasKey(key) {
				entry = kept
			}
		}
		if entry == nil {
			entry = newKeyEntry(key, h3, h2)
			created = append(created, entry)
		}
		table.entries = append(table.entries, entry)
		table.h3[h3], table.h2[h2], table.speed[speed] = entry, entry, entry
		table.pq[PQPathForKey(key)] = entry
	}
	return table, len(created), nil
}

// keyEntryIDs numbers the entries of every ring.
var keyEntryIDs atomic.Uint64

func newKeyEntry(key []byte, h3Path, h2Path string) *keyEntry {
	ctx, cancel := context.WithCancel(context.Background())
	return &keyEntry{
		id: keyEntryIDs.Add(1), h3Path: h3Path, h2Path: h2Path, ctx: ctx, cancel: cancel, key: bytes.Clone(key),
	}
}

func (e *keyEntry) hasKey(key []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.key != nil && bytes.Equal(e.key, key)
}

// copyKey returns a copy of the key, or false once the entry is removed.
func (e *keyEntry) copyKey() ([]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.key == nil {
		return nil, false
	}
	return bytes.Clone(e.key), true
}

// join registers a session of the key. With limit > 0 and more than limit
// sessions, it ends the oldest other session. It returns false once the entry
// is removed. leave unregisters the session and may be called more than once.
func (e *keyEntry) join(limit int, end func()) (leave func(), ok bool) {
	session := &keySession{end: end}
	e.mu.Lock()
	if e.key == nil {
		e.mu.Unlock()
		return nil, false
	}
	e.sessions = append(e.sessions, session)
	var evicted *keySession
	if limit > 0 && len(e.sessions) > limit {
		evicted = e.sessions[0]
		e.sessions = slices.Delete(e.sessions, 0, 1)
	}
	e.mu.Unlock()
	if evicted != nil {
		evicted.end()
	}
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if i := slices.Index(e.sessions, session); i >= 0 {
			e.sessions = slices.Delete(e.sessions, i, i+1)
		}
	}, true
}

// remove cancels the entry, ends its sessions and clears its key.
func (e *keyEntry) remove() {
	e.cancel()
	e.mu.Lock()
	clear(e.key)
	e.key = nil
	sessions := e.sessions
	e.sessions = nil
	e.mu.Unlock()
	for _, session := range sessions {
		session.end()
	}
}
