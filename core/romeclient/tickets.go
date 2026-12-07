package romeclient

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// W1: the TicketStore (ROME-CLIENT §4). A profile's resumption state lives in memory: at most the two newest Rome
// tickets, the TLS session state the carriers resume with (crypto/tls via quic-go, with quic-go's 0-RTT transport
// parameters in the state), and the server's ROME_SETTINGS and HTTP/3 SETTINGS for 0-RTT. Export gives the app bytes
// for a keychain item of their own, bound to a digest of the link; Import restores them into a fresh store. The bytes
// are secret (ticket secrets and TLS resumption secrets). 高安全 keeps no store at all (the session's Tickets is nil).

const (
	ticketStoreFormat = 1
	// MaxTicketStoreExport bounds an export, and the input Import reads.
	MaxTicketStoreExport = 16 << 10
	maxRomeTickets       = 2
	maxTLSSessions       = 4 // per store: the entrance addresses' latest sessions
	// maxRememberedSettings bounds each remembered SETTINGS map (lowest IDs kept), so the server cannot crowd the
	// tickets out of the export: header and tag (45+16), settings (3+64·16), H3 settings (3+1+64·16) and two tickets
	// (2·(3+32+8+512)) take at most 3226 bytes, and TLS sessions fill the rest of MaxTicketStoreExport.
	maxRememberedSettings = 64

	recordTicket     = 1 // secret 32 | expires (Unix s) u64 | ticket
	recordSettings   = 2 // (id u64, value u64)*
	recordH3Settings = 3 // flags u8 (1 datagrams, 2 extended CONNECT) | (id u64, value u64)*
	recordTLS        = 4 // key u16-len | ticket u16-len | state u16-len

	linkDigestLabel = "cuven/rome/tickets/v1"
	// exportKeyLabel derives the export's sealing key from the link's seed: the exported tickets and TLS sessions
	// log in without the Ed25519 key (type 2), so the bytes must be useless without the link (R1).
	exportKeyLabel = "cuven/rome/tickets/v1 export"
	// exportHeader is format | link digest | nonce; the records follow sealed (AES-256-GCM, header as AAD).
	exportHeader  = 1 + 32 + 12
	exportMinimum = exportHeader + 16
)

var (
	errTicketStoreFormat = errors.New("romeclient: ticket export: malformed")
	// ticketNow is the store's clock (tests set it).
	ticketNow = time.Now
)

// linkDigest binds an export to the link's entrance: hosts, port, SNI, pin and key ID. A link that changes any of
// them (a new server, certificate or key) imports nothing.
func linkDigest(l rome.Link) [32]byte {
	h := sha256.New()
	h.Write([]byte(linkDigestLabel))
	var b []byte
	b = binary.BigEndian.AppendUint16(b, uint16(len(l.Hosts)))
	for _, a := range l.Hosts {
		a16 := a.As16()
		b = append(b, a16[:]...)
	}
	b = binary.BigEndian.AppendUint16(b, l.Port)
	b = binary.BigEndian.AppendUint16(b, uint16(len(l.SNI)))
	b = append(b, l.SNI...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(l.Pin)))
	b = append(b, l.Pin...)
	b = append(b, l.KeyID[:]...)
	h.Write(b)
	var d [32]byte
	h.Sum(d[:0])
	return d
}

type storedTicket struct {
	capsule rome.TicketCapsule
	expires time.Time
}

// ticketStore is W1's TicketStore.
type ticketStore struct {
	digest [32]byte
	seal   cipher.AEAD // keyed from the link's seed (exportKeyLabel)
	tls    *tlsSessions

	mu      sync.Mutex
	tickets []storedTicket // oldest first, at most maxRomeTickets
	// taken is the ticket Take handed out last and its absolute expiry: put back unsent, it keeps that expiry (the
	// Take→Put gap, a whole dial attempt, must not extend it; review L).
	taken    []byte
	takenExp time.Time
	settings rome.Settings
	h3       *http3.Settings
}

func newRomeTicketStore(link rome.Link) TicketStore {
	s := &ticketStore{digest: linkDigest(link), tls: newTLSSessions()}
	key, err := hkdf.Key(sha256.New, link.Seed[:], s.digest[:], exportKeyLabel, 32)
	if err != nil {
		panic(err) // fixed sizes: cannot fail
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	if s.seal, err = cipher.NewGCM(block); err != nil {
		panic(err)
	}
	return s
}

func init() { newTicketStore = newRomeTicketStore }

func (s *ticketStore) TLSCache() tls.ClientSessionCache { return s.tls }

// Take removes the newest unexpired ticket before it is sent (single use, also across a restart once exported).
func (s *ticketStore) Take() (*rome.TicketCapsule, *EarlyState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := ticketNow()
	for len(s.tickets) > 0 {
		last := len(s.tickets) - 1
		t := s.tickets[last]
		s.tickets[last] = storedTicket{} // no secret left in the backing array
		s.tickets = s.tickets[:last]
		if !now.Before(t.expires) {
			clear(t.capsule.Secret[:])
			continue
		}
		var early *EarlyState
		if s.settings[rome.SettingEarlyData] == 1 && s.h3 != nil {
			early = &EarlyState{Settings: cloneH3(s.h3)}
		}
		c := t.capsule
		s.taken, s.takenExp = c.Ticket, t.expires
		// The remaining lifetime: a ticket the session puts back unsent (spec §5.2) keeps its expiry (taken).
		c.Lifetime = uint64(t.expires.Sub(now) / time.Second)
		if c.Lifetime == 0 {
			c.Lifetime = 1
		}
		return &c, early, true
	}
	return nil, nil, false
}

// Put keeps a ticket; the oldest beyond two is dropped. A ticket without a lifetime or a body is ignored.
func (s *ticketStore) Put(t rome.TicketCapsule) {
	if t.Lifetime == 0 || len(t.Ticket) == 0 || len(t.Ticket) > rome.MaxTicketSize {
		return
	}
	lifetime := time.Duration(min(t.Lifetime, uint64(30*24*time.Hour/time.Second))) * time.Second
	t.Ticket = slices.Clone(t.Ticket)
	s.mu.Lock()
	defer s.mu.Unlock()
	if cap(s.tickets) < maxRomeTickets+1 {
		// One backing array for the store's life: append never moves secrets to a new one and leaves the old behind.
		s.tickets = append(make([]storedTicket, 0, maxRomeTickets+1), s.tickets...)
	}
	expires := ticketNow().Add(lifetime)
	if s.taken != nil && slices.Equal(s.taken, t.Ticket) && s.takenExp.Before(expires) {
		expires = s.takenExp // put back unsent: its absolute expiry, not a fresh one (review L)
	}
	s.taken = nil
	s.tickets = append(s.tickets, storedTicket{capsule: t, expires: expires})
	for len(s.tickets) > maxRomeTickets {
		// Shift in place, so the dropped secret is overwritten and the freed slot zeroed (never left unreachable).
		copy(s.tickets, s.tickets[1:])
		s.tickets[len(s.tickets)-1] = storedTicket{}
		s.tickets = s.tickets[:len(s.tickets)-1]
	}
}

func (s *ticketStore) Remember(settings rome.Settings, h3 *http3.Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = cloneSettings(settings)
	s.h3 = cloneH3(h3)
	if s.h3 != nil {
		s.h3.Other = boundPairs(s.h3.Other)
	}
	s.settings = boundPairs(s.settings)
}

func (s *ticketStore) Forget() {
	s.mu.Lock()
	clear(s.tickets[:cap(s.tickets)])
	s.tickets, s.settings, s.h3 = nil, nil, nil
	s.mu.Unlock()
	s.tls.forget()
}

func (s *ticketStore) empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.tickets) == 0 && s.settings == nil && s.h3 == nil && s.tls.empty()
}

// Export returns the store for the keychain: format, link digest, nonce, then the records sealed under the link's
// key, newest tickets last; nil when there is no ticket and no TLS session (settings alone are not worth a keychain
// item).
func (s *ticketStore) Export() []byte {
	var out []byte // the plaintext records
	records := 0
	// add appends one record unless it would take the sealed export past MaxTicketStoreExport.
	add := func(kind byte, body []byte) bool {
		if len(body) > 0xffff || exportMinimum+len(out)+3+len(body) > MaxTicketStoreExport {
			clear(body)
			return false
		}
		out = append(out, kind)
		out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
		out = append(out, body...)
		clear(body)
		if kind == recordTicket || kind == recordTLS {
			records++
		}
		return true
	}
	s.mu.Lock()
	now := ticketNow()
	var tickets [][]byte
	for _, t := range s.tickets {
		if !now.Before(t.expires) {
			continue
		}
		b := append([]byte(nil), t.capsule.Secret[:]...)
		b = binary.BigEndian.AppendUint64(b, uint64(t.expires.Unix()))
		tickets = append(tickets, append(b, t.capsule.Ticket...))
	}
	var settings, h3 []byte
	if s.settings != nil {
		settings = appendPairs(nil, s.settings)
	}
	if s.h3 != nil {
		var flags byte
		if s.h3.EnableDatagrams {
			flags |= 1
		}
		if s.h3.EnableExtendedConnect {
			flags |= 2
		}
		h3 = appendPairs([]byte{flags}, s.h3.Other)
	}
	s.mu.Unlock()
	// Settings first: they are small and 0-RTT needs them with a ticket.
	if settings != nil {
		add(recordSettings, settings)
	}
	if h3 != nil {
		add(recordH3Settings, h3)
	}
	for _, b := range tickets {
		add(recordTicket, b)
	}
	// TLS sessions newest first, stopping at the first that does not fit: the oldest are dropped first. (A session
	// carries the server's certificate chain, so four can exceed the bound; settings and tickets are small.)
	sessions := s.tls.export()
	for i, e := range sessions {
		if !add(recordTLS, e) {
			for _, rest := range sessions[i+1:] {
				clear(rest)
			}
			break
		}
	}
	defer clear(out)
	if records == 0 {
		return nil
	}
	sealed := make([]byte, exportHeader, exportMinimum+len(out))
	sealed[0] = ticketStoreFormat
	copy(sealed[1:], s.digest[:])
	if _, err := rand.Read(sealed[1+32 : exportHeader]); err != nil {
		return nil
	}
	return s.seal.Seal(sealed, sealed[1+32:exportHeader], out, sealed[:exportHeader])
}

// Import restores an export into an empty store. Another link's export, or a store that already holds state (it is
// fresher), imports nothing; malformed input imports nothing and is an error. Expired tickets are skipped, and a TLS
// session TLS cannot parse is skipped.
func (s *ticketStore) Import(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > MaxTicketStoreExport || len(data) < exportMinimum || data[0] != ticketStoreFormat {
		return errTicketStoreFormat
	}
	// Another link's export, or one that does not open under this link's key (another seed, or tampered with),
	// imports nothing.
	if [32]byte(data[1:33]) != s.digest {
		return nil
	}
	plain, err := s.seal.Open(nil, data[1+32:exportHeader], data[exportHeader:], data[:exportHeader])
	if err != nil {
		return nil
	}
	defer clear(plain)
	type record struct {
		kind byte
		body []byte
	}
	var records []record
	for rest := plain; len(rest) > 0; {
		if len(rest) < 3 {
			return errTicketStoreFormat
		}
		kind, n := rest[0], int(binary.BigEndian.Uint16(rest[1:3]))
		if len(rest) < 3+n || kind < recordTicket || kind > recordTLS {
			return errTicketStoreFormat
		}
		records = append(records, record{kind, rest[3 : 3+n]})
		rest = rest[3+n:]
	}
	// Parse everything before keeping anything.
	var (
		tickets  []storedTicket
		settings rome.Settings
		h3       *http3.Settings
		sessions [][3][]byte
	)
	now := ticketNow()
	for _, r := range records {
		switch r.kind {
		case recordTicket:
			if len(r.body) < rome.TicketSecretSize+8+1 || len(r.body) > rome.TicketSecretSize+8+rome.MaxTicketSize {
				return errTicketStoreFormat
			}
			var t storedTicket
			copy(t.capsule.Secret[:], r.body)
			t.expires = time.Unix(int64(binary.BigEndian.Uint64(r.body[rome.TicketSecretSize:])), 0)
			t.capsule.Ticket = slices.Clone(r.body[rome.TicketSecretSize+8:])
			t.capsule.Lifetime = uint64(max(0, t.expires.Sub(now)/time.Second))
			tickets = append(tickets, t)
		case recordSettings:
			m, ok := parsePairs(r.body)
			if !ok || settings != nil {
				return errTicketStoreFormat
			}
			settings = m
		case recordH3Settings:
			if len(r.body) < 1 || r.body[0]&^3 != 0 || h3 != nil {
				return errTicketStoreFormat
			}
			m, ok := parsePairs(r.body[1:])
			if !ok {
				return errTicketStoreFormat
			}
			h3 = &http3.Settings{EnableDatagrams: r.body[0]&1 != 0, EnableExtendedConnect: r.body[0]&2 != 0}
			if len(m) > 0 {
				h3.Other = m
			}
		case recordTLS:
			var f [3][]byte
			rest := r.body
			for i := range f {
				if len(rest) < 2 || len(rest) < 2+int(binary.BigEndian.Uint16(rest)) {
					return errTicketStoreFormat
				}
				n := int(binary.BigEndian.Uint16(rest))
				f[i], rest = rest[2:2+n], rest[2+n:]
			}
			if len(rest) != 0 {
				return errTicketStoreFormat
			}
			sessions = append(sessions, f)
		}
	}
	if !s.empty() {
		for i := range tickets {
			clear(tickets[i].capsule.Secret[:])
		}
		return nil
	}
	tickets = slices.DeleteFunc(tickets, func(t storedTicket) bool { return !now.Before(t.expires) })
	if len(tickets) > maxRomeTickets {
		tickets = tickets[len(tickets)-maxRomeTickets:]
	}
	s.mu.Lock()
	s.tickets = append(make([]storedTicket, 0, maxRomeTickets+1), tickets...)
	clear(tickets)
	s.settings, s.h3 = settings, h3
	s.mu.Unlock()
	s.tls.restore(sessions)
	return nil
}

func appendPairs(b []byte, m map[uint64]uint64) []byte {
	ids := make([]uint64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		b = binary.BigEndian.AppendUint64(b, id)
		b = binary.BigEndian.AppendUint64(b, m[id])
	}
	return b
}

func parsePairs(b []byte) (map[uint64]uint64, bool) {
	if len(b)%16 != 0 {
		return nil, false
	}
	m := map[uint64]uint64{}
	for ; len(b) > 0; b = b[16:] {
		id := binary.BigEndian.Uint64(b)
		if _, dup := m[id]; dup {
			return nil, false
		}
		m[id] = binary.BigEndian.Uint64(b[8:])
	}
	return m, true
}

// boundPairs keeps the maxRememberedSettings lowest IDs of m.
func boundPairs[M ~map[uint64]uint64](m M) M {
	if len(m) <= maxRememberedSettings {
		return m
	}
	ids := make([]uint64, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids[maxRememberedSettings:] {
		delete(m, id)
	}
	return m
}

func cloneSettings(s rome.Settings) rome.Settings {
	if s == nil {
		return nil
	}
	c := make(rome.Settings, len(s))
	for k, v := range s {
		c[k] = v
	}
	return c
}

func cloneH3(s *http3.Settings) *http3.Settings {
	if s == nil {
		return nil
	}
	c := *s
	if s.Other != nil {
		c.Other = make(map[uint64]uint64, len(s.Other))
		for k, v := range s.Other {
			c.Other[k] = v
		}
	}
	return &c
}

// tlsSessions is the store's TLS session cache: an LRU that also remembers its latest sessions so they can be
// exported (as wg/tickets.go does for Solomon).
type tlsSessions struct {
	mu      sync.Mutex
	keys    []string // most recent last
	session map[string]*tls.ClientSessionState
}

func newTLSSessions() *tlsSessions {
	return &tlsSessions{session: map[string]*tls.ClientSessionState{}}
}

func (c *tlsSessions) Get(key string) (*tls.ClientSessionState, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cs, ok := c.session[key]
	return cs, ok
}

func (c *tlsSessions) Put(key string, cs *tls.ClientSessionState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = slices.DeleteFunc(c.keys, func(k string) bool { return k == key })
	if cs == nil {
		delete(c.session, key)
		return
	}
	c.keys = append(c.keys, key)
	c.session[key] = cs
	for len(c.keys) > maxTLSSessions {
		delete(c.session, c.keys[0])
		c.keys = c.keys[1:]
	}
}

func (c *tlsSessions) forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys, c.session = nil, map[string]*tls.ClientSessionState{}
}

func (c *tlsSessions) empty() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.keys) == 0
}

// export returns one record body per session, newest first.
func (c *tlsSessions) export() [][]byte {
	c.mu.Lock()
	keys := slices.Clone(c.keys)
	sessions := make([]*tls.ClientSessionState, len(keys))
	for i, k := range keys {
		sessions[i] = c.session[k]
	}
	c.mu.Unlock()
	var out [][]byte
	for i := len(keys) - 1; i >= 0; i-- {
		ticket, state, err := sessions[i].ResumptionState()
		if err != nil || state == nil {
			continue
		}
		stateBytes, err := state.Bytes()
		if err != nil || len(keys[i]) > 0xffff || len(ticket) > 0xffff || len(stateBytes) > 0xffff {
			continue
		}
		var b []byte
		for _, f := range [][]byte{[]byte(keys[i]), ticket, stateBytes} {
			b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
			b = append(b, f...)
		}
		clear(stateBytes)
		out = append(out, b)
	}
	return out
}

// restore puts exported sessions back, oldest first so the newest ends most recent.
func (c *tlsSessions) restore(sessions [][3][]byte) {
	for i := len(sessions) - 1; i >= 0; i-- {
		f := sessions[i]
		state, err := tls.ParseSessionState(slices.Clone(f[2])) // the plaintext is cleared after Import
		if err != nil {
			continue
		}
		cs, err := tls.NewResumptionState(slices.Clone(f[1]), state)
		if err != nil {
			continue
		}
		c.Put(string(f[0]), cs)
	}
}
