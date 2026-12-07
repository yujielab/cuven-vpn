package rome

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

// Ticket limits (spec §8.1).
const (
	// MaxTicketLifetime is the longest a ticket stays valid.
	MaxTicketLifetime = 7 * 24 * time.Hour
	// TicketEpoch is how long one ticket key seals new tickets.
	TicketEpoch    = 24 * time.Hour
	ticketVersion  = 1
	ticketBodySize = 1 + 16 + KeyIDSize + 16 + 8 + 8 + TicketSecretSize + 1
	// SealedTicketSize is the size of every sealed ticket: epoch, nonce, body and the GCM tag.
	SealedTicketSize = 4 + 12 + ticketBodySize + 16
)

var errTicket = fmt.Errorf("%w ticket", ErrInvalid)

// Ticket is a ticket's content. Secret is the client's ticket secret.
type Ticket struct {
	ID        [16]byte
	KeyID     KeyID
	SessionID [16]byte
	Issued    time.Time
	Expires   time.Time
	Secret    [TicketSecretSize]byte
	Flags     byte
}

// TicketSealer seals and opens tickets with keys it keeps only in memory: one random key per epoch of TicketEpoch,
// kept until every ticket it sealed has expired and then erased. A restart makes every earlier ticket invalid.
type TicketSealer struct {
	mu   sync.Mutex
	keys map[uint32]cipher.AEAD
	raw  map[uint32][]byte
	now  func() time.Time
}

// NewTicketSealer returns a sealer; now may be nil for time.Now.
func NewTicketSealer(now func() time.Time) *TicketSealer {
	if now == nil {
		now = time.Now
	}
	return &TicketSealer{keys: map[uint32]cipher.AEAD{}, raw: map[uint32][]byte{}, now: now}
}

func epochOf(t time.Time) uint32 { return uint32(t.Unix() / int64(TicketEpoch/time.Second)) }

// keyLocked returns the AEAD of an epoch, creating it only when create is set, and erases keys too old to have
// sealed a ticket that is still valid.
func (s *TicketSealer) keyLocked(epoch uint32, create bool) (cipher.AEAD, error) {
	current := epochOf(s.now())
	oldest := current - uint32(MaxTicketLifetime/TicketEpoch) - 1
	for e, raw := range s.raw {
		if e < oldest {
			clear(raw)
			delete(s.raw, e)
			delete(s.keys, e)
		}
	}
	if aead, ok := s.keys[epoch]; ok {
		return aead, nil
	}
	if !create || epoch < oldest || epoch > current {
		return nil, errTicket
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s.keys[epoch], s.raw[epoch] = aead, raw
	return aead, nil
}

// Seal returns a sealed ticket. Expires is clamped to MaxTicketLifetime after Issued.
func (s *TicketSealer) Seal(t *Ticket) ([]byte, error) {
	if t.Expires.After(t.Issued.Add(MaxTicketLifetime)) {
		t.Expires = t.Issued.Add(MaxTicketLifetime)
	}
	s.mu.Lock()
	epoch := epochOf(s.now())
	aead, err := s.keyLocked(epoch, true)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, ticketBodySize)
	body = append(body, ticketVersion)
	body = append(append(append(body, t.ID[:]...), t.KeyID[:]...), t.SessionID[:]...)
	body = binary.BigEndian.AppendUint64(body, uint64(t.Issued.Unix()))
	body = binary.BigEndian.AppendUint64(body, uint64(t.Expires.Unix()))
	body = append(append(body, t.Secret[:]...), t.Flags)
	defer clear(body)
	out := make([]byte, 16, SealedTicketSize)
	binary.BigEndian.PutUint32(out, epoch)
	if _, err := rand.Read(out[4:16]); err != nil {
		return nil, err
	}
	return aead.Seal(out, out[4:16], body, []byte(labelTicket)), nil
}

// Open returns a sealed ticket's content if a current key opens it and it has not expired.
func (s *TicketSealer) Open(sealed []byte) (Ticket, error) {
	var t Ticket
	if len(sealed) != SealedTicketSize {
		return t, errTicket
	}
	s.mu.Lock()
	aead, err := s.keyLocked(binary.BigEndian.Uint32(sealed), false)
	s.mu.Unlock()
	if err != nil {
		return t, errTicket
	}
	body, err := aead.Open(nil, sealed[4:16], sealed[16:], []byte(labelTicket))
	defer clear(body)
	if err != nil || len(body) != ticketBodySize || body[0] != ticketVersion {
		return t, errTicket
	}
	b := body[1:]
	copy(t.ID[:], b)
	copy(t.KeyID[:], b[16:])
	copy(t.SessionID[:], b[16+KeyIDSize:])
	b = b[32+KeyIDSize:]
	t.Issued = time.Unix(int64(binary.BigEndian.Uint64(b)), 0)
	t.Expires = time.Unix(int64(binary.BigEndian.Uint64(b[8:])), 0)
	copy(t.Secret[:], b[16:])
	t.Flags = b[16+TicketSecretSize]
	if !s.now().Before(t.Expires) || t.Expires.Sub(t.Issued) > MaxTicketLifetime {
		clear(t.Secret[:])
		return Ticket{}, errTicket
	}
	return t, nil
}

// UsedTickets is the used-ticket register: it accepts each ticket ID once until the ticket's expiry, so a ticket
// works once in its lifetime. It holds IDs and expiry times only, in memory.
type UsedTickets struct {
	mu    sync.Mutex
	used  map[[16]byte]time.Time
	limit int
	adds  int
	now   func() time.Time
}

// NewUsedTickets returns a register of at most limit live entries; now may be nil for time.Now.
func NewUsedTickets(limit int, now func() time.Time) *UsedTickets {
	if now == nil {
		now = time.Now
	}
	return &UsedTickets{used: map[[16]byte]time.Time{}, limit: limit, now: now}
}

// Use records a ticket's use and reports whether it was the first. A full register refuses every new ticket (the
// client then falls back to a type 1 authorization), so a flood cannot evict entries to replay a ticket.
func (u *UsedTickets) Use(id [16]byte, expires time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	now := u.now()
	if u.adds++; u.adds >= 1024 || len(u.used) >= u.limit {
		u.adds = 0
		for k, exp := range u.used {
			if !now.Before(exp) {
				delete(u.used, k)
			}
		}
	}
	if exp, ok := u.used[id]; ok && now.Before(exp) {
		return false
	}
	if len(u.used) >= u.limit {
		return false
	}
	u.used[id] = expires
	return true
}

// Len returns the number of entries.
func (u *UsedTickets) Len() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.used)
}
