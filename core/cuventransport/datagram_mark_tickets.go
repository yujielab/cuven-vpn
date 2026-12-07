package cuventransport

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"sync/atomic"

	"golang.org/x/crypto/cryptobyte"
)

// datagramMarkStamp marks a session ticket the relay issued on a connection that DatagramMark offered DATAGRAM to
// (a valid Mirage token, or a resumption of such a ticket). A client resuming with it, through stock crypto/tls 0-RTT,
// carries no token, so the tap counts a PSK that opens to a stamped ticket as marked (DESIGN19, option (c) with
// r17-policer and hs). Every other ticket carries a random filler instead, so stamped and unstamped tickets are the
// same size. The ticket is AEAD-sealed under the relay's keys, so one byte is enough: only the relay can make or read
// it, and the ticket grows by 4 bytes (the byte and crypto/tls's 3-byte length), keeping a marked relay's tickets
// within a few bytes of a stock quic-go server's with DATAGRAM (tlab's fingerprint pass; 14 bytes cost +17). The
// filler is longer by datagramTicketParamSize: quic-go stores the connection's transport parameters in its own ticket
// entry, and max_datagram_frame_size is among them only where DATAGRAM was offered (TestDatagramMarkTicketResumes
// checks the sizes match). Its length differs from the stamp's, so no filler reads as the stamp.
var datagramMarkStamp = []byte{0xd6}

// datagramTicketParamSize is max_datagram_frame_size's encoding in quic-go's ticket entry: ID 0x20 (1 byte), length
// (1 byte), value 16383 (2 bytes).
const datagramTicketParamSize = 4

// datagramMarkNoStamp, set only by the lab (SetDatagramMarkStampForLab, fieldlab and advlab tags), makes the tap
// decide DATAGRAM from the token alone and serve the listener's own configuration: no stamp or filler in tickets.
var datagramMarkNoStamp atomic.Bool

// maxMarkIdentities caps the PSK identities the tap tries to open; Chrome offers one.
const maxMarkIdentities = 4

// markTickets stamps and recognizes the tickets of marked connections. Bound once in serve before the listener
// starts: keys is the configuration that holds the relay's ticket keys (the one REL-1b's early data rotates), and
// every ticket of the QUIC port is encrypted and decrypted with them whichever per-connection configuration served it.
type markTickets struct {
	keys     atomic.Pointer[tls.Config]
	marked   atomic.Pointer[tls.Config]
	unmarked atomic.Pointer[tls.Config]
}

// bind builds the configurations the tap serves: base (the listener's), with every ticket it issues carrying the
// stamp (marked) or the filler (unmarked), added ahead of any ticket hook base already has (REL-1b's early data).
func (m *markTickets) bind(base, keys *tls.Config) {
	m.keys.Store(keys)
	m.marked.Store(markConfig(base, keys, func() ([]byte, error) { return bytes.Clone(datagramMarkStamp), nil }))
	m.unmarked.Store(markConfig(base, keys, func() ([]byte, error) {
		filler := make([]byte, len(datagramMarkStamp)+datagramTicketParamSize)
		_, err := rand.Read(filler)
		return filler, err
	}))
}

func markConfig(base, keys *tls.Config, field func() ([]byte, error)) *tls.Config {
	out := base.Clone()
	gfc := base.GetConfigForClient
	out.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		conf := base
		if gfc != nil {
			c, err := gfc(hello)
			if c == nil || err != nil {
				return c, err
			}
			conf = c
		}
		conf = conf.Clone()
		conf.GetConfigForClient = nil
		wrap := conf.WrapSession
		conf.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
			f, err := field()
			if err != nil {
				return nil, err
			}
			ss.Extra = append(ss.Extra, f)
			if wrap != nil {
				return wrap(cs, ss)
			}
			return keys.EncryptTicket(cs, ss)
		}
		if conf.UnwrapSession == nil {
			// A clone's automatic ticket keys are its own: resumption must open tickets with the keys that made them.
			conf.UnwrapSession = keys.DecryptTicket
		}
		return conf, nil
	}
	return out
}

// config returns the configuration of a marked or unmarked connection, nil before bind.
func (m *markTickets) config(marked bool) *tls.Config {
	if m == nil {
		return nil
	}
	if marked {
		return m.marked.Load()
	}
	return m.unmarked.Load()
}

// resumes reports whether hello offers a PSK identity that opens, with the relay's ticket keys, to a stamped ticket.
// The binder is not checked here: crypto/tls checks it before the server's first flight and aborts on a bad one, so
// a replayed identity never sees the transport parameters this decides.
func (m *markTickets) resumes(hello []byte) bool {
	if m == nil {
		return false
	}
	keys := m.keys.Load()
	if keys == nil {
		return false
	}
	for _, id := range pskIdentities(hello) {
		ss, err := keys.DecryptTicket(id, tls.ConnectionState{})
		if err != nil || ss == nil {
			continue
		}
		for _, x := range ss.Extra {
			if bytes.Equal(x, datagramMarkStamp) {
				return true
			}
		}
	}
	return false
}

// pskIdentities returns the identities of hello's pre_shared_key extension (RFC 8446 §4.2.11), at most
// maxMarkIdentities, none for a malformed hello. hello is the handshake message, header included.
func pskIdentities(hello []byte) [][]byte {
	s := cryptobyte.String(hello)
	var body, ignored, exts cryptobyte.String
	var typ uint8
	if !s.ReadUint8(&typ) || typ != 1 || !s.ReadUint24LengthPrefixed(&body) ||
		!body.Skip(2+32) || !body.ReadUint8LengthPrefixed(&ignored) || // version, random, session ID
		!body.ReadUint16LengthPrefixed(&ignored) || !body.ReadUint8LengthPrefixed(&ignored) || // ciphers, compression
		!body.ReadUint16LengthPrefixed(&exts) {
		return nil
	}
	for !exts.Empty() {
		var ext uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&ext) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil
		}
		if ext != extensionPreSharedKey {
			continue
		}
		var ids cryptobyte.String
		if !data.ReadUint16LengthPrefixed(&ids) {
			return nil
		}
		var out [][]byte
		for !ids.Empty() && len(out) < maxMarkIdentities {
			var id cryptobyte.String
			var age uint32
			if !ids.ReadUint16LengthPrefixed(&id) || !ids.ReadUint32(&age) {
				return nil
			}
			out = append(out, []byte(id))
		}
		return out
	}
	return nil
}

// extensionPreSharedKey is TLS's pre_shared_key extension (RFC 8446).
const extensionPreSharedKey = 41
