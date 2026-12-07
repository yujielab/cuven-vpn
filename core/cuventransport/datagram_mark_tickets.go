package cuventransport

import (
	"bytes"
	"crypto/tls"
	"sync/atomic"

	"golang.org/x/crypto/cryptobyte"
)

// datagramMarkStamp marks a session ticket the relay issued on a connection that DatagramMark offered DATAGRAM to
// (a valid Mirage token, or a resumption of such a ticket). A client resuming with it, through stock crypto/tls 0-RTT,
// carries no token, so the tap counts a PSK that opens to a stamped ticket as marked (DESIGN19, option (c) with
// r17-policer and hs). The stamp is inside the ticket's encryption: only the relay's ticket keys can make or read it.
var datagramMarkStamp = []byte("cuven-dgmark-1")

// maxMarkIdentities caps the PSK identities the tap tries to open; Chrome offers one.
const maxMarkIdentities = 4

// markTickets stamps and recognizes the tickets of marked connections. Bound once in serve before the listener
// starts: keys is the configuration that holds the relay's ticket keys (the one REL-1b's early data rotates), and
// every stamped ticket is encrypted and decrypted with them whichever per-connection configuration served it.
type markTickets struct {
	keys   atomic.Pointer[tls.Config]
	marked atomic.Pointer[tls.Config]
}

// bind builds the configuration served to marked connections: base (the listener's), with every ticket it issues
// stamped ahead of any ticket hook base already has (REL-1b's early data stamp).
func (m *markTickets) bind(base, keys *tls.Config) {
	marked := base.Clone()
	gfc := base.GetConfigForClient
	marked.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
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
			ss.Extra = append(ss.Extra, bytes.Clone(datagramMarkStamp))
			if wrap != nil {
				return wrap(cs, ss)
			}
			return keys.EncryptTicket(cs, ss)
		}
		return conf, nil
	}
	m.keys.Store(keys)
	m.marked.Store(marked)
}

// config returns the configuration of a marked connection, nil before bind.
func (m *markTickets) config() *tls.Config {
	if m == nil {
		return nil
	}
	return m.marked.Load()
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
