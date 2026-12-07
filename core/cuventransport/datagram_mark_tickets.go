package cuventransport

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"sync/atomic"

	"github.com/quic-go/quic-go"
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

// markTickets stamps the tickets of marked connections. Bound once in serve before the listener starts: base is the
// listener's configuration and keys the one that holds the relay's ticket keys (the one REL-1b's early data
// rotates); every ticket of the QUIC port is encrypted and decrypted with them whichever per-connection configuration
// served it.
type markTickets struct {
	base, keys atomic.Pointer[tls.Config]
}

func (m *markTickets) bind(base, keys *tls.Config) {
	m.keys.Store(keys)
	m.base.Store(base)
}

// connConfig returns one connection's configuration, nil before bind: base, with every ticket it issues carrying the
// stamp while marked is set and a filler of the same size otherwise, added ahead of any ticket hook base already has
// (REL-1b's early data).
func (m *markTickets) connConfig(marked *atomic.Bool) *tls.Config {
	if m == nil {
		return nil
	}
	base, keys := m.base.Load(), m.keys.Load()
	if base == nil || keys == nil {
		return nil
	}
	return markConfig(base, keys, func() ([]byte, error) {
		if marked.Load() {
			return bytes.Clone(datagramMarkStamp), nil
		}
		filler := make([]byte, len(datagramMarkStamp)+datagramTicketParamSize)
		_, err := rand.Read(filler)
		return filler, err
	})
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

// stampedExtra reports whether a resumed session's Extra carries the stamp.
func stampedExtra(extra [][]byte) bool {
	for _, x := range extra {
		if bytes.Equal(x, datagramMarkStamp) {
			return true
		}
	}
	return false
}

// datagramMarkTap is the QUIC listener's ClientHello tap under DatagramMark. check reports a valid, first-seen token
// (mirageRouter.check). A hello with one is marked at once. Any other is offered DATAGRAM only if crypto/tls resumes
// it from a stamped ticket: fork patch 34 asks DatagramsOnResume with that one session's Extra, right before
// crypto/tls checks its binder (aborting the handshake on a bad one) and before the transport parameters go out. So
// a stamped identity counts only when it is the one resumed and its binder is good: a captured identity pasted beside
// the prober's own gains nothing (fix-check 2, item 1). A marked connection's tickets are stamped, so the chain goes on.
func datagramMarkTap(check func([]byte) bool, tickets *markTickets) func(*quic.ClientInfo, []byte) (quic.ServerHelloDecision, error) {
	return func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		marked := check(hello)
		if datagramMarkNoStamp.Load() { // the lab's A/B arm only
			return quic.ServerHelloDecision{NoDatagrams: !marked}, nil
		}
		flag := &atomic.Bool{}
		flag.Store(marked)
		conf := tickets.connConfig(flag)
		d := quic.ServerHelloDecision{NoDatagrams: !marked, TLSConfig: conf}
		if !marked && conf != nil {
			d.DatagramsOnResume = func(extra [][]byte) bool {
				if !stampedExtra(extra) {
					return false
				}
				flag.Store(true)
				return true
			}
		}
		return d, nil
	}
}
