package cuventransport

import (
	"bytes"
	"crypto/tls"
	"slices"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// A ticket the relay issues on a connection that DatagramMark offered DATAGRAM to (a valid Mirage token, or a
// resumption of such a ticket) is marked: a client resuming with it, through stock crypto/tls 0-RTT, carries no token,
// so the tap counts a PSK that opens to a marked ticket as marked (DESIGN19, option (c) with r17-policer and hs). The
// mark is quic-go's own: its ticket entry stores the connection's transport parameters, and max_datagram_frame_size is
// among them exactly where DATAGRAM was offered. The ticket is AEAD-sealed under the relay's keys, so only the relay
// can make or read it.
//
// Every ticket is the size of a stock quic-go server's (default Config with DATAGRAM, the same 0-RTT setting): tlab
// told the relay's apart by 1-2 bytes (AUC 1.0, n=50). The relay's stream limits encode shorter than stock's, and an
// unmarked ticket lacks max_datagram_frame_size, so padTicketParams writes some of the entry's values in a longer
// varint form, which quic-go reads back unchanged. A separate Extra entry, such as a 1-byte stamp, cannot do this: it
// costs at least 4 bytes (crypto/tls's 3-byte length), more than the gap.

// quicTicketPrefix starts quic-go's ticket entry: its Extra prefix, then the QUIC version (4 bytes), the ticket
// revision and the transport-parameter encoding version (varints), then the parameters as ID, length, value.
const quicTicketPrefix = "quic-go1"

// maxDatagramFrameSizeID is max_datagram_frame_size's transport-parameter ID.
const maxDatagramFrameSizeID = 0x20

// stockTicketParams are the transport parameters a stock quic-go server (default Config, EnableDatagrams) writes
// into its ticket entry: the three initial_max_stream_data, initial_max_data, initial_max_streams bidi and uni,
// active_connection_id_limit and max_datagram_frame_size. Only these numeric IDs are ever re-encoded. TestDatagramMarkTicketStockSize checks the result against a
// real stock server.
var stockTicketParams = [][2]uint64{
	{0x05, 512 << 10}, {0x06, 512 << 10}, {0x07, 512 << 10}, {0x04, 768 << 10},
	{0x08, 100}, {0x09, 100}, {0x0e, 2}, {maxDatagramFrameSizeID, 16383},
}

// stockTicketParamsLen is the length of stockTicketParams' encoding.
var stockTicketParamsLen = func() int {
	n := 0
	for _, p := range stockTicketParams {
		n += quicvarint.Len(p[0]) + 1 + quicvarint.Len(p[1])
	}
	return n
}()

// ticketParam is one transport parameter of quic-go's ticket entry: the ID's encoding as found, the value, and the
// length of the value's encoding (0 for a parameter without a numeric value).
type ticketParam struct {
	id    []byte
	value uint64
	n     int
	raw   []byte // the value's encoding, for a parameter without a numeric value
}

// parseTicketEntry splits quic-go's ticket entry into its header (prefix through the encoding version) and
// parameters; ok is false if the entry is not quic-go's.
func parseTicketEntry(entry []byte) (header []byte, params []ticketParam, ok bool) {
	b, found := bytes.CutPrefix(entry, []byte(quicTicketPrefix))
	if !found || len(b) < 4 {
		return nil, nil, false
	}
	b = b[4:]
	for range 2 { // revision, encoding version
		_, l, err := quicvarint.Parse(b)
		if err != nil {
			return nil, nil, false
		}
		b = b[l:]
	}
	header = entry[:len(entry)-len(b)]
	for len(b) > 0 {
		id, il, err := quicvarint.Parse(b)
		if err != nil {
			return nil, nil, false
		}
		p := ticketParam{id: b[:il]}
		b = b[il:]
		n, ll, err := quicvarint.Parse(b)
		if err != nil || uint64(len(b)-ll) < n {
			return nil, nil, false
		}
		b = b[ll:]
		p.raw = b[:n]
		if n > 0 && slices.ContainsFunc(stockTicketParams, func(p [2]uint64) bool { return p[0] == id }) {
			v, vl, err := quicvarint.Parse(p.raw)
			if err == nil && vl == int(n) {
				p.value, p.n, p.raw = v, vl, nil
			}
		}
		b = b[n:]
		params = append(params, p)
	}
	return header, params, true
}

// ticketOffersDatagrams reports whether a resumed session's quic-go entry stores max_datagram_frame_size: the ticket
// came from a connection DATAGRAM was offered to.
func ticketOffersDatagrams(extra [][]byte) bool {
	for _, x := range extra {
		if _, params, ok := parseTicketEntry(x); ok {
			for _, p := range params {
				if id, _, err := quicvarint.Parse(p.id); err == nil && id == maxDatagramFrameSizeID {
					return true
				}
			}
			return false
		}
	}
	return false
}

// padTicketParams returns entry with its parameters' encoding grown to stockTicketParamsLen by writing values in
// longer varint forms (1, 2, 4 or 8 bytes); entry itself if it is not quic-go's, is already as long or longer, or
// cannot be grown by exactly the gap.
func padTicketParams(entry []byte) []byte {
	header, params, ok := parseTicketEntry(entry)
	if !ok {
		return entry
	}
	gap := stockTicketParamsLen - (len(entry) - len(header))
	if gap <= 0 {
		return entry
	}
	// choice[i][g]: a value length for params[i] such that params[i:] can add exactly g bytes (-1: none), back to front.
	widths := [...]int{1, 2, 4, 8}
	choice := make([][]int, len(params)+1)
	for i := range choice {
		choice[i] = make([]int, gap+1)
		for g := range choice[i] {
			choice[i][g] = -1
		}
	}
	choice[len(params)][0] = 0
	for i := len(params) - 1; i >= 0; i-- {
		for g := 0; g <= gap; g++ {
			if params[i].n == 0 {
				if choice[i+1][g] >= 0 {
					choice[i][g] = 0
				}
				continue
			}
			for _, w := range widths {
				if d := w - params[i].n; d >= 0 && d <= g && choice[i+1][g-d] >= 0 {
					choice[i][g] = w
					break
				}
			}
		}
	}
	if choice[0][gap] < 0 {
		return entry
	}
	out := bytes.Clone(header)
	g := gap
	for i, p := range params {
		out = append(out, p.id...)
		if p.n == 0 {
			out = quicvarint.Append(out, uint64(len(p.raw)))
			out = append(out, p.raw...)
			continue
		}
		w := choice[i][g]
		g -= w - p.n
		out = quicvarint.Append(out, uint64(w))
		out = quicvarint.AppendWithLen(out, p.value, w)
	}
	return out
}

// padTickets pads every QUIC session ticket cfg issues to a stock server's size (padTicketParams), whatever
// DatagramMark, Rome and early data are set to: the default relay's tickets were 2 bytes short (tlab). It goes ahead of
// any ticket hook cfg already has (REL-1b's early data), and into each configuration cfg's GetConfigForClient returns.
// Tickets are sealed and opened with cfg's keys, so a clone of cfg (http3.ConfigureTLSConfig) opens them too.
func padTickets(cfg *tls.Config) {
	_, _ = cfg.DecryptTicket(nil, tls.ConnectionState{}) // make cfg's automatic keys before any clone (golang/go#60506)
	pad := func(conf *tls.Config) {
		wrap := conf.WrapSession
		conf.WrapSession = func(cs tls.ConnectionState, ss *tls.SessionState) ([]byte, error) {
			for i, x := range ss.Extra {
				ss.Extra[i] = padTicketParams(x)
			}
			if wrap != nil {
				return wrap(cs, ss)
			}
			return cfg.EncryptTicket(cs, ss)
		}
		if conf.UnwrapSession == nil {
			conf.UnwrapSession = cfg.DecryptTicket
		}
	}
	gfc := cfg.GetConfigForClient
	pad(cfg)
	if gfc != nil {
		cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			c, err := gfc(hello)
			if c == nil || err != nil {
				return c, err
			}
			c = c.Clone()
			pad(c)
			return c, nil
		}
	}
}

// datagramMarkNoStamp, set only by the lab (SetDatagramMarkStampForLab, fieldlab and advlab tags), makes the tap
// decide DATAGRAM from the token alone and serve the listener's own configuration: a resumed marked ticket no longer
// marks, and tickets are not padded.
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

// connConfig returns one connection's configuration, nil before bind: base, with every ticket it issues padded to a
// stock server's size (padTicketParams), ahead of any ticket hook base already has (REL-1b's early data).
func (m *markTickets) connConfig() *tls.Config {
	if m == nil {
		return nil
	}
	base, keys := m.base.Load(), m.keys.Load()
	if base == nil || keys == nil {
		return nil
	}
	return markConfig(base, keys)
}

func markConfig(base, keys *tls.Config) *tls.Config {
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
			for i, x := range ss.Extra {
				ss.Extra[i] = padTicketParams(x)
			}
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

// datagramMarkTap is the QUIC listener's ClientHello tap under DatagramMark. check reports a valid, first-seen token
// (mirageRouter.check). A hello with one is marked at once. Any other is offered DATAGRAM only if crypto/tls resumes
// it from a marked ticket (ticketOffersDatagrams): fork patch 34 asks DatagramsOnResume with that one session's Extra, right before
// crypto/tls checks its binder (aborting the handshake on a bad one) and before the transport parameters go out. So
// a marked identity counts only when it is the one resumed and its binder is good: a captured identity pasted beside
// the prober's own gains nothing (fix-check 2, item 1). A connection resumed so offers DATAGRAM, so its own tickets are
// marked and the chain goes on.
func datagramMarkTap(check func([]byte) bool, tickets *markTickets) func(*quic.ClientInfo, []byte) (quic.ServerHelloDecision, error) {
	return func(_ *quic.ClientInfo, hello []byte) (quic.ServerHelloDecision, error) {
		marked := check(hello)
		if datagramMarkNoStamp.Load() { // the lab's A/B arm only
			return quic.ServerHelloDecision{NoDatagrams: !marked}, nil
		}
		conf := tickets.connConfig()
		d := quic.ServerHelloDecision{NoDatagrams: !marked, TLSConfig: conf}
		if !marked && conf != nil {
			d.DatagramsOnResume = ticketOffersDatagrams
		}
		return d, nil
	}
}
