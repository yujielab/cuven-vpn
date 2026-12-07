package chrometls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
)

// The Mirage token on the stock carrier, through patch 7's ClientTLSDriver (no fork change; DESIGN19 PROBE-1): the stock HTTP/3 carrier (persona off) runs
// crypto/tls's own QUIC ClientHello, which offers no hook for client_random, and the Go standard library cannot be
// patched from the fork. StockQUICDriver keeps that hello and adds the hook: per connection it lets crypto/tls build
// its QUIC ClientHello for the same tls.Config (without a session, as a stock client without a ticket sends it),
// reads it back as a uTLS spec and runs uTLS with that spec through patch 7's ClientTLSDriver, with client_random
// chosen by o.ClientRandom (the Mirage token). The extensions, their order and their contents are crypto/tls's;
// the key shares and the random are fresh. A hello that uTLS cannot reproduce fails the connection closed, never
// a different hello.
//
// The driver never resumes and never offers 0-RTT (patch 7). With a ClientSessionCache in the tls.Config it hands
// the relay's tickets to that cache through patch 7's extension (stockDriver), so the next dial runs crypto/tls
// itself and resumes, 0-RTT included (快速恢复连接), from a ticket issued on this marked connection.

var errStockQUIC = errors.New("chrometls: stock QUIC hello with client_random failed")

// stockTPProbe is a placeholder transport parameter (initial_max_data = 0) for the capture: crypto/tls needs some
// before it builds the hello; the driver's own come from quic-go (SetTransportParameters).
// quicTransportParametersID is the quic_transport_parameters extension (RFC 9001 §8.2).
const quicTransportParametersID = 0x39

var stockTPProbe = []byte{0x04, 0x01, 0x00}

// StockQUICHello returns crypto/tls's QUIC ClientHello handshake message for conf, without a session.
func StockQUICHello(conf *tls.Config) ([]byte, error) {
	c := conf.Clone()
	c.ClientSessionCache = nil
	c.MinVersion = tls.VersionTLS13 // as quic-go sets it for crypto/tls (setupConfigForClient), not for a driver
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: c})
	defer q.Close()
	q.SetTransportParameters(stockTPProbe)
	if err := q.Start(context.Background()); err != nil {
		return nil, err
	}
	for {
		ev := q.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return nil, errStockQUIC
		case tls.QUICWriteData:
			if ev.Level == tls.QUICEncryptionLevelInitial && len(ev.Data) > 4 && ev.Data[0] == 1 {
				return bytes.Clone(ev.Data), nil
			}
		case tls.QUICErrorEvent:
			return nil, ev.Err
		}
	}
}

// stockSpec reads hello (a handshake message) back as a uTLS spec whose transport-parameter extension the driver
// fills.
func stockSpec(hello []byte) (*utls.ClientHelloSpec, *utls.QUICTransportParametersExtension, error) {
	if len(hello) > 0xffff {
		return nil, nil, errStockQUIC
	}
	record := append([]byte{0x16, 0x03, 0x01, byte(len(hello) >> 8), byte(len(hello))}, hello...)
	spec, err := (&utls.Fingerprinter{AllowBluntMimicry: true}).RawClientHello(record)
	if err != nil {
		return nil, nil, errStockQUIC
	}
	var params *utls.QUICTransportParametersExtension
	for i, e := range spec.Extensions {
		switch t := e.(type) {
		case *utls.QUICTransportParametersExtension:
			params = t
		case *utls.RenegotiationInfoExtension:
			// crypto/tls sends it empty; uTLS would otherwise turn renegotiation on, which disables the exporter
			// (TLS 1.3 has no renegotiation either way).
			t.Renegotiation = utls.RenegotiateNever
		case *utls.GenericExtension:
			if t.Id == quicTransportParametersID {
				params = &utls.QUICTransportParametersExtension{}
				spec.Extensions[i] = params
			}
		}
	}
	if params == nil {
		return nil, nil, errStockQUIC
	}
	return spec, params, nil
}

// StockQUICDriver returns a quic.Config.ClientTLSDriver that sends crypto/tls's QUIC ClientHello with client_random
// from o.ClientRandom (required). RootCAs, Pin and PinError are used as by QUICDriver; SessionCache, Persona and
// StageB are ignored.
func StockQUICDriver(o QUICOptions) func(*tls.Config) (quic.ClientTLSDriver, error) {
	return func(conf *tls.Config) (quic.ClientTLSDriver, error) {
		if o.ClientRandom == nil || !uquicConnOK {
			return nil, errStockQUIC
		}
		hello, err := StockQUICHello(conf)
		if err != nil {
			return nil, errStockQUIC
		}
		spec, params, err := stockSpec(hello)
		if err != nil {
			return nil, err
		}
		config := &utls.Config{
			ServerName:   conf.ServerName,
			RootCAs:      o.RootCAs,
			MinVersion:   utls.VersionTLS13,
			NextProtos:   conf.NextProtos,
			OmitEmptyPsk: true,
		}
		if config.RootCAs == nil {
			config.RootCAs = conf.RootCAs
		}
		if len(o.Pin) != 0 {
			pin := bytes.Clone(o.Pin)
			pinErr := o.PinError
			if pinErr == nil {
				pinErr = errCertificatePin
			}
			config.RootCAs = nil
			config.InsecureSkipVerify = true
			config.VerifyConnection = func(state utls.ConnectionState) error {
				if len(state.PeerCertificates) == 0 {
					return pinErr
				}
				digest := sha256.Sum256(state.PeerCertificates[0].Raw)
				if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
					return pinErr
				}
				return nil
			}
		}
		// Tickets go to crypto/tls's cache (quic-go's patch 7 extension), so the next dial resumes with crypto/tls
		// itself, 0-RTT included, from a ticket the relay issued on this marked connection.
		var sd *stockDriver
		key := conf.ServerName
		if conf.ClientSessionCache != nil && key != "" {
			sd = &stockDriver{cache: conf.ClientSessionCache, key: key}
			config.ClientSessionCache = &stockTicketSink{d: sd}
		}
		conn := utls.UQUICClient(&utls.QUICConfig{TLSConfig: config}, utls.HelloCustom)
		if err := conn.ApplyPreset(spec); err != nil {
			return nil, errStockQUIC
		}
		if err := reuseX25519(uquicConn(conn)); err != nil {
			return nil, err
		}
		d := &uquicDriver{conn: conn, params: params, random: o.ClientRandom}
		if sd == nil {
			return d, nil
		}
		sd.uquicDriver = d
		return sd, nil
	}
}

// reuseX25519 makes the X25519 share the X25519 half of the X25519MLKEM768 share, as crypto/tls does (one ephemeral
// key for both): uTLS draws a separate key, which anyone comparing the two shares would tell apart from stock Go.
// Without both shares it changes nothing.
func reuseX25519(c *utls.UConn) error {
	if c == nil {
		return errStockQUIC
	}
	keys := c.HandshakeState.State13.KeyShareKeys
	for _, e := range c.Extensions {
		ks, ok := e.(*utls.KeyShareExtension)
		if !ok {
			continue
		}
		hybrid, plain := -1, -1
		for i, k := range ks.KeyShares {
			switch k.Group {
			case utls.X25519MLKEM768:
				hybrid = i
			case utls.X25519:
				plain = i
			}
		}
		if hybrid < 0 || plain < 0 {
			return nil
		}
		if keys == nil || keys.MlkemEcdhe == nil {
			return errStockQUIC
		}
		pub := keys.MlkemEcdhe.PublicKey().Bytes()
		d := ks.KeyShares[hybrid].Data
		if len(d) < len(pub) || !bytes.Equal(d[len(d)-len(pub):], pub) {
			return errStockQUIC
		}
		ks.KeyShares[plain].Data = bytes.Clone(pub)
		keys.Ecdhe = keys.MlkemEcdhe
		return nil
	}
	return nil
}

// stockDriver is the stock-shaped driver that hands the relay's tickets to crypto/tls's ClientSessionCache
// (quic.ClientSessionStoringDriver): uTLS stores a ticket in stockTicketSink, the driver emits QUICStoreSession with
// it as a crypto/tls SessionState (the same encoding, TestUTLSSessionConvertsToCryptoTLS), quic-go appends its Extra
// and calls StoreSession, which puts it in the cache under crypto/tls's key (ServerName). It never resumes itself.
type stockDriver struct {
	*uquicDriver
	cache tls.ClientSessionCache
	key   string
	// pending is the session to emit next and ticket its ticket; stored is the ticket StoreSession will file. One slot
	// is enough: quic-go's server sends one ticket per connection (GetSessionTicket); a second would replace the first.
	pending *tls.SessionState
	ticket  []byte
	stored  []byte
}

var _ quic.ClientSessionStoringDriver = (*stockDriver)(nil)

func (d *stockDriver) NextEvent() tls.QUICEvent {
	if d.pending != nil {
		s := d.pending
		d.pending, d.stored, d.ticket = nil, d.ticket, nil
		return tls.QUICEvent{Kind: tls.QUICStoreSession, SessionState: s}
	}
	return d.uquicDriver.NextEvent()
}

func (d *stockDriver) StoreSession(state *tls.SessionState) error {
	if state == nil || d.stored == nil {
		return nil
	}
	cs, err := tls.NewResumptionState(d.stored, state)
	d.stored = nil
	if err != nil {
		return nil // a ticket that cannot be filed is dropped; the connection is unaffected
	}
	d.cache.Put(d.key, cs)
	return nil
}

// stockTicketSink is the uTLS session cache of a stockDriver: it converts each ticket and queues it for the driver.
// It never returns a session (the driver does not resume).
type stockTicketSink struct{ d *stockDriver }

func (s *stockTicketSink) Get(string) (*utls.ClientSessionState, bool) { return nil, false }

func (s *stockTicketSink) Put(_ string, cs *utls.ClientSessionState) {
	if cs == nil {
		return
	}
	ticket, state, err := cs.ResumptionState()
	if err != nil || state == nil || len(ticket) == 0 {
		return
	}
	b, err := state.Bytes()
	if err != nil {
		return
	}
	ss, err := tls.ParseSessionState(b)
	if err != nil {
		return
	}
	s.d.pending, s.d.ticket = ss, bytes.Clone(ticket)
}
