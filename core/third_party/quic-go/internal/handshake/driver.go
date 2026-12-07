package handshake

import (
	"context"
	"crypto/tls"
	"errors"
)

// Cuven: patch 7, the client TLS driver.
//
// TLSDriver runs the client side of the TLS handshake in place of crypto/tls's
// QUICConn, for example uTLS's UQUICConn with a persona ClientHello. Its
// events use crypto/tls's types; it never resumes (it never emits
// QUICResumeSession) and never offers 0-RTT. It emits QUICStoreSession only if
// it is a SessionStoringDriver.
type TLSDriver interface {
	Start(ctx context.Context) error
	NextEvent() tls.QUICEvent
	HandleData(level tls.QUICEncryptionLevel, data []byte) error
	SetTransportParameters(params []byte)
	// ConnectionState fills what crypto/tls's would, except the exporter:
	// its ExportKeyingMaterial method panics (crypto/tls dereferences an
	// unset exporter), so callers must use the driver's
	// ExportKeyingMaterial (ConnectionState.Exporter) instead.
	ConnectionState() tls.ConnectionState
	ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error)
	Close() error
}

// SessionStoringDriver is a TLSDriver that may emit QUICStoreSession (Cuven: patch 7's extension, PROBE-1): for a
// session ticket the server sent, it emits the event with a *tls.SessionState; quic-go appends its own Extra (the
// server's transport parameters and the RTT, which 0-RTT needs) as it does for crypto/tls and hands the state back
// through StoreSession, where the driver puts tls.NewResumptionState(ticket, state) in the tls.Config's
// ClientSessionCache under crypto/tls's key. A later dial with crypto/tls itself (no driver) then resumes from it, 0-RTT
// included. The driver still never resumes.
type SessionStoringDriver interface {
	TLSDriver
	StoreSession(state *tls.SessionState) error
}

// quicTLS is what cryptoSetup needs from the TLS stack: crypto/tls's QUICConn,
// or a TLSDriver through driverConn.
type quicTLS interface {
	Start(ctx context.Context) error
	NextEvent() tls.QUICEvent
	HandleData(level tls.QUICEncryptionLevel, data []byte) error
	SetTransportParameters(params []byte)
	ConnectionState() tls.ConnectionState
	StoreSession(*tls.SessionState) error
	SendSessionTicket(tls.QUICSessionTicketOptions) error
	Close() error
}

var (
	errDriverSession   = errors.New("cuven: the TLS driver emitted a session event")
	errDriverEarlyData = errors.New("cuven: a TLS driver set 0-RTT keys")
)

// driverConn adapts a TLSDriver. Session events from a driver are a bug and
// fail the handshake.
type driverConn struct{ TLSDriver }

func (d driverConn) NextEvent() tls.QUICEvent {
	ev := d.TLSDriver.NextEvent()
	if _, stores := d.TLSDriver.(SessionStoringDriver); stores && ev.Kind == tls.QUICStoreSession && ev.SessionState != nil {
		return ev // Cuven: patch 7's extension, a SessionStoringDriver's ticket
	}
	return checkDriverEvent(ev)
}

// checkDriverEvent turns what a driver must never emit into an error event:
// session events, and 0-RTT keys in either direction (never 0-RTT, whatever
// the driver's TLS stack accepted; quic-go's own 0-RTT checks run on the
// session events, which a driver never sends).
func checkDriverEvent(ev tls.QUICEvent) tls.QUICEvent {
	if ev.Kind == tls.QUICResumeSession || ev.Kind == tls.QUICStoreSession {
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: errDriverSession}
	}
	if (ev.Kind == tls.QUICSetReadSecret || ev.Kind == tls.QUICSetWriteSecret) && ev.Level == tls.QUICEncryptionLevelEarly {
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: errDriverEarlyData}
	}
	return ev
}

func (d driverConn) StoreSession(state *tls.SessionState) error {
	if s, ok := d.TLSDriver.(SessionStoringDriver); ok {
		return s.StoreSession(state)
	}
	return errDriverSession
}

func (driverConn) SendSessionTicket(tls.QUICSessionTicketOptions) error {
	return errors.New("cuven: the TLS driver is client only")
}

// failedDriver is the driver of a connection whose driver factory failed: the
// handshake fails at Start.
type failedDriver struct{ err error }

func (f failedDriver) Start(context.Context) error                              { return f.err }
func (failedDriver) NextEvent() tls.QUICEvent                                   { return tls.QUICEvent{Kind: tls.QUICNoEvent} }
func (f failedDriver) HandleData(tls.QUICEncryptionLevel, []byte) error         { return f.err }
func (failedDriver) SetTransportParameters([]byte)                              {}
func (failedDriver) ConnectionState() tls.ConnectionState                       { return tls.ConnectionState{} }
func (f failedDriver) ExportKeyingMaterial(string, []byte, int) ([]byte, error) { return nil, f.err }
func (failedDriver) Close() error                                               { return nil }

// Cuven: patch 16, the server TLS driver.
//
// ServerTLSDriver runs the server side of the handshake in place of
// crypto/tls's QUICConn (cuventls on the relay). It handles session
// resumption itself and never accepts 0-RTT: it never emits
// QUICResumeSession or QUICStoreSession. SendSessionTicket sends one
// NewSessionTicket carrying quic-go's extra data.
type ServerTLSDriver interface {
	TLSDriver
	SendSessionTicket(earlyData bool, extra [][]byte) error
}

type serverDriverConn struct{ ServerTLSDriver }

func (d serverDriverConn) NextEvent() tls.QUICEvent {
	return checkDriverEvent(d.ServerTLSDriver.NextEvent())
}

func (serverDriverConn) StoreSession(*tls.SessionState) error { return errDriverSession }

func (d serverDriverConn) SendSessionTicket(o tls.QUICSessionTicketOptions) error {
	return d.ServerTLSDriver.SendSessionTicket(false, o.Extra) // never 0-RTT
}

// ServerChoice is what patch 10's tap decided for a connection: a tls.Config
// for crypto/tls, or a server driver (patch 16), and the datagram offer.
type ServerChoice struct {
	Config      *tls.Config
	Driver      ServerTLSDriver
	NoDatagrams bool
	// DatagramsOnResume (patch 34), with NoDatagrams: called with the Extra of the session crypto/tls resumes, before
	// the server's transport parameters are written and before any 0-RTT check; true offers datagrams after all.
	// crypto/tls checks that session's binder right after and aborts on a bad one, so only a client holding the
	// ticket's secret can make it true. Not called on a driver (patch 16), which never resumes through these events.
	DatagramsOnResume func(extra [][]byte) bool
}
