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
// events use crypto/tls's types; it manages session resumption itself (it never
// emits QUICResumeSession or QUICStoreSession) and never offers 0-RTT.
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

func (d driverConn) NextEvent() tls.QUICEvent { return checkDriverEvent(d.TLSDriver.NextEvent()) }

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

func (driverConn) StoreSession(*tls.SessionState) error { return errDriverSession }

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
}
