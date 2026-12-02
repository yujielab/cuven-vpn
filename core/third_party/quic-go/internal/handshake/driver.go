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

var errDriverSession = errors.New("cuven: the TLS driver emitted a session event")

// driverConn adapts a TLSDriver. Session events from a driver are a bug and
// fail the handshake.
type driverConn struct{ TLSDriver }

func (d driverConn) NextEvent() tls.QUICEvent {
	ev := d.TLSDriver.NextEvent()
	if ev.Kind == tls.QUICResumeSession || ev.Kind == tls.QUICStoreSession {
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: errDriverSession}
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
