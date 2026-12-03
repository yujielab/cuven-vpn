//go:build cuvenstageb

package chrometls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

// DESIGN14 P1 stage B on QUIC: the persona's QUIC hello on Cuven's own TLS
// stack, driven by quic-go patch 7. Unlike the uTLS driver it reports the
// negotiated group and supports QUICOptions.ClientRandom (the Mirage token).
// Experimental: QUICOptions.StageB selects it.

func stageBDriver(o QUICOptions) func(*tls.Config) (quic.ClientTLSDriver, error) {
	return func(conf *tls.Config) (quic.ClientTLSDriver, error) {
		p, err := o.persona()
		if err != nil || p.Validate() != nil {
			return nil, errQUICPersona
		}
		config := &cuventls.Config{
			ServerName:    conf.ServerName,
			RootCAs:       o.RootCAs,
			MinVersion:    cuventls.VersionTLS13,
			NextProtos:    []string{"h3"},
			HelloTemplate: TemplateFor(&p.QUIC, cryptoRandom),
			ClientRandom:  o.ClientRandom,
		}
		for _, e := range p.QUIC.Extensions {
			if e.Type == "supported_groups" {
				for _, g := range e.Groups {
					if !cuventls.IsGREASE(g) {
						config.CurvePreferences = append(config.CurvePreferences, cuventls.CurveID(g))
					}
				}
			}
		}
		if cache, ok := o.StageBCache.(cuventls.ClientSessionCache); ok && cache != nil {
			config.ClientSessionCache = cache
		}
		if len(o.Pin) != 0 {
			pin := bytes.Clone(o.Pin)
			pinErr := o.PinError
			if pinErr == nil {
				pinErr = errCertificatePin
			}
			config.RootCAs = nil
			config.InsecureSkipVerify = true
			config.VerifyConnection = func(state cuventls.ConnectionState) error {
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
		return &cuvenQUICDriver{conn: cuventls.QUICClient(&cuventls.QUICConfig{TLSConfig: config})}, nil
	}
}

type cuvenQUICDriver struct{ conn *cuventls.QUICConn }

func cuvenError(err error) error {
	if a, ok := errors.AsType[cuventls.AlertError](err); ok {
		return fmt.Errorf("%w%.0w", err, tls.AlertError(a))
	}
	return err
}

func (d *cuvenQUICDriver) Start(ctx context.Context) error { return cuvenError(d.conn.Start(ctx)) }

func (d *cuvenQUICDriver) SetTransportParameters(p []byte) { d.conn.SetTransportParameters(p) }

func (d *cuvenQUICDriver) Close() error { return d.conn.Close() }

func (d *cuvenQUICDriver) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	var l cuventls.QUICEncryptionLevel
	switch level {
	case tls.QUICEncryptionLevelInitial:
		l = cuventls.QUICEncryptionLevelInitial
	case tls.QUICEncryptionLevelHandshake:
		l = cuventls.QUICEncryptionLevelHandshake
	case tls.QUICEncryptionLevelApplication:
		l = cuventls.QUICEncryptionLevelApplication
	default:
		return errQUICPersona
	}
	return cuvenError(d.conn.HandleData(l, data))
}

func (d *cuvenQUICDriver) NextEvent() tls.QUICEvent {
	ev := d.conn.NextEvent()
	out := tls.QUICEvent{Suite: ev.Suite, Data: bytes.Clone(ev.Data)}
	switch ev.Level {
	case cuventls.QUICEncryptionLevelEarly:
		out.Level = tls.QUICEncryptionLevelEarly
	case cuventls.QUICEncryptionLevelHandshake:
		out.Level = tls.QUICEncryptionLevelHandshake
	case cuventls.QUICEncryptionLevelApplication:
		out.Level = tls.QUICEncryptionLevelApplication
	default:
		out.Level = tls.QUICEncryptionLevelInitial
	}
	switch ev.Kind {
	case cuventls.QUICNoEvent:
		out.Kind = tls.QUICNoEvent
	case cuventls.QUICSetReadSecret:
		out.Kind = tls.QUICSetReadSecret
	case cuventls.QUICSetWriteSecret:
		out.Kind = tls.QUICSetWriteSecret
	case cuventls.QUICWriteData:
		out.Kind = tls.QUICWriteData
	case cuventls.QUICTransportParameters:
		out.Kind = tls.QUICTransportParameters
	case cuventls.QUICTransportParametersRequired:
		out.Kind = tls.QUICTransportParametersRequired
	case cuventls.QUICHandshakeDone:
		out.Kind = tls.QUICHandshakeDone
	case cuventls.QUICErrorEvent:
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: cuvenError(ev.Err)}
	default:
		// No 0-RTT is offered and session events are off.
		return tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: errQUICPersona}
	}
	return out
}

func (d *cuvenQUICDriver) ConnectionState() tls.ConnectionState {
	s := d.conn.ConnectionState()
	return tls.ConnectionState{
		Version: s.Version, HandshakeComplete: s.HandshakeComplete, DidResume: s.DidResume,
		CipherSuite: s.CipherSuite, CurveID: tls.CurveID(s.CurveID), NegotiatedProtocol: s.NegotiatedProtocol,
		ServerName: s.ServerName, PeerCertificates: s.PeerCertificates, VerifiedChains: s.VerifiedChains,
	}
}

func (d *cuvenQUICDriver) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	s := d.conn.ConnectionState()
	if !s.HandshakeComplete {
		return nil, errQUICPersona
	}
	return s.ExportKeyingMaterial(label, context, length)
}

// ServerQUICDrivers returns a factory of quic-go server TLS drivers (patch
// 16) running cuventls with config, for the relay. The configuration is
// copied once, so all connections share its session ticket keys. No driver
// accepts 0-RTT (session events are off).
func ServerQUICDrivers(config *cuventls.Config) func() quic.ServerTLSDriver {
	config = config.Clone()
	config.MinVersion = cuventls.VersionTLS13
	return func() quic.ServerTLSDriver {
		return &cuvenQUICServerDriver{cuvenQUICDriver{conn: cuventls.QUICServer(&cuventls.QUICConfig{TLSConfig: config})}}
	}
}

type cuvenQUICServerDriver struct{ cuvenQUICDriver }

func (d *cuvenQUICServerDriver) SendSessionTicket(earlyData bool, extra [][]byte) error {
	return cuvenError(d.conn.SendSessionTicket(cuventls.QUICSessionTicketOptions{EarlyData: false, Extra: extra}))
}
