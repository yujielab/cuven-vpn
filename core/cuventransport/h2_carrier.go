package cuventransport

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"

	"github.com/quic-go/quic-go/quicvarint"
)

// h2Protocol is the ALPN protocol of HTTP/2 over TLS.
const h2Protocol = "h2"

// TCPCarrierWindow is the HTTP/2 flow-control window, per stream and per connection, that the client grants the
// relay for downloads on the TCP carrier. The carrier is one stream, so one window per round trip is its download
// ceiling: 4 MiB is 168 Mbit/s at 200 ms and 112 Mbit/s at 300 ms, above the bandwidth-delay product of a
// 100 Mbit/s, 200 ms path (2.5 MB). It is also the largest buffer a relay can fill in the iOS extension.
//
// Measured (wg perf harness, TCP carrier, downstream, 20 and 100 Mbit/s at 80 and 200 ms, three runs each, handoff
// edge.md): the measurement cannot separate 2, 4 and 8 MiB (the same goodput within run-to-run spread on every
// path; the harness could not saturate the 100 Mbit/s × 200 ms path). 4 MiB is chosen on the BDP margin (2.5 MB at
// 100 Mbit/s × 200 ms) and the extension's memory.
//
// Windows are announced in SETTINGS and WINDOW_UPDATE, so ends with other windows keep working; only the values
// change, not the frames or their sizes.
const TCPCarrierWindow = 4 << 20

// HostTCPWindow is the HTTP/2 receive window of TCP clients that do not run in the iOS extension's memory
// (chrometls.NewHTTP2ClientConnWindow): the speed test, whose own window must not limit what it measures, and chain
// mode's relay-to-relay carrier (carrierdial). The relay's own 8 MiB. The extension's TCP carrier, enrollment and the
// PQ side request keep TCPCarrierWindow (NewHTTP2ClientConn).
const HostTCPWindow = relayCarrierWindow

// relayCarrierWindow is the relay's own HTTP/2 receive window on a TCP port with the carrier (uploads): unchanged
// at 8 MiB, which the relay announces to every connection when the persona is off (pinned in testdata/persona/
// off*.json) and raises an authorized carrier to with h2lite. Relay memory is bounded separately (decoyBodyBudget,
// the admission limits).
const relayCarrierWindow = 8 << 20

// TLSSession is the part of a TLS connection's state the Cuven exporters
// need. crypto/tls and uTLS fill it alike (TLSSessionFromState,
// chrometls.Session).
type TLSSession struct {
	Version              uint16
	NegotiatedProtocol   string
	HandshakeComplete    bool
	ExportKeyingMaterial func(label string, context []byte, length int) ([]byte, error)
}

// TLSSessionFromState returns the exporter view of a crypto/tls connection.
func TLSSessionFromState(s tls.ConnectionState) TLSSession {
	return TLSSession{
		Version:              s.Version,
		NegotiatedProtocol:   s.NegotiatedProtocol,
		HandshakeComplete:    s.HandshakeComplete,
		ExportKeyingMaterial: s.ExportKeyingMaterial,
	}
}

// StreamPathForKey returns the path of the HTTP/2 carrier request for one
// relay key. It names neither Cuven nor the key, and lets a relay with several
// keys select the key before it checks the authorization header.
func StreamPathForKey(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/h2-stream-path"))
	return "/" + hex.EncodeToString(mac.Sum(nil)[:12])
}

// HTTPS2Authorization returns the bearer value of the HTTP/2 carrier request
// for one TLS session. The relay key itself is never sent.
func HTTPS2Authorization(key []byte, s TLSSession) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	material, err := exportHTTPS2Key(s, "EXPORTER-Cuven-H2-Authorization")
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(material)
	return "Bearer " + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// NewHTTPS2Codec binds the relay key to one TLS connection, so its version 3
// envelopes cannot be reused on another connection, on HTTP/3 or on the raw
// UDP relay. A relay admits one carrier stream per connection, so the stream
// is not bound.
func NewHTTPS2Codec(key []byte, s TLSSession) (*Codec, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	material, err := exportHTTPS2Key(s, "EXPORTER-Cuven-H2-WireGuard")
	if err != nil {
		return nil, err
	}
	derived, err := hkdf.Key(sha256.New, key, material, "cuven/wireguard-envelope/h2", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return NewCodecVersion(derived, Version3)
}

func exportHTTPS2Key(s TLSSession, label string) ([]byte, error) {
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != h2Protocol || s.ExportKeyingMaterial == nil {
		return nil, errors.New("Cuven HTTP/2 carrier requires an authenticated TLS 1.3 session with ALPN h2")
	}
	return s.ExportKeyingMaterial(label, nil, KeySize)
}

// appendDatagramCapsule appends envelope as an RFC 9297 DATAGRAM capsule with
// context ID 0, the framing of the HTTP/2 carrier in both directions.
func appendDatagramCapsule(dst, envelope []byte) []byte {
	dst = quicvarint.Append(dst, uint64(datagramCapsule))
	dst = quicvarint.Append(dst, uint64(1+len(envelope)))
	dst = append(dst, 0) // Context ID.
	return append(dst, envelope...)
}
