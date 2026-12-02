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

// TCPCarrierWindow is the HTTP/2 flow-control window, per stream and per
// connection, that each end of the TCP carrier grants for what it receives:
// the relay for uploads, the client for downloads. The carrier is one stream,
// so one window per round trip is its ceiling: 8 MiB is 224 Mbit/s at 300 ms,
// where the Go server's default of 1 MiB allowed 28 Mbit/s. It also bounds
// what one connection can hold unread in memory, which matters to the iOS
// extension and to a relay with hundreds of connections. Windows are
// announced in SETTINGS and WINDOW_UPDATE, so ends with other windows keep
// working; only the values change, not the frames or their sizes.
const TCPCarrierWindow = 8 << 20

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
