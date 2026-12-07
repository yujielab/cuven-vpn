package cuventransport

import (
	"bufio"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

const (
	ConnectUDPProtocol     = "connect-udp"
	ConnectUDPCapsuleValue = "?1"
	datagramCapsule        = http3.CapsuleType(0)
)

// DatagramWriter is the writable part of an HTTP/3 request stream.
type DatagramWriter interface {
	SendDatagram([]byte) error
	TryWriteAll([]byte) error
}

// ConnectUDPPathForKey returns the CONNECT-UDP request path for one relay key.
// It has the form of an RFC 9298 default template with a key-derived target
// host, so the path names neither Cuven nor the key, and a relay with several
// keys can select the key before it checks the authorization header.
func ConnectUDPPathForKey(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/connect-udp-path"))
	return "/.well-known/masque/udp/" + hex.EncodeToString(mac.Sum(nil)[:12]) + "/443/"
}

// HTTPS3Authorization returns the CONNECT-UDP bearer value for one TLS session.
// The relay key itself is never sent in HTTP headers.
func HTTPS3Authorization(key []byte, state tls.ConnectionState) (string, error) {
	return HTTPS3AuthorizationSession(key, TLSSessionFromState(state))
}

// HTTPS3AuthorizationSession is HTTPS3Authorization for any TLS stack that
// fills a TLSSession (crypto/tls, a persona driver). A session without an
// exporter fails.
func HTTPS3AuthorizationSession(key []byte, s TLSSession) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	material, err := exportHTTPS3Key(s, "EXPORTER-Cuven-HTTP3-Authorization", nil)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(material)
	return "Bearer " + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// EarlyNonceSize is the size of the single-use nonce in an early CONNECT-UDP authorization.
const EarlyNonceSize = 16

const earlyAuthorizationSize = EarlyNonceSize + sha256.Size

var errEarlyAuthorization = errors.New("Cuven CONNECT-UDP early authorization is invalid")

// HTTPS3EarlyAuthorization returns the bearer value for a CONNECT-UDP request sent as 0-RTT data (DESIGN19
// REL-1b 快速恢复连接), where no TLS exporter exists yet: the nonce and an HMAC under a key derived from the relay
// key over the nonce and the request's Cuven-Client value. It authenticates the request but does not bind it to the
// TLS session, and protects nothing against replay by itself: the relay accepts 0-RTT only on a ticket used for early
// data once and within 10 minutes, and each nonce once (its freshness cache), before it starts the session with the
// early codec (NewHTTPS3EarlyCodec). Once the handshake completes, both sides move to the exporter-bound codec
// (Codec.Upgrade), which binds the session to the TLS session. 0-RTT data has no forward secrecy (its keys come from
// the resumption secret). The nonce must be fresh random bytes for every request.
func HTTPS3EarlyAuthorization(key []byte, nonce [EarlyNonceSize]byte, clientHeader string) (string, error) {
	tag, err := earlyTag(key, nonce, clientHeader)
	if err != nil {
		return "", err
	}
	value := make([]byte, 0, earlyAuthorizationSize)
	value = append(append(value, nonce[:]...), tag...)
	return "Bearer " + base64.RawURLEncoding.EncodeToString(value), nil
}

// IsHTTPS3EarlyAuthorization reports whether a bearer value has the early form's length (48 bytes; the 1-RTT form
// has 32). It checks nothing else.
func IsHTTPS3EarlyAuthorization(value string) bool {
	token, ok := strings.CutPrefix(value, "Bearer ")
	return ok && len(token) == base64.RawURLEncoding.EncodedLen(earlyAuthorizationSize)
}

// VerifyHTTPS3EarlyAuthorization checks an early bearer value for the request's Cuven-Client value and returns its
// nonce, which the caller must then accept only once.
func VerifyHTTPS3EarlyAuthorization(key []byte, value, clientHeader string) ([EarlyNonceSize]byte, error) {
	var nonce [EarlyNonceSize]byte
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok || len(token) != base64.RawURLEncoding.EncodedLen(earlyAuthorizationSize) {
		return nonce, errEarlyAuthorization
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != earlyAuthorizationSize {
		return nonce, errEarlyAuthorization
	}
	copy(nonce[:], raw)
	tag, err := earlyTag(key, nonce, clientHeader)
	if err != nil {
		return nonce, err
	}
	if !hmac.Equal(tag, raw[EarlyNonceSize:]) {
		return [EarlyNonceSize]byte{}, errEarlyAuthorization
	}
	return nonce, nil
}

// NewHTTPS3EarlyCodec is NewHTTPS3CodecSession for a CONNECT-UDP request sent as 0-RTT data with
// HTTPS3EarlyAuthorization: its key comes from the relay key, the request's single-use nonce and the stream, not
// from a TLS exporter (none exists before the handshake), so envelopes, the probe first, can travel in the same
// flight. The relay derives it only after accepting the nonce once, so a replayed flight gets nothing new.
func NewHTTPS3EarlyCodec(key []byte, nonce [EarlyNonceSize]byte, streamID quic.StreamID) (*Codec, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	salt := make([]byte, 0, EarlyNonceSize+8)
	salt = binary.BigEndian.AppendUint64(append(salt, nonce[:]...), uint64(streamID))
	derived, err := hkdf.Key(sha256.New, key, salt, "cuven/wireguard-envelope/https3-early", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	c, err := NewCodecVersion(derived, Version3)
	if err != nil {
		return nil, err
	}
	c.upgrade = &codecUpgrade{}
	return c, nil
}

// Upgrade moves an early codec (NewHTTPS3EarlyCodec) to session, the exporter-bound codec of the same request
// (NewHTTPS3CodecSession), once the TLS handshake has completed: from then on it seals with session, and opens with
// session first. An envelope under the early key is still opened in a direction until the peer's first envelope
// under session arrives (the peer may not have upgraded yet; the probe sent as 0-RTT data may be read late), and
// refused after it, so the session's envelopes are bound to the TLS session for the rest of its life. It applies
// to every copy of c (WithSizePolicy), each sealing with its own size policy. It is called once; a later call is
// ignored. An envelope under the early key is refused in any case once earlyKeyGrace has passed since the upgrade.
func (c *Codec) Upgrade(session *Codec) error {
	if c.upgrade == nil || session == nil || session.upgrade != nil {
		return errors.New("cuventransport: Upgrade needs an early codec and a session codec")
	}
	n := *session
	n.now = c.now
	c.upgrade.set(&n) // each copy seals with its own size policy (Codec.upgraded)
	return nil
}

// Upgraded reports whether an early codec has been upgraded (always false for any other codec).
func (c *Codec) Upgraded() bool { return c.upgraded() != nil }

func earlyTag(key []byte, nonce [EarlyNonceSize]byte, clientHeader string) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	derived, err := hkdf.Key(sha256.New, key, nil, "cuven/https3-early-authorization", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	mac := hmac.New(sha256.New, derived)
	mac.Write([]byte("cuven/connect-udp-early"))
	mac.Write(nonce[:])
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(clientHeader)))
	mac.Write(length[:])
	mac.Write([]byte(clientHeader))
	return mac.Sum(nil), nil
}

// NewHTTPS3Codec binds the relay key to one CONNECT-UDP request so its
// version 3 envelopes cannot be reused on another stream or on the raw UDP
// relay.
func NewHTTPS3Codec(key []byte, state tls.ConnectionState, streamID quic.StreamID) (*Codec, error) {
	return NewHTTPS3CodecSession(key, TLSSessionFromState(state), streamID)
}

// NewHTTPS3CodecSession is NewHTTPS3Codec for any TLS stack that fills a
// TLSSession. A session without an exporter fails.
func NewHTTPS3CodecSession(key []byte, s TLSSession, streamID quic.StreamID) (*Codec, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	var stream [8]byte
	binary.BigEndian.PutUint64(stream[:], uint64(streamID))
	material, err := exportHTTPS3Key(s, "EXPORTER-Cuven-HTTP3-WireGuard", stream[:])
	if err != nil {
		return nil, err
	}
	derived, err := hkdf.Key(sha256.New, key, material, "cuven/wireguard-envelope/https3", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return NewCodecVersion(derived, Version3)
}

// TLSSessionFromQUIC returns the exporter view of a QUIC connection's TLS
// session, with the exporter of whichever TLS stack ran the handshake
// (crypto/tls or a persona driver, quic-go patch 7). Without one it has none
// and every Cuven exporter use fails.
func TLSSessionFromQUIC(s quic.ConnectionState) TLSSession {
	session := TLSSessionFromState(s.TLS)
	session.ExportKeyingMaterial = s.ExportKeyingMaterial
	return session
}

var errHTTPS3Session = errors.New("Cuven CONNECT-UDP requires an authenticated HTTP/3 TLS session")

func exportHTTPS3Key(s TLSSession, label string, context []byte) ([]byte, error) {
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != http3.NextProtoH3 ||
		s.ExportKeyingMaterial == nil {
		return nil, errHTTPS3Session
	}
	material, err := s.ExportKeyingMaterial(label, context, KeySize)
	if err != nil {
		return nil, err
	}
	if len(material) != KeySize {
		clear(material)
		return nil, errHTTPS3Session
	}
	return material, nil
}

// SendConnectUDP sends a context-zero HTTP Datagram. If path MTU is too small,
// it uses a DATAGRAM capsule on the same request stream. Calls on one stream
// must be serialized so writes to the capsule stream cannot interleave. A
// capsule the stream's flow control has no room for is dropped (best-effort
// UDP semantics) and SendConnectUDP returns nil; SendConnectUDPPath reports it.
func SendConnectUDP(stream DatagramWriter, envelope []byte) error {
	_, err := SendConnectUDPPath(stream, envelope)
	return err
}

// SendPath is the way SendConnectUDPPath sent an envelope.
type SendPath uint8

const (
	// SentDatagram: one QUIC DATAGRAM (or an error from it).
	SentDatagram SendPath = iota
	// SentCapsule: a DATAGRAM capsule on the request stream, because the
	// envelope did not fit the datagram room.
	SentCapsule
	// DroppedCapsule: the envelope needed a capsule and the stream's flow
	// control (the peer's receive window) had no room for it, so it was
	// dropped; the error is nil.
	DroppedCapsule
)

// SendConnectUDPPath is SendConnectUDP, reporting how the envelope went, so
// callers can count capsules and capsules dropped under flow control.
const (
	capsuleHeaderSize    = 3 // One-byte type and at most two bytes for length.
	connectUDPBufferSize = capsuleHeaderSize + 1 + MaxDatagramSize
)

var connectUDPBuffers = sync.Pool{New: func() any { return new([connectUDPBufferSize]byte) }}

func SendConnectUDPPath(stream DatagramWriter, envelope []byte) (SendPath, error) {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return SentDatagram, errFrame
	}
	// A pooled buffer (CPU per GB): an array here escapes through DatagramWriter and costs an allocation and a
	// clear per packet. http3 copies the datagram before SendDatagram returns, and TryWriteAll before it returns.
	datagram := connectUDPBuffers.Get().(*[connectUDPBufferSize]byte)
	defer connectUDPBuffers.Put(datagram)
	data := datagram[capsuleHeaderSize : capsuleHeaderSize+1+copy(datagram[capsuleHeaderSize+1:], envelope)]
	err := stream.SendDatagram(data)
	// errors.AsType: errors.As's target would move to the heap on every datagram.
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); !tooLarge {
		return SentDatagram, err
	}
	capsule := quicvarint.Append(datagram[:0], uint64(datagramCapsule))
	capsule = quicvarint.Append(capsule, uint64(len(data)))
	capsule = append(capsule, data...)
	err = stream.TryWriteAll(capsule)
	if errors.Is(err, quic.ErrWouldBlock) {
		return DroppedCapsule, nil // Preserve best-effort UDP semantics under flow-control pressure.
	}
	return SentCapsule, err
}

func ParseConnectUDPDatagram(data []byte) ([]byte, bool) {
	contextID, prefix, err := quicvarint.Parse(data)
	if err != nil || contextID != 0 || len(data) == prefix || len(data)-prefix > MaxDatagramSize {
		return nil, false
	}
	return data[prefix:], true
}

// BufferedCapsules (Solomon push, CPU per GB; on by default): capsule streams are read through a bufio.Reader, so
// the capsule parser's varints (read byte by byte otherwise) and payload cost one stream read per buffer fill
// instead of about five per capsule. On net/http's HTTP/2 server each read is a channel round trip and a flow
// control update (TestPerfRelayCost, TCP carrier).
var BufferedCapsules = true

const capsuleReadBuffer = 64 << 10

// CapsuleReader returns r as the capsule parser should read it: buffered when BufferedCapsules is on.
func CapsuleReader(r io.Reader) io.Reader {
	if !BufferedCapsules {
		return r
	}
	return bufio.NewReaderSize(r, capsuleReadBuffer)
}

// ReadConnectUDPCapsule reads the next context-zero DATAGRAM capsule into scratch.
// The scratch buffer must be at least MaxDatagramSize bytes long.
func ReadConnectUDPCapsule(parser *http3.CapsuleParser, scratch []byte) ([]byte, error) {
	for {
		kind, payload, err := parser.Next()
		if err != nil {
			return nil, err
		}
		if payload.Remaining() > MaxDatagramSize+8 {
			return nil, errFrame
		}
		if kind == datagramCapsule {
			id, err := quicvarint.Read(payload)
			if err != nil {
				return nil, err
			}
			if id == 0 {
				length := int(payload.Remaining())
				if length == 0 || length > MaxDatagramSize || length > len(scratch) {
					return nil, errFrame
				}
				_, err := io.ReadFull(payload, scratch[:length])
				return scratch[:length], err
			}
		}
		if err := payload.Discard(); err != nil {
			return nil, err
		}
	}
}
