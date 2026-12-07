package cuventransport

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/chacha20poly1305"
)

// Envelope v4 (docs/roadmap/ENVELOPE-V4.md, NEG ev4): for the HTTPS/3 and TCP carriers only, under a key unique per
// (TLS session, request, direction).
//
//	counter 4 (low 32 bits, big endian) | AEAD( payload | kind 1 | zero padding ) | tag 16
//
// The AEAD is AES-256-GCM with a subkey per 2^23 counter values (its confidentiality limit), or ChaCha20-Poly1305
// when the client lacks hardware AES, chosen once per key. The nonce is 4 zero bytes ‖ the 64-bit counter. The
// receiver rebuilds the counter as QUIC rebuilds packet numbers, keeps an 8192-envelope window, and strips trailing
// zeros: the last non-zero byte is the kind (kinds start at 1). The overhead is a constant 21 B for any padding.

const (
	// Version4 is the lighter envelope inside an authenticated carrier. Only NewHTTPS3CodecV4 and
	// NewHTTPS2CodecV4 make one.
	Version4 Version = 4

	v4CounterSize = 4
	v4Overhead    = v4CounterSize + 1 + 16
	v4NonceSize   = 12
	v4EpochBits   = 23 // AES-GCM: about 2^23 envelopes per key (RFC 9001 §6.6)
	v4Window      = 8192
	v4MaxCounter  = 1 << 62
	// V4DesyncFailures consecutive failed opens make the carrier close the request and open a new one (§4.3).
	V4DesyncFailures = 1024
	// V4RequestsPerConnection bounds the v4 requests (distinct r values) one TCP connection may make (R3).
	V4RequestsPerConnection = 8
	// v4RequestValueSize is r, the per-request value of a TCP v4 bearer.
	v4RequestValueSize = 16
)

var (
	errV4Exhausted = errors.New("Cuven envelope v4 counter exhausted")
	// ErrV4Replay is an envelope below the window or already seen: dropped, not a failed open.
	ErrV4Replay = errors.New("Cuven envelope v4 replay")
	// ErrV4Malformed is an authenticated plaintext without a kind byte: dropped, not a failed open.
	ErrV4Malformed = errors.New("Cuven envelope v4 malformed")
	errV4Request   = errors.New("Cuven HTTP/2 v4 authorization is invalid or repeated")
)

// v4State is the sender and receiver state of one (key, direction). It lives on the heap, and every copy of a codec
// points to the same one (Codec.WithSizePolicy, Upgrade and the carriers copy codecs by value), so copies share one
// counter and never reuse a nonce.
type v4State struct {
	base   [KeySize]byte // HKDF input of the epoch subkeys
	chacha bool
	strict bool // TCP: in order, so each counter must exceed the highest (gaps allowed: queues drop sealed envelopes)

	next atomic.Uint64 // the next counter to seal

	// Sender fast path (V4FastPath): the epoch AEAD the last seal used, read without the mutex, and the following
	// epoch's AEAD derived ahead of the 2^23 boundary so the boundary costs a pointer swap, not an HKDF.
	sendCur  atomic.Pointer[v4Epoch]
	sendNext atomic.Pointer[v4Epoch]

	mu       sync.Mutex
	epochs   [2]v4Epoch // the current and previous subkey, for reordering across an epoch boundary
	highest  uint64     // the highest authenticated counter, valid once seen
	seen     bool
	window   [v4Window / 64]uint64
	failures int // consecutive failed opens
	// openNonce is openV4's nonce buffer (bytes 0–3 stay zero).
	openNonce [v4NonceSize]byte
}

type v4Epoch struct {
	n    uint64
	aead cipher.AEAD
	ok   bool
}

// aead returns the AEAD of the epoch of counter n. Called with s.mu held.
func (s *v4State) aead(n uint64) (cipher.AEAD, error) {
	epoch := n >> v4EpochBits
	if s.chacha {
		epoch = 0 // ChaCha20-Poly1305 has no practical confidentiality limit
	}
	for _, e := range s.epochs {
		if e.ok && e.n == epoch {
			return e.aead, nil
		}
	}
	a, err := s.derive(epoch)
	if err != nil {
		return nil, err
	}
	// Keep the newer of the two cached epochs; replace the older.
	slot := 0
	if s.epochs[0].ok && (!s.epochs[1].ok || s.epochs[0].n > s.epochs[1].n) {
		slot = 1
	}
	s.epochs[slot] = v4Epoch{n: epoch, aead: a, ok: true}
	return a, nil
}

// derive builds the AEAD of one epoch from the HKDF subkey. It reads only s.base and s.chacha, which never change, so
// it needs no lock. The AEADs are the stdlib AES-GCM (hardware AES assembly on amd64 and arm64) and x/crypto
// ChaCha20-Poly1305 (assembly on amd64 and arm64); both are safe for concurrent use.
func (s *v4State) derive(epoch uint64) (cipher.AEAD, error) {
	var info [8]byte
	binary.BigEndian.PutUint64(info[:], epoch)
	sub, err := hkdf.Key(sha256.New, s.base[:], nil, "cuven/v4/epoch"+string(info[:]), KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(sub)
	if s.chacha {
		return chacha20poly1305.New(sub)
	}
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// epochOf is the epoch of counter n.
func (s *v4State) epochOf(n uint64) uint64 {
	if s.chacha {
		return 0 // ChaCha20-Poly1305 has no practical confidentiality limit
	}
	return n >> v4EpochBits
}

// sealAEAD is the sender's AEAD for counter n (V4FastPath). The common case is one atomic load and a compare; an
// epoch change promotes the precomputed next epoch and derives the one after it. Counters are taken in order from
// s.next, but goroutines may arrive out of order across a boundary, so a miss on an older epoch falls back to the
// locked cache, which keeps the previous epoch too.
func (s *v4State) sealAEAD(n uint64) (cipher.AEAD, error) {
	epoch := s.epochOf(n)
	if e := s.sendCur.Load(); e != nil && e.n == epoch {
		return e.aead, nil
	}
	if e := s.sendNext.Load(); e != nil && e.n == epoch {
		s.sendCur.Store(e)
		s.prepareNext(epoch + 1)
		return e.aead, nil
	}
	s.mu.Lock()
	a, err := s.aead(n)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if cur := s.sendCur.Load(); cur == nil || cur.n < epoch {
		s.sendCur.Store(&v4Epoch{n: epoch, aead: a, ok: true})
		s.prepareNext(epoch + 1)
	}
	return a, nil
}

// prepareNext derives the AEAD of epoch ahead of time, once, off the sealing goroutine (AES-GCM only).
func (s *v4State) prepareNext(epoch uint64) {
	if s.chacha {
		return
	}
	if e := s.sendNext.Load(); e != nil && e.n >= epoch {
		return
	}
	go func() {
		a, err := s.derive(epoch)
		if err != nil {
			return // sealAEAD derives it on demand instead
		}
		next := &v4Epoch{n: epoch, aead: a, ok: true}
		for {
			old := s.sendNext.Load()
			if old != nil && old.n >= epoch {
				return
			}
			if s.sendNext.CompareAndSwap(old, next) {
				return
			}
		}
	}()
}

// newV4Codec makes a version 4 codec from derived, the per-(session, request) key material.
// The AEAD choice is part of the HKDF info, so two ends that disagree on it derive different keys and fail at the
// first envelope instead of decrypting under different ciphers (R3).
func newV4Codec(derived []byte, chacha, strict bool) (*Codec, error) {
	c := &Codec{version: Version4}
	aead := "aes-256-gcm/"
	if chacha {
		aead = "chacha20-poly1305/"
	}
	for direction, label := range []string{"client-to-server", "server-to-client"} {
		base, err := hkdf.Key(sha256.New, derived, nil, "cuven/wireguard-envelope/v4/"+aead+label, KeySize)
		if err != nil {
			return nil, err
		}
		s := &v4State{chacha: chacha, strict: strict}
		copy(s.base[:], base)
		clear(base)
		c.v4[direction] = s
	}
	return c, nil
}

// Overhead is the envelope overhead of the codec's version: 21 B for version 4, 47 B for version 3.
func (c *Codec) Overhead() int {
	if n := c.upgraded(); n != nil {
		return n.Overhead()
	}
	switch c.version {
	case Version4:
		return v4Overhead
	case Version3:
		return v3Overhead
	default:
		return Overhead
	}
}

// SplitPiece is SplitPiece for this codec's overhead: the largest Split piece whose sealed envelope fits room.
func (c *Codec) SplitPiece(room int) int {
	return min(room-c.Overhead()-SplitHeader, SplitMaxMessage/SplitCount)
}

func (c *Codec) sealV4(direction Direction, kind Kind, payload []byte, maxWire int) ([]byte, error) {
	minWire := len(payload) + v4Overhead
	maxWire = min(max(maxWire, minWire), MaxDatagramSize)
	size := clampWire(c.sizePolicy().TargetSize(direction, policyKind(kind), minWire, maxWire), minWire, maxWire)
	return c.sealV4Size(direction, kind, payload, size)
}

// sealV4Size seals payload into an envelope of exactly size bytes, in [len(payload)+21, MaxDatagramSize]. Every
// call takes one counter value, whatever happens to the envelope afterwards (rule (a)).
func (c *Codec) sealV4Size(direction Direction, kind Kind, payload []byte, size int) ([]byte, error) {
	s := c.v4[direction]
	n := s.next.Add(1) - 1
	if n >= v4MaxCounter {
		return nil, errV4Exhausted
	}
	if V4FastPath {
		return sealV4Fast(s, n, kind, payload, size)
	}
	s.mu.Lock()
	a, err := s.aead(n)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	packet := make([]byte, size, size+v4NonceSize)
	sealV4Into(a, n, kind, payload, packet)
	return packet[:size:size], nil
}

// sealV4Into seals in place into packet, which is the whole envelope (len(packet) is its size): the plaintext is
// written where the ciphertext goes and the AEAD encrypts over it, so no scratch plaintext is allocated (COST-1).
// The bytes are those of the former copy-then-seal path. The nonce is built in packet's spare capacity when it has
// v4NonceSize bytes (it would otherwise escape through the AEAD interface: one more allocation).
func sealV4Into(a cipher.AEAD, n uint64, kind Kind, payload, packet []byte) {
	binary.BigEndian.PutUint32(packet, uint32(n))
	plain := packet[v4CounterSize : len(packet)-a.Overhead()]
	copy(plain, payload)
	plain[len(payload)] = byte(kind)
	clear(plain[len(payload)+1:]) // padding is zero
	var nonce []byte
	if cap(packet)-len(packet) >= v4NonceSize {
		nonce = packet[len(packet) : len(packet)+v4NonceSize]
	} else {
		nonce = make([]byte, v4NonceSize)
	}
	clear(nonce[:4])
	binary.BigEndian.PutUint64(nonce[4:], n)
	a.Seal(packet[:v4CounterSize], nonce, plain, nil)
}

// sealV4SizeInto is sealV4Size into out (len(out) is the size).
func (c *Codec) sealV4SizeInto(direction Direction, kind Kind, payload, out []byte) error {
	s := c.v4[direction]
	n := s.next.Add(1) - 1
	if n >= v4MaxCounter {
		return errV4Exhausted
	}
	var a cipher.AEAD
	var err error
	if V4FastPath {
		a, err = s.sealAEAD(n) // the lock-free epoch AEAD
	} else {
		s.mu.Lock()
		a, err = s.aead(n)
		s.mu.Unlock()
	}
	if err != nil {
		return err
	}
	sealV4Into(a, n, kind, payload, out)
	return nil
}

// V4FastPath selects the envelope v4 crypto fast path: a lock-free epoch AEAD for sealing with the next epoch
// derived ahead, sealing in place in the one output buffer (no plaintext copy or second allocation), and opening
// with the AEAD outside the state mutex (the window check and mark stay under it). The wire format is the same
// either way. false is the previous path, kept as the A/B control arm.
var V4FastPath = true

// sealV4Fast is sealV4Size's body on the fast path: one allocation, the plaintext built where the ciphertext goes.
func sealV4Fast(s *v4State, n uint64, kind Kind, payload []byte, size int) ([]byte, error) {
	a, err := s.sealAEAD(n)
	if err != nil {
		return nil, err
	}
	plainEnd := size - a.Overhead()
	// The nonce lives in the buffer's spare capacity past the envelope, so it does not escape into a second
	// allocation through the interface call; Seal writes only packet[:size].
	buf := make([]byte, size+v4NonceSize) // zeroed: the padding and the nonce's leading zeros
	packet, nonce := buf[:size], buf[size:]
	binary.BigEndian.PutUint32(packet, uint32(n))
	copy(packet[v4CounterSize:], payload)
	packet[v4CounterSize+len(payload)] = byte(kind)
	binary.BigEndian.PutUint64(nonce[4:], n)
	// In place: the ciphertext overwrites the plaintext exactly (dst = packet[:4], plaintext = packet[4:plainEnd]).
	out := a.Seal(packet[:v4CounterSize], nonce, packet[v4CounterSize:plainEnd], nil)
	return out[:size:size], nil
}

// openV4Fast is openV4 with the AEAD outside the mutex: decode and the window check under the lock, the open
// without it (concurrent opens of one direction run in parallel), then the window check again and the mark under
// the lock, since the window may have moved meanwhile.
func (c *Codec) openV4Fast(direction Direction, dst, packet []byte) (Kind, []byte, error) {
	s := c.v4[direction]
	if len(packet) < v4CounterSize+16 || len(packet) > MaxDatagramSize {
		return 0, nil, errFrame
	}
	s.mu.Lock()
	n := s.decode(binary.BigEndian.Uint32(packet))
	if s.stale(n) {
		s.mu.Unlock()
		return 0, nil, ErrV4Replay
	}
	a, err := s.aead(n)
	s.mu.Unlock()
	if err != nil {
		return 0, nil, err
	}
	nonce := v4Nonces.Get().(*[v4NonceSize]byte) // pooled: a stack nonce escapes through the interface call
	binary.BigEndian.PutUint64(nonce[4:], n)
	out, err := a.Open(dst, nonce[:], packet[v4CounterSize:], nil)
	v4Nonces.Put(nonce)
	s.mu.Lock()
	if err != nil {
		s.failures++
		s.mu.Unlock()
		return 0, nil, errFrame
	}
	s.failures = 0
	if s.stale(n) || !s.mark(n) {
		s.mu.Unlock()
		clear(out[len(dst):])
		return 0, nil, ErrV4Replay
	}
	s.mu.Unlock()
	plain := out[len(dst):]
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	if end == 0 {
		return 0, nil, ErrV4Malformed
	}
	kind := Kind(plain[end-1])
	size := end - 1
	if !validPayload(direction, kind, size) {
		clear(plain)
		return 0, nil, errFrame
	}
	clear(plain[size:])
	return kind, out[:len(dst)+size], nil
}

var v4Nonces = sync.Pool{New: func() any { return new([v4NonceSize]byte) }} // first 4 bytes stay zero

// stale reports whether counter n is a replay before opening: at or below the highest on an in-order (TCP) state,
// or below the window. Called with s.mu held.
func (s *v4State) stale(n uint64) bool {
	if !s.seen {
		return false
	}
	return (s.strict && n <= s.highest) || n+v4Window <= s.highest
}

// openV4 opens one envelope. A window drop (ErrV4Replay) or a malformed plaintext (ErrV4Malformed) is not a failed
// open; any other error is, and V4DesyncFailures of them in a row make Desynced true.
func (c *Codec) openV4(direction Direction, dst, packet []byte) (Kind, []byte, error) {
	if V4FastPath {
		return c.openV4Fast(direction, dst, packet)
	}
	s := c.v4[direction]
	if len(packet) < v4CounterSize+16 || len(packet) > MaxDatagramSize { // an empty plaintext is malformed, below
		return 0, nil, errFrame
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.decode(binary.BigEndian.Uint32(packet))
	if s.strict && s.seen && n <= s.highest {
		// TCP is in order, so a counter at or below the highest is a replay. A gap is allowed: the senders seal
		// before queueing, and a full queue drops sealed envelopes (R3).
		return 0, nil, ErrV4Replay
	}
	if s.seen && n+v4Window <= s.highest {
		return 0, nil, ErrV4Replay
	}
	a, err := s.aead(n)
	if err != nil {
		return 0, nil, err
	}
	nonce := s.openNonce[:] // under s.mu; a stack array would escape through the AEAD interface
	binary.BigEndian.PutUint64(nonce[4:], n)
	out, err := a.Open(dst, nonce, packet[v4CounterSize:], nil)
	if err != nil {
		s.failures++
		return 0, nil, errFrame
	}
	s.failures = 0
	if !s.mark(n) {
		clear(out[len(dst):])
		return 0, nil, ErrV4Replay
	}
	plain := out[len(dst):]
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	if end == 0 {
		return 0, nil, ErrV4Malformed
	}
	kind := Kind(plain[end-1])
	size := end - 1
	if !validPayload(direction, kind, size) {
		clear(plain)
		return 0, nil, errFrame
	}
	clear(plain[size:])
	return kind, out[:len(dst)+size], nil
}

// expected is the next counter in order. Called with s.mu held.
func (s *v4State) expected() uint64 {
	if s.seen {
		return s.highest + 1
	}
	return 0
}

// decode rebuilds a counter from its low 32 bits around the highest authenticated one (RFC 9000 §A.3). Called with
// s.mu held.
func (s *v4State) decode(truncated uint32) uint64 {
	const win, hwin, mask = uint64(1) << 32, uint64(1) << 31, uint64(1)<<32 - 1
	expected := s.expected()
	candidate := expected&^mask | uint64(truncated)
	switch {
	case candidate+hwin <= expected && candidate < v4MaxCounter-win:
		candidate += win
	case candidate > expected+hwin && candidate >= win:
		candidate -= win
	}
	return candidate
}

// mark records n as seen after a successful open and reports whether it was new; only then does the decode reference
// move (rule (e)). Called with s.mu held.
func (s *v4State) mark(n uint64) bool {
	bit := func(n uint64) (int, uint64) { return int(n/64) % len(s.window), 1 << (n % 64) }
	if !s.seen || n > s.highest {
		if s.seen && n-s.highest < v4Window {
			for m := s.highest + 1; m <= n; m++ {
				i, b := bit(m)
				s.window[i] &^= b
			}
		} else {
			clear(s.window[:])
		}
		s.highest, s.seen = n, true
	} else {
		i, b := bit(n)
		if s.window[i]&b != 0 {
			return false
		}
	}
	i, b := bit(n)
	s.window[i] |= b
	return true
}

// Desynced reports whether V4DesyncFailures envelopes in a row failed to open in direction: the carrier then closes
// the request and opens a new one, with a fresh key and counter.
func (c *Codec) Desynced(direction Direction) bool {
	if n := c.upgraded(); n != nil { // an early session upgraded to v4 (REL-1b)
		return n.Desynced(direction)
	}
	if c.version != Version4 || direction > ServerToClient {
		return false
	}
	s := c.v4[direction]
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures >= V4DesyncFailures
}

// NewHTTPS3CodecV4Session is the version 4 codec of one CONNECT-UDP request: the HTTP/3 exporter with the request
// stream as context, as NewHTTPS3CodecSession, under the v4 label.
func NewHTTPS3CodecV4Session(key []byte, s TLSSession, streamID uint64, chacha bool) (*Codec, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	var stream [8]byte
	binary.BigEndian.PutUint64(stream[:], streamID)
	material, err := exportHTTPS3Key(s, "EXPORTER-Cuven-HTTP3-WireGuard", stream[:])
	if err != nil {
		return nil, err
	}
	defer clear(material)
	derived, err := hkdf.Key(sha256.New, key, material, "cuven/wireguard-envelope/v4", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return newV4Codec(derived, chacha, false)
}

// HTTPS2AuthorizationV4 returns a TCP carrier bearer for a v4 request: base64url(r ‖ HMAC(relay key,
// "cuven/h2-auth/v4" ‖ exporter ‖ r)) with a fresh random r, the shape and length of REL-1b's early authorization.
func HTTPS2AuthorizationV4(key []byte, s TLSSession) (string, error) {
	var r [v4RequestValueSize]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	mac, err := h2V4MAC(key, s, r)
	if err != nil {
		return "", err
	}
	return "Bearer " + base64.RawURLEncoding.EncodeToString(append(r[:], mac...)), nil
}

func h2V4MAC(key []byte, s TLSSession, r [v4RequestValueSize]byte) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	material, err := exportHTTPS2Key(s, "EXPORTER-Cuven-H2-Authorization")
	if err != nil {
		return nil, err
	}
	defer clear(material)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/h2-auth/v4"))
	mac.Write(material)
	mac.Write(r[:])
	return mac.Sum(nil), nil
}

// V4Requests is the set of request values r one TLS connection has used for v4 (relay side). It holds at most
// V4RequestsPerConnection and never evicts. It is safe for concurrent use: the relay serves a connection's streams
// in parallel, and two requests with the same r must not both pass.
type V4Requests struct {
	mu   sync.Mutex
	used [][v4RequestValueSize]byte
}

// NewHTTPS2CodecV4 is the only way to a TCP carrier v4 codec: it verifies bearer (an HTTPS2AuthorizationV4 value)
// first, then refuses an r already used on this connection or a connection at V4RequestsPerConnection, then records
// r and derives the key from the exporter "EXPORTER-Cuven-H2-WireGuard-v4" with r as context. An invalid bearer
// consumes nothing. The client passes its own bearer and its own set. Side requests on the per-session bearer
// (HTTPS2Authorization) never reach it.
func NewHTTPS2CodecV4(key []byte, s TLSSession, bearer string, used *V4Requests, chacha bool) (*Codec, error) {
	r, mac, ok := parseH2V4Bearer(bearer)
	if !ok {
		return nil, errV4Request
	}
	want, err := h2V4MAC(key, s, r)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(want, mac) {
		return nil, errV4Request
	}
	used.mu.Lock()
	refused := len(used.used) >= V4RequestsPerConnection
	for _, u := range used.used {
		refused = refused || u == r
	}
	if !refused {
		used.used = append(used.used, r)
	}
	used.mu.Unlock()
	if refused {
		return nil, errV4Request
	}
	material, err := exportHTTPS2KeyContext(s, "EXPORTER-Cuven-H2-WireGuard-v4", r[:])
	if err != nil {
		return nil, err
	}
	defer clear(material)
	derived, err := hkdf.Key(sha256.New, key, material, "cuven/wireguard-envelope/v4", KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	return newV4Codec(derived, chacha, true)
}

// exportHTTPS2KeyContext is exportHTTPS2Key with an exporter context.
func exportHTTPS2KeyContext(s TLSSession, label string, context []byte) ([]byte, error) {
	if !s.HandshakeComplete || s.Version != tls.VersionTLS13 || s.NegotiatedProtocol != h2Protocol ||
		s.ExportKeyingMaterial == nil {
		return nil, errors.New("Cuven HTTP/2 carrier requires an authenticated TLS 1.3 session with ALPN h2")
	}
	return s.ExportKeyingMaterial(label, context, KeySize)
}

// envelopeV4 is a session's ev4 grant: whether its exporter-bound codec is version 4, and with which AEAD. The early
// codec of 快速恢复连接 stays version 3 either way.
type envelopeV4 struct{ on, chacha bool }

func grantedV4(g grant) envelopeV4 {
	return envelopeV4{on: g.bits.Has(NegEV4), chacha: g.bits.Has(NegE4C)}
}

// sessionCodec is the HTTP/3 session codec of the grant: version 4 when ev4 was granted, else version 3.
func (v envelopeV4) sessionCodec(key []byte, s TLSSession, stream quic.StreamID) (*Codec, error) {
	if v.on {
		return NewHTTPS3CodecV4Session(key, s, uint64(stream), v.chacha)
	}
	return NewHTTPS3CodecSession(key, s, stream)
}

// inbound is one envelope a carrier received, and whether it came as a capsule on the request stream (never v3 under
// a v4 grant unless it did; ENVELOPE-V4 §4.4).
type inbound struct {
	packet  []byte
	capsule bool
}

// v4FlightEnvelopes is how many request-flight envelopes (the probe and, with 握手合并, the initiation) a v4 session
// accepts under the v3 exporter-bound key.
const v4FlightEnvelopes = 2

// v4Flight is the single, bounded exception to "the exporter-bound key opens v4 only" (ENVELOPE-V4 §4.4): the
// client seals its request flight before it reads the response that grants ev4, so up to v4FlightEnvelopes capsules
// that arrive before any v4 envelope has opened may open under the v3 exporter-bound key of the same request. The
// v3 and v4 keys are distinct derivations, so no key or nonce is shared.
type v4Flight struct {
	mu     sync.Mutex
	v3     *Codec
	left   int
	closed bool
}

// openInbound opens one received envelope: a capsule through the flight allowance when the codec has one, a
// datagram (or a capsule without an allowance) as OpenTo.
func (c *Codec) openInbound(direction Direction, dst []byte, in inbound) (Kind, []byte, error) {
	if c.flight == nil || direction != ClientToServer {
		return c.OpenTo(direction, dst, in.packet)
	}
	f := c.flight
	if !in.capsule {
		// A datagram never opens as v3; a v4 one closes the allowance as a v4 capsule does (R3).
		kind, payload, err := c.OpenTo(direction, dst, in.packet)
		if err == nil {
			f.mu.Lock()
			f.closed = true
			f.mu.Unlock()
		}
		return kind, payload, err
	}
	f.mu.Lock()
	if !f.closed && f.left > 0 {
		if kind, payload, err := f.v3.OpenTo(direction, dst, in.packet); err == nil {
			f.left--
			f.mu.Unlock()
			return kind, payload, nil
		}
	}
	f.mu.Unlock()
	kind, payload, err := c.OpenTo(direction, dst, in.packet)
	if err == nil {
		f.mu.Lock()
		f.closed = true // after the first v4 envelope, no more v3
		f.mu.Unlock()
	}
	return kind, payload, err
}

// sessionCodecWithFlight is sessionCodec for a fresh (1-RTT) HTTP/3 session: a version 4 codec also gets the request
// flight's allowance under the v3 exporter-bound key of the same request.
func (v envelopeV4) sessionCodecWithFlight(key []byte, s TLSSession, stream quic.StreamID) (*Codec, error) {
	c, err := v.sessionCodec(key, s, stream)
	if err != nil || !v.on {
		return c, err
	}
	v3, err := NewHTTPS3CodecSession(key, s, stream)
	if err != nil {
		return nil, err
	}
	c.flight = &v4Flight{v3: v3, left: v4FlightEnvelopes}
	return c, nil
}

// forgiveFailure takes back the failed open a version 4 codec counted for an envelope that then opened under another
// valid key of the stream (the early key in REL-1b's grace).
func (c *Codec) forgiveFailure(direction Direction) {
	if c.version != Version4 || direction > ServerToClient {
		return
	}
	s := c.v4[direction]
	s.mu.Lock()
	s.failures = max(s.failures-1, 0)
	s.mu.Unlock()
}

// verifyH2V4Bearer reports whether bearer is a valid r-form v4 bearer of key for session; it consumes nothing.
func verifyH2V4Bearer(key []byte, s TLSSession, bearer string) bool {
	r, mac, ok := parseH2V4Bearer(bearer)
	if !ok {
		return false
	}
	want, err := h2V4MAC(key, s, r)
	return err == nil && hmac.Equal(want, mac)
}

func parseH2V4Bearer(bearer string) (r [v4RequestValueSize]byte, mac []byte, ok bool) {
	token, ok := strings.CutPrefix(bearer, "Bearer ")
	if !ok || len(token) != base64.RawURLEncoding.EncodedLen(v4RequestValueSize+sha256.Size) {
		return r, nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != v4RequestValueSize+sha256.Size {
		return r, nil, false
	}
	copy(r[:], raw)
	return r, raw[v4RequestValueSize:], true
}

// h2SessionCodec is the TCP carrier's codec of one request: version 4 (through NewHTTPS2CodecV4, the only entry)
// when ev4 was granted, with the request flight's allowance under the v3 per-session key; else version 3.
func h2SessionCodec(key []byte, s TLSSession, bearer string, used *V4Requests, v envelopeV4) (*Codec, error) {
	if !v.on {
		return NewHTTPS2Codec(key, s)
	}
	c, err := NewHTTPS2CodecV4(key, s, bearer, used, v.chacha)
	if err != nil {
		return nil, err
	}
	v3, err := NewHTTPS2Codec(key, s)
	if err != nil {
		return nil, err
	}
	c.flight = &v4Flight{v3: v3, left: v4FlightEnvelopes}
	return c, nil
}
