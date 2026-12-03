//go:build fieldlab && advlab

package probe

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"

	"github.com/quic-go/quic-go/quicvarint"

	"github.com/yujielab/cuven-vpn/core/mirage"
)

// Kind is what a flow's first flight looks like to the censor.
type Kind int

const (
	// Undecided: not enough bytes yet.
	Undecided Kind = iota
	// TLS: a complete TLS ClientHello (SNI and ALPN read).
	TLS
	// HTTP: a plain HTTP/1.x request line.
	HTTP
	// QUIC: a QUIC v1 client Initial whose ClientHello the censor decrypted (RFC 9001 §5.2 keys are public).
	QUIC
	// OtherTCP and OtherUDP: anything else.
	OtherTCP
	OtherUDP
)

func (k Kind) String() string {
	return [...]string{"undecided", "tls", "http", "quic", "other-tcp", "other-udp"}[k]
}

// FirstFlight is the censor's reading of a flow's first client bytes.
type FirstFlight struct {
	Kind Kind
	// SNI and ALPN of a TLS or QUIC ClientHello ("" and nil when absent).
	SNI  string
	ALPN []string
	// FullyEncrypted is Wu et al.'s verdict on the first TCP payload (rules.go, ruleFET): no exemption applies.
	FullyEncrypted bool
	// Raw is the first flight as the censor saw it (the TCP bytes read, or the first UDP datagram): what a replay
	// probe sends again.
	Raw []byte
}

// maxFirstFlight bounds what the censor buffers per flow before it decides: a ClientHello split across records is
// read up to here, then the flow is OtherTCP.
const maxFirstFlight = 16 << 10

// classifyTCP reads the client's first bytes of a TCP flow. Undecided means more bytes are needed.
func classifyTCP(data []byte) FirstFlight {
	f := FirstFlight{Raw: data, FullyEncrypted: fullyEncrypted(data)}
	switch {
	case len(data) == 0:
		f.Kind = Undecided
	case data[0] == 22: // a TLS handshake record
		_, hello, err := mirage.ReadClientHello(bytes.NewReader(data))
		switch {
		case err == nil:
			f.Kind, f.SNI, f.ALPN = TLS, mirage.ServerName(hello), mirage.ALPN(hello)
		case (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) && len(data) < maxFirstFlight:
			f.Kind = Undecided
		default:
			f.Kind = OtherTCP
		}
	case httpMethod(data):
		f.Kind = HTTP
	case len(data) < 8 && isPrefixOfMethod(data):
		f.Kind = Undecided
	default:
		f.Kind = OtherTCP
	}
	return f
}

var httpMethods = [][]byte{[]byte("GET "), []byte("POST "), []byte("HEAD "), []byte("PUT "), []byte("DELETE "),
	[]byte("OPTIONS "), []byte("CONNECT "), []byte("PATCH "), []byte("TRACE ")}

func httpMethod(data []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(data, m) {
			return true
		}
	}
	return false
}

func isPrefixOfMethod(data []byte) bool {
	for _, m := range httpMethods {
		if bytes.HasPrefix(m, data) {
			return true
		}
	}
	return false
}

// fullyEncrypted is the GFW's "fully encrypted traffic" test on a first TCP payload, as Wu et al. measured it
// (USENIX Security 2023, "How the Great Firewall of China Detects and Blocks Fully Encrypted Traffic", §4): the
// payload is treated as fully encrypted unless one exemption holds:
//
//	Ex1: the average number of set bits per byte is ≤ 3.4 or ≥ 4.6;
//	Ex2: the first six bytes are printable ASCII (0x20–0x7e);
//	Ex3: more than half of the bytes are printable ASCII;
//	Ex4: more than 20 contiguous bytes are printable ASCII;
//	Ex5: the payload matches a TLS or HTTP fingerprint.
func fullyEncrypted(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	ones, printable, run, longest := 0, 0, 0, 0
	for _, b := range data {
		ones += bits.OnesCount8(b)
		if b >= 0x20 && b <= 0x7e {
			printable++
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	average := float64(ones) / float64(len(data))
	switch {
	case average <= 3.4 || average >= 4.6: // Ex1
		return false
	case len(data) >= 6 && printableASCII(data[:6]): // Ex2
		return false
	case printable*2 > len(data): // Ex3
		return false
	case longest > 20: // Ex4
		return false
	case tlsFingerprint(data) || httpMethod(data): // Ex5
		return false
	}
	return true
}

func printableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// tlsFingerprint is Ex5's TLS match as Wu et al. describe it: the first three bytes are a TLS record header
// (content type 0x16–0x17, version 0x0301–0x0303).
func tlsFingerprint(data []byte) bool {
	return len(data) >= 3 && data[0] >= 0x16 && data[0] <= 0x17 && data[1] == 3 && data[2] >= 1 && data[2] <= 3
}

// classifyUDP reads a flow's first datagram.
func classifyUDP(datagram []byte) FirstFlight {
	f := FirstFlight{Raw: datagram, Kind: OtherUDP}
	if hello, err := quicClientHello(datagram); err == nil {
		f.Kind, f.SNI, f.ALPN = QUIC, mirage.ServerName(hello), mirage.ALPN(hello)
	}
	return f
}

// quicInitialSalt is RFC 9001 §5.2's version 1 salt.
var quicInitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
	0xad, 0xcc, 0xbb, 0x7f, 0x0a}

var errNotInitial = errors.New("not a QUIC v1 client Initial with a whole ClientHello")

// quicClientHello decrypts the first packet of datagram as a QUIC v1 client Initial and returns the ClientHello its
// CRYPTO frames carry from offset 0, when the whole message is in this one packet. The censor reads the first
// datagram only, as Zohaib et al. found the GFW does (USENIX Security 2025, "Exposing and Circumventing SNI-based
// QUIC Censorship of the Great Firewall of China"); a ClientHello spread over two datagrams (a large post-quantum
// key share) is therefore not read, a stated limit of this censor and of the one it models.
func quicClientHello(d []byte) ([]byte, error) {
	if len(d) < 7 || d[0]&0xf0 != 0xc0 || binary.BigEndian.Uint32(d[1:5]) != 1 {
		return nil, errNotInitial
	}
	b := d[5:]
	if len(b) < 1 || int(b[0]) > 20 || len(b) < 1+int(b[0])+1 {
		return nil, errNotInitial
	}
	dcid := b[1 : 1+int(b[0])]
	b = b[1+int(b[0]):]
	if int(b[0]) > 20 || len(b) < 1+int(b[0]) {
		return nil, errNotInitial
	}
	b = b[1+int(b[0]):]
	tokenLen, n, err := quicvarint.Parse(b)
	if err != nil || uint64(len(b)-n) < tokenLen {
		return nil, errNotInitial
	}
	b = b[n+int(tokenLen):]
	length, n, err := quicvarint.Parse(b)
	if err != nil || uint64(len(b)-n) < length || length < 20 {
		return nil, errNotInitial
	}
	pnOffset := len(d) - len(b) + n
	end := pnOffset + int(length)
	initial, err := hkdf.Extract(sha256.New, dcid, quicInitialSalt)
	if err != nil {
		return nil, errNotInitial
	}
	secret := hkdfLabel(initial, "client in", 32)
	key, iv, hp := hkdfLabel(secret, "quic key", 16), hkdfLabel(secret, "quic iv", 12), hkdfLabel(secret, "quic hp", 16)
	block, err := aes.NewCipher(hp)
	if err != nil {
		return nil, errNotInitial
	}
	packet := append([]byte(nil), d[:end]...)
	var mask [16]byte
	block.Encrypt(mask[:], packet[pnOffset+4:pnOffset+20])
	packet[0] ^= mask[0] & 0x0f
	pnLen := int(packet[0]&3) + 1
	var pn uint64
	for i := range pnLen {
		packet[pnOffset+i] ^= mask[1+i]
		pn = pn<<8 | uint64(packet[pnOffset+i])
	}
	aesKey, err := aes.NewCipher(key)
	if err != nil {
		return nil, errNotInitial
	}
	aead, err := cipher.NewGCM(aesKey)
	if err != nil {
		return nil, errNotInitial
	}
	nonce := append([]byte(nil), iv...)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(pn >> (8 * i))
	}
	header := packet[:pnOffset+pnLen]
	plain, err := aead.Open(nil, nonce, packet[pnOffset+pnLen:], header)
	if err != nil {
		return nil, errNotInitial
	}
	return cryptoClientHello(plain)
}

// cryptoClientHello gathers the CRYPTO frames of a decrypted Initial payload and returns the ClientHello message
// when its bytes from offset 0 are all there.
func cryptoClientHello(payload []byte) ([]byte, error) {
	const maxHello = 1 << 14
	stream := make([]byte, 0, 2048)
	have := make([]bool, 0, 2048)
	for len(payload) > 0 {
		frame := payload[0]
		payload = payload[1:]
		switch frame {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			var err error
			if payload, err = skipACK(payload, frame == 0x03); err != nil {
				return nil, errNotInitial
			}
		case 0x06: // CRYPTO
			offset, n, err := quicvarint.Parse(payload)
			if err != nil {
				return nil, errNotInitial
			}
			payload = payload[n:]
			length, n, err := quicvarint.Parse(payload)
			if err != nil || uint64(len(payload)-n) < length || offset+length > maxHello {
				return nil, errNotInitial
			}
			data := payload[n : n+int(length)]
			payload = payload[n+int(length):]
			if need := int(offset + length); need > len(stream) {
				stream = append(stream, make([]byte, need-len(stream))...)
				have = append(have, make([]bool, need-len(have))...)
			}
			copy(stream[offset:], data)
			for i := range data {
				have[int(offset)+i] = true
			}
		default: // CONNECTION_CLOSE or anything else ends what the censor reads
			payload = nil
		}
	}
	contiguous := 0
	for contiguous < len(have) && have[contiguous] {
		contiguous++
	}
	stream = stream[:contiguous]
	if len(stream) < 4 || stream[0] != 1 {
		return nil, errNotInitial
	}
	total := 4 + (int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3]))
	if total > len(stream) {
		return nil, errNotInitial
	}
	return stream[:total], nil
}

func skipACK(b []byte, ecn bool) ([]byte, error) {
	fields := 4 // largest, delay, range count, first range
	var count uint64
	for i := range fields {
		v, n, err := quicvarint.Parse(b)
		if err != nil {
			return nil, err
		}
		if i == 2 {
			count = v
		}
		b = b[n:]
	}
	if count > 256 {
		return nil, errNotInitial
	}
	extra := int(count) * 2
	if ecn {
		extra += 3
	}
	for range extra {
		_, n, err := quicvarint.Parse(b)
		if err != nil {
			return nil, err
		}
		b = b[n:]
	}
	return b, nil
}

func hkdfLabel(secret []byte, label string, length int) []byte {
	info := binary.BigEndian.AppendUint16(nil, uint16(length))
	full := "tls13 " + label
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic(err)
	}
	return out
}
