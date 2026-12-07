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
	// DNS: a UDP datagram shaped as a DNS query (a 12-byte header, QR clear, one or more questions).
	DNS
)

func (k Kind) String() string {
	return [...]string{"undecided", "tls", "http", "quic", "other-tcp", "other-udp", "dns"}[k]
}

// FirstFlight is the censor's reading of a flow's first client bytes.
type FirstFlight struct {
	Kind Kind
	// SNI and ALPN of a TLS or QUIC ClientHello ("" and nil when absent).
	SNI  string
	ALPN []string
	// HelloSplit marks a QUIC Initial that decrypted but whose ClientHello continues in later datagrams (a large
	// post-quantum key share): the censor knows the flow is QUIC but reads no SNI from it.
	HelloSplit bool
	// FullyEncrypted is Wu et al.'s verdict on the flow's first TCP data packet (fieldlab/fet.Judge): no exemption
	// holds. The paper's censor judges that one packet only, without reassembly.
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
	f := FirstFlight{Raw: data}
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

// classifyUDPFlight reads a QUIC client's ClientHello across a flow's first datagrams (the upper-bound censor
// variant, Rules.QUICReassemble): the CRYPTO frames of every datagram whose first packet decrypts as a client Initial
// are gathered by offset. Raw is the first datagram. With one datagram it is classifyUDP.
func classifyUDPFlight(datagrams [][]byte) FirstFlight {
	f := classifyUDP(datagrams[0])
	if !f.HelloSplit || len(datagrams) == 1 {
		return f
	}
	var crypto cryptoStream
	for _, d := range datagrams {
		if plain, err := initialPlaintext(d); err == nil {
			if crypto.add(plain) != nil {
				return f
			}
		}
	}
	if hello, err := crypto.hello(); err == nil {
		f.SNI, f.ALPN, f.HelloSplit = mirage.ServerName(hello), mirage.ALPN(hello), false
	}
	return f
}

// classifyUDP reads a flow's first datagram.
func classifyUDP(datagram []byte) FirstFlight {
	f := FirstFlight{Raw: datagram, Kind: OtherUDP}
	if hello, err := quicClientHello(datagram); err == nil {
		f.Kind, f.SNI, f.ALPN = QUIC, mirage.ServerName(hello), mirage.ALPN(hello)
	} else if errors.Is(err, errHelloSplit) {
		f.Kind, f.HelloSplit = QUIC, true
	} else if dnsQuery(datagram) {
		f.Kind = DNS
	}
	return f
}

// dnsQuery reports whether d is a DNS query as resolvers send them: a header with QR clear and opcode 0, one
// question, no answers or authority records, at most one additional record (EDNS), and a question whose name
// parses as labels and ends with its type and class. A QUIC long-header packet is never one.
func dnsQuery(d []byte) bool {
	if len(d) < 17 || len(d) > 4096 || d[0]&0xc0 == 0xc0 || d[2]&0xf8 != 0 ||
		binary.BigEndian.Uint16(d[4:6]) != 1 || binary.BigEndian.Uint16(d[6:8]) != 0 ||
		binary.BigEndian.Uint16(d[8:10]) != 0 || binary.BigEndian.Uint16(d[10:12]) > 1 {
		return false
	}
	i, name := 12, 0
	for {
		if i >= len(d) {
			return false
		}
		n := int(d[i])
		if n == 0 {
			i++
			break
		}
		if n > 63 || i+1+n > len(d) {
			return false
		}
		name += n + 1
		if name > 255 {
			return false
		}
		i += 1 + n
	}
	return i+4 <= len(d)
}

// quicInitialSalt is RFC 9001 §5.2's version 1 salt.
var quicInitialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
	0xad, 0xcc, 0xbb, 0x7f, 0x0a}

var (
	errNotInitial = errors.New("not a QUIC v1 client Initial with a whole ClientHello")
	// errHelloSplit: a client Initial that decrypted, whose CRYPTO data from offset 0 is not a whole ClientHello.
	errHelloSplit = errors.New("a QUIC v1 client Initial whose ClientHello continues in later datagrams")
)

// quicClientHello decrypts the first packet of datagram as a QUIC v1 client Initial and returns the ClientHello its
// CRYPTO frames carry from offset 0, when the whole message is in this one packet. The censor reads the first
// datagram only, as Zohaib et al. found the GFW does (USENIX Security 2025, "Exposing and Circumventing SNI-based
// QUIC Censorship of the Great Firewall of China"); a ClientHello spread over two datagrams (a large post-quantum
// key share) is therefore not read, a stated limit of this censor and of the one it models.
func quicClientHello(d []byte) ([]byte, error) {
	plain, err := initialPlaintext(d)
	if err != nil {
		return nil, err
	}
	hello, err := cryptoClientHello(plain)
	if err != nil {
		return nil, errHelloSplit // it decrypted: a client Initial, its hello not whole here
	}
	return hello, nil
}

// initialPlaintext decrypts the first packet of d as a QUIC v1 client Initial (public Initial keys) and returns its
// payload.
func initialPlaintext(d []byte) ([]byte, error) {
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
	return plain, nil
}

// cryptoClientHello gathers the CRYPTO frames of a decrypted Initial payload and returns the ClientHello message
// when its bytes from offset 0 are all there.
func cryptoClientHello(payload []byte) ([]byte, error) {
	var crypto cryptoStream
	if err := crypto.add(payload); err != nil {
		return nil, err
	}
	return crypto.hello()
}

// cryptoStream gathers CRYPTO frame data by offset, across one or more Initial packets.
type cryptoStream struct {
	stream []byte
	have   []bool
}

// add gathers the CRYPTO frames of a decrypted Initial payload.
func (c *cryptoStream) add(payload []byte) error {
	const maxHello = 1 << 14
	for len(payload) > 0 {
		frame := payload[0]
		payload = payload[1:]
		switch frame {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			var err error
			if payload, err = skipACK(payload, frame == 0x03); err != nil {
				return errNotInitial
			}
		case 0x06: // CRYPTO
			offset, n, err := quicvarint.Parse(payload)
			if err != nil {
				return errNotInitial
			}
			payload = payload[n:]
			length, n, err := quicvarint.Parse(payload)
			if err != nil || uint64(len(payload)-n) < length || offset+length > maxHello {
				return errNotInitial
			}
			data := payload[n : n+int(length)]
			payload = payload[n+int(length):]
			if need := int(offset + length); need > len(c.stream) {
				c.stream = append(c.stream, make([]byte, need-len(c.stream))...)
				c.have = append(c.have, make([]bool, need-len(c.have))...)
			}
			copy(c.stream[offset:], data)
			for i := range data {
				c.have[int(offset)+i] = true
			}
		default: // CONNECTION_CLOSE or anything else ends what the censor reads
			payload = nil
		}
	}
	return nil
}

// hello returns the ClientHello message when its bytes from offset 0 are all there.
func (c *cryptoStream) hello() ([]byte, error) {
	contiguous := 0
	for contiguous < len(c.have) && c.have[contiguous] {
		contiguous++
	}
	stream := c.stream[:contiguous]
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
