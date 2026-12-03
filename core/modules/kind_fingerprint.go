package modules

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"time"

	"github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"
	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
)

// The fingerprint module (DESIGN14 X10, core/REGISTRY.md order 60): one persona in the closed grammar of
// core/chrometls/persona, as persona.json. Its bounds are the grammar's (TLS 1.3 only, X25519MLKEM768 first, no early
// data, psk_dhe_ke only, ALPN h2/h3 only, windows at or above Cuven's floors), the same for every version, so a
// module is never weaker than the built-in. ROADMAP16 W2 lands the kind's code; it registers in W4 together with
// the first built-in compiled from captures, so until then fingerprintDefinition is reachable only from tests.

const fingerprintFile = "persona.json"

// Fingerprint case expectations: the required on-device loopback cases of DESIGN14 §4.
const (
	expectExporter   = "exporter"   // a handshake with the persona against crypto/tls: both ends export the same keying material
	expectPinRefused = "pinRefused" // a certificate that does not match the pin is refused
	expectStoredLeaf = "storedLeaf" // a session resumed with a stored leaf that does not match the pin is refused
	// expectQUIC: the persona's QUIC handshake (DESIGN14 P2) against quic-go: both ends export the same keying
	// material, and a certificate that does not match the pin is refused.
	expectQUIC = "quic"
)

func loadFingerprint(files map[string][]byte) (any, error) {
	s, err := persona.Parse(files[fingerprintFile])
	if err != nil {
		if pe, ok := errors.AsType[*persona.Error](err); ok {
			return nil, ErrBounds.with(pe.Error())
		}
		return nil, ErrBounds.with(err.Error())
	}
	return s, nil
}

func checkFingerprintCase(c Case) error {
	if c.Trace != nil || c.Window != nil {
		return errors.New("指纹用例不带数据")
	}
	switch c.Expect {
	case expectExporter, expectPinRefused, expectStoredLeaf, expectQUIC:
		return nil
	}
	return fmt.Errorf("未知的 expect %q", c.Expect)
}

// loopbackTimeout bounds one loopback handshake.
const loopbackTimeout = 5 * time.Second

func runFingerprint(payload any, c Case) CaseResult {
	p := payload.(*persona.Spec)
	var err error
	switch c.Expect {
	case expectExporter:
		err = loopbackExporter(p)
	case expectPinRefused:
		err = loopbackPinRefused(p)
	case expectStoredLeaf:
		err = loopbackStoredLeaf(p)
	case expectQUIC:
		err = loopbackQUIC(p)
	default:
		err = errors.New("unknown case")
	}
	if err != nil {
		return result(false, "未通过："+err.Error())
	}
	return result(true, "通过")
}

// loopbackServer is an in-process crypto/tls server with ALPN h2 that answers
// each connection with 32 bytes of exporter output.
type loopbackServer struct {
	listener net.Listener
	pin      []byte
	config   *tls.Config
}

const loopbackLabel = "EXPORTER-Cuven-Test"

func newLoopbackServer(ticketKey [32]byte) (*loopbackServer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:       []string{"h2"},
		MinVersion:       tls.VersionTLS13,
		SessionTicketKey: ticketKey,
	}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", config)
	if err != nil {
		return nil, err
	}
	s := &loopbackServer{listener: listener, config: config}
	digest := sha256.Sum256(der)
	s.pin = digest[:]
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				tc := conn.(*tls.Conn)
				_ = tc.SetDeadline(time.Now().Add(loopbackTimeout))
				if tc.Handshake() != nil {
					return
				}
				state := tc.ConnectionState()
				ekm, err := state.ExportKeyingMaterial(loopbackLabel, nil, 32)
				if err == nil {
					_, _ = tc.Write(ekm)
				}
				var b [1]byte
				_, _ = tc.Read(b[:])
			}()
		}
	}()
	return s, nil
}

func (s *loopbackServer) close() { s.listener.Close() }

func (s *loopbackServer) dial(p *persona.Spec, pin []byte, cache utls.ClientSessionCache) (*utls.UConn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), loopbackTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", s.listener.Addr().String())
	if err != nil {
		return nil, err
	}
	return chrometls.Client(ctx, conn, chrometls.Options{Pin: pin, Persona: p, SessionCache: cache})
}

// readExporter reads the server's exporter value and compares it with the client's.
func readExporter(c *utls.UConn) error {
	_ = c.SetDeadline(time.Now().Add(loopbackTimeout))
	theirs := make([]byte, 32)
	if _, err := io.ReadFull(c, theirs); err != nil {
		return errors.New("没有收到服务器的导出值")
	}
	ours, err := chrometls.Session(c).ExportKeyingMaterial(loopbackLabel, nil, 32)
	if err != nil || !bytes.Equal(ours, theirs) {
		return errors.New("导出值不一致")
	}
	return nil
}

func randomTicketKey() [32]byte {
	var k [32]byte
	_, _ = rand.Read(k[:])
	return k
}

func loopbackExporter(p *persona.Spec) error {
	s, err := newLoopbackServer(randomTicketKey())
	if err != nil {
		return err
	}
	defer s.close()
	c, err := s.dial(p, s.pin, nil)
	if err != nil {
		return errors.New("握手失败")
	}
	defer c.Close()
	return readExporter(c)
}

func loopbackPinRefused(p *persona.Spec) error {
	s, err := newLoopbackServer(randomTicketKey())
	if err != nil {
		return err
	}
	defer s.close()
	wrong := bytes.Clone(s.pin)
	wrong[0] ^= 1
	if c, err := s.dial(p, wrong, nil); err == nil {
		c.Close()
		return errors.New("接受了不匹配的证书")
	}
	return nil
}

// loopbackStoredLeaf stores a session from server a, then resumes it against
// server b, which shares a's ticket key but has another certificate, with b's
// pin: the resumed session presents a's stored leaf and must be refused.
func loopbackStoredLeaf(p *persona.Spec) error {
	key := randomTicketKey()
	a, err := newLoopbackServer(key)
	if err != nil {
		return err
	}
	defer a.close()
	b, err := newLoopbackServer(key)
	if err != nil {
		return err
	}
	defer b.close()
	cache := utls.NewLRUClientSessionCache(4)
	c, err := a.dial(p, a.pin, cache)
	if err != nil {
		return errors.New("握手失败")
	}
	// Reading delivers the session ticket into the cache.
	err = readExporter(c)
	c.Close()
	if err != nil {
		return err
	}
	// The cache is keyed by server address; b listens elsewhere, so copy
	// the stored session under b's key.
	stored, ok := cache.Get(a.listener.Addr().String())
	if !ok {
		return errors.New("没有保存会话")
	}
	cache.Put(b.listener.Addr().String(), stored)
	if c, err := b.dial(p, b.pin, cache); err == nil {
		c.Close()
		return errors.New("恢复会话时接受了不匹配的证书")
	}
	return nil
}

// loopbackQUIC runs the persona's QUIC handshake against an in-process
// quic-go server: the exporter must match, and a wrong pin must be refused.
func loopbackQUIC(p *persona.Spec) error {
	s, err := newLoopbackServer(randomTicketKey())
	if err != nil {
		return err
	}
	s.close() // only its certificate is used
	config := s.config.Clone()
	config.NextProtos = []string{"h3"}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	server := &quic.Transport{Conn: udp}
	// A Transport closes only a socket it created itself.
	defer udp.Close()
	defer server.Close()
	ln, err := server.Listen(config, &quic.Config{EnableDatagrams: true})
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), loopbackTimeout)
				defer cancel()
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					return
				}
				state := conn.ConnectionState().TLS
				ekm, err := state.ExportKeyingMaterial(loopbackLabel, nil, 32)
				if err != nil {
					conn.CloseWithError(1, "")
					return
				}
				_, _ = stream.Write(ekm)
				_ = stream.Close()
			}()
		}
	}()
	// dial returns the connection and a function that closes it, its
	// transport and its socket.
	dial := func(pin []byte) (*quic.Conn, func(), error) {
		qc, err := chrometls.QUICPersonaConfig(&quic.Config{HandshakeIdleTimeout: loopbackTimeout},
			chrometls.QUICOptions{Pin: pin, Persona: p, PinError: errLoopbackPin})
		if err != nil {
			return nil, nil, err
		}
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, nil, err
		}
		t := &quic.Transport{Conn: socket, ConnectionIDLength: p.Initial.SCIDLength}
		ctx, cancel := context.WithTimeout(context.Background(), loopbackTimeout)
		defer cancel()
		conn, err := t.Dial(ctx, udp.LocalAddr(), &tls.Config{ServerName: "127.0.0.1", NextProtos: []string{"h3"}}, qc)
		if err != nil {
			t.Close()
			socket.Close()
			return nil, nil, err
		}
		return conn, func() {
			conn.CloseWithError(0, "")
			t.Close()
			socket.Close()
		}, nil
	}
	conn, closeConn, err := dial(s.pin)
	if err != nil {
		return errors.New("HTTPS/3 握手失败")
	}
	defer closeConn()
	ctx, cancel := context.WithTimeout(context.Background(), loopbackTimeout)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return errors.New("HTTPS/3 握手失败")
	}
	if _, err := stream.Write([]byte{0}); err != nil {
		return errors.New("HTTPS/3 握手失败")
	}
	theirs := make([]byte, 32)
	_ = stream.SetReadDeadline(time.Now().Add(loopbackTimeout))
	if _, err := io.ReadFull(stream, theirs); err != nil {
		return errors.New("没有收到服务器的导出值")
	}
	ours, err := conn.ConnectionState().ExportKeyingMaterial(loopbackLabel, nil, 32)
	if err != nil || !bytes.Equal(ours, theirs) {
		return errors.New("HTTPS/3 导出值不一致")
	}
	wrong := bytes.Clone(s.pin)
	wrong[0] ^= 1
	_, closeWrong, err := dial(wrong)
	if err == nil {
		closeWrong()
		return errors.New("HTTPS/3 接受了不匹配的证书")
	}
	if !errors.Is(err, errLoopbackPin) {
		return errors.New("HTTPS/3 证书不匹配时没有报告指纹错误")
	}
	return nil
}

var errLoopbackPin = errors.New("fingerprint: certificate pin mismatch")

func fingerprintDefinition() *definition {
	return &definition{
		id: Fingerprint, title: "握手指纹参数", kind: KindParams, builtinVersion: 1,
		notes:     "TCP 和 HTTPS/3 通道的握手按哪种浏览器的样子发出。只含握手参数，不含网站、地址或密钥。",
		files:     []string{fingerprintFile},
		extension: true,
		builtin:   func() (any, error) { return persona.Builtin() },
		load:      loadFingerprint,
		cases: []Case{
			{Name: "与本机服务器握手，两端导出值一致", Input: "本机 TLS 1.3 服务器", Required: true, Expect: expectExporter},
			{Name: "证书不匹配时拒绝连接", Input: "证书指纹不符", Required: true, Expect: expectPinRefused},
			{Name: "恢复会话时证书不匹配也拒绝", Input: "保存的会话来自另一张证书", Required: true, Expect: expectStoredLeaf},
			{Name: "HTTPS/3 握手：两端导出值一致，证书不匹配时拒绝", Input: "本机 QUIC 服务器", Required: true, Expect: expectQUIC},
		},
		checkCase: checkFingerprintCase,
		run:       runFingerprint,
		// The carriers read the persona from W4 (X2, X1); until then a staged
		// module changes nothing.
		apply: func(any) {},
	}
}
