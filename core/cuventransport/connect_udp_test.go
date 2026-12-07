package cuventransport

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type sizedDatagramWriter struct {
	bytes.Buffer
	datagram []byte
	limit    int
	blocked  bool
}

func (w *sizedDatagramWriter) TryWriteAll(data []byte) error {
	if w.blocked {
		return quic.ErrWouldBlock
	}
	_, err := w.Write(data)
	return err
}

func (w *sizedDatagramWriter) SendDatagram(data []byte) error {
	if len(data) > w.limit {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: int64(w.limit)}
	}
	w.datagram = bytes.Clone(data)
	return nil
}

func TestConnectUDPUsesDatagramsWhenTheyFit(t *testing.T) {
	envelope := bytes.Repeat([]byte{0x39}, 900)
	stream := &sizedDatagramWriter{limit: 1200}
	if err := SendConnectUDP(stream, envelope); err != nil {
		t.Fatal(err)
	}
	if stream.Len() != 0 {
		t.Fatal("packet that fits used a reliable capsule")
	}
	got, ok := ParseConnectUDPDatagram(stream.datagram)
	if !ok || !bytes.Equal(got, envelope) {
		t.Fatal("lost the context-zero datagram payload")
	}
}

func TestConnectUDPUsesCapsuleWhenPathCannotCarryFullDatagram(t *testing.T) {
	envelope := bytes.Repeat([]byte{0x39}, MaxDatagramSize)
	stream := &sizedDatagramWriter{limit: 1200}
	if err := SendConnectUDP(stream, envelope); err != nil {
		t.Fatal(err)
	}
	if len(stream.datagram) != 0 {
		t.Fatal("oversized datagram was emitted")
	}
	parser := http3.NewCapsuleParser(bytes.NewReader(stream.Bytes()))
	got, err := ReadConnectUDPCapsule(parser, make([]byte, MaxDatagramSize))
	if err != nil || !bytes.Equal(got, envelope) {
		t.Fatalf("lost the context-zero capsule payload: %v", err)
	}
}

func TestConnectUDPDoesNotBlockOnCapsuleFlowControl(t *testing.T) {
	envelope := bytes.Repeat([]byte{0x39}, MaxDatagramSize)
	stream := &sizedDatagramWriter{limit: 1200, blocked: true}
	if err := SendConnectUDP(stream, envelope); err != nil {
		t.Fatal(err)
	}
	if stream.Len() != 0 || len(stream.datagram) != 0 {
		t.Fatal("congested stream emitted a partial packet")
	}
}

// SendConnectUDPPath reports each way an envelope can go, so carriers count
// capsules and the capsules flow control dropped (hs throughput spec A).
func TestConnectUDPReportsPath(t *testing.T) {
	small, full := bytes.Repeat([]byte{0x39}, 900), bytes.Repeat([]byte{0x39}, MaxDatagramSize)
	for _, tc := range []struct {
		name     string
		envelope []byte
		blocked  bool
		want     SendPath
	}{
		{"datagram", small, false, SentDatagram},
		{"datagram, stream blocked", small, true, SentDatagram},
		{"capsule", full, false, SentCapsule},
		{"capsule dropped", full, true, DroppedCapsule},
	} {
		stream := &sizedDatagramWriter{limit: 1200, blocked: tc.blocked}
		if path, err := SendConnectUDPPath(stream, tc.envelope); err != nil || path != tc.want {
			t.Errorf("%s: %v, %v; want %v", tc.name, path, err, tc.want)
		}
	}
	if _, err := SendConnectUDPPath(&sizedDatagramWriter{limit: 1200}, nil); err == nil {
		t.Error("an empty envelope was sent")
	}
}

func TestConnectUDPPathForKey(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	path := ConnectUDPPathForKey(key)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/connect-udp-path"))
	want := "/.well-known/masque/udp/" + hex.EncodeToString(mac.Sum(nil)[:12]) + "/443/"
	if path != want || path != ConnectUDPPathForKey(bytes.Clone(key)) {
		t.Fatalf("path = %q, want %q", path, want)
	}
	if !regexp.MustCompile(`^/\.well-known/masque/udp/[0-9a-f]{24}/443/$`).MatchString(path) {
		t.Fatalf("path %q does not follow the MASQUE default template", path)
	}
	if strings.Contains(strings.ToLower(path), "cuven") || strings.Contains(path, "51821") {
		t.Fatalf("path %q identifies Cuven", path)
	}
	if ConnectUDPPathForKey(bytes.Repeat([]byte{8}, KeySize)) == path {
		t.Fatal("different keys share a path")
	}
}

// fakeSession is a complete HTTP/3 TLS 1.3 session whose exporter returns
// label-dependent bytes.
func fakeSession() TLSSession {
	return TLSSession{
		Version: tls.VersionTLS13, NegotiatedProtocol: "h3", HandshakeComplete: true,
		ExportKeyingMaterial: func(label string, context []byte, length int) ([]byte, error) {
			out := make([]byte, length)
			copy(out, label)
			copy(out[length/2:], context)
			return out, nil
		},
	}
}

func TestHTTPS3SessionFailsClosed(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	if _, err := HTTPS3AuthorizationSession(key, fakeSession()); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHTTPS3CodecSession(key, fakeSession(), 4); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*TLSSession){
		"nil exporter": func(s *TLSSession) { s.ExportKeyingMaterial = nil },
		"TLS 1.2":      func(s *TLSSession) { s.Version = tls.VersionTLS12 },
		"h2":           func(s *TLSSession) { s.NegotiatedProtocol = "h2" },
		"incomplete":   func(s *TLSSession) { s.HandshakeComplete = false },
		"exporter error": func(s *TLSSession) {
			s.ExportKeyingMaterial = func(string, []byte, int) ([]byte, error) { return nil, errFrame }
		},
		"short export": func(s *TLSSession) {
			s.ExportKeyingMaterial = func(string, []byte, int) ([]byte, error) { return make([]byte, 8), nil }
		},
	} {
		s := fakeSession()
		mutate(&s)
		if _, err := HTTPS3AuthorizationSession(key, s); err == nil {
			t.Errorf("%s: authorization succeeded", name)
		}
		if _, err := NewHTTPS3CodecSession(key, s, 4); err == nil {
			t.Errorf("%s: codec succeeded", name)
		}
	}
}

// TestHTTPS3SessionBindsStream checks that the session codec is deterministic
// per stream and differs between streams.
func TestHTTPS3SessionBindsStream(t *testing.T) {
	key := bytes.Repeat([]byte{9}, KeySize)
	s := fakeSession()
	a, err := HTTPS3AuthorizationSession(key, s)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HTTPS3AuthorizationSession(key, s)
	if err != nil || a != b {
		t.Fatal("authorization not deterministic")
	}
	c1, _ := NewHTTPS3CodecSession(key, s, 0)
	c2, _ := NewHTTPS3CodecSession(key, s, 4)
	sealed, err := c1.Seal(ClientToServer, Data, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c2.Open(ClientToServer, sealed); err == nil {
		t.Fatal("codecs of two streams share a key")
	}
}
