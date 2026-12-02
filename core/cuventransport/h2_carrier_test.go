package cuventransport

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// tcpFakeSession returns a TLS 1.3 h2 session whose exporter derives from
// secret and records the labels it was asked for.
func tcpFakeSession(secret string, labels *[]string) TLSSession {
	return TLSSession{
		Version: tls.VersionTLS13, NegotiatedProtocol: "h2", HandshakeComplete: true,
		ExportKeyingMaterial: func(label string, context []byte, length int) ([]byte, error) {
			if labels != nil {
				*labels = append(*labels, label)
			}
			if context != nil || length != KeySize {
				return nil, errFrame
			}
			sum := sha256.Sum256([]byte(secret + "|" + label))
			return sum[:], nil
		},
	}
}

func TestStreamPathForKey(t *testing.T) {
	key1, key2 := bytes.Repeat([]byte{1}, KeySize), bytes.Repeat([]byte{2}, KeySize)
	path := StreamPathForKey(key1)
	if len(path) != 25 || path[0] != '/' || strings.Trim(path[1:], "0123456789abcdef") != "" {
		t.Fatalf("path %q is not / and 24 hex digits", path)
	}
	if path == StreamPathForKey(key2) || strings.Contains(ConnectUDPPathForKey(key1), path[1:]) {
		t.Fatal("paths are not distinct per key and per carrier")
	}
}

func TestHTTPS2AuthorizationAndCodec(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	var labels []string
	session := tcpFakeSession("a", &labels)
	authorization, err := HTTPS2Authorization(key, session)
	if err != nil || !strings.HasPrefix(authorization, "Bearer ") || len(authorization) != len("Bearer ")+43 {
		t.Fatalf("authorization %q, %v", authorization, err)
	}
	if other, _ := HTTPS2Authorization(key, tcpFakeSession("b", nil)); other == authorization {
		t.Fatal("authorization not bound to the TLS session")
	}
	if other, _ := HTTPS2Authorization(bytes.Repeat([]byte{8}, KeySize), tcpFakeSession("a", nil)); other == authorization {
		t.Fatal("authorization not bound to the key")
	}
	client, err := NewHTTPS2Codec(key, session)
	if err != nil || client.version != Version3 {
		t.Fatalf("codec: %v", err)
	}
	// Labels differ from HTTP/3, so tokens and keys never cross carriers.
	if want := []string{"EXPORTER-Cuven-H2-Authorization", "EXPORTER-Cuven-H2-WireGuard"}; strings.Join(labels, ",") != strings.Join(want, ",") {
		t.Fatalf("exporter labels %q", labels)
	}
	relay, _ := NewHTTPS2Codec(key, tcpFakeSession("a", nil))
	stranger, _ := NewHTTPS2Codec(key, tcpFakeSession("b", nil))
	envelope := encode(t, client, Data, wireGuardData(1))
	if _, payload, err := relay.Open(ClientToServer, envelope); err != nil || !bytes.Equal(payload, wireGuardData(1)) {
		t.Fatalf("relay codec cannot open the client's envelope: %v", err)
	}
	if _, _, err := stranger.Open(ClientToServer, envelope); err == nil {
		t.Fatal("codec of another TLS session opened the envelope")
	}
	for name, mutate := range map[string]func(*TLSSession){
		"incomplete":  func(s *TLSSession) { s.HandshakeComplete = false },
		"TLS 1.2":     func(s *TLSSession) { s.Version = tls.VersionTLS12 },
		"HTTP/1.1":    func(s *TLSSession) { s.NegotiatedProtocol = "http/1.1" },
		"HTTP/3":      func(s *TLSSession) { s.NegotiatedProtocol = http3.NextProtoH3 },
		"no exporter": func(s *TLSSession) { s.ExportKeyingMaterial = nil },
	} {
		s := tcpFakeSession("a", nil)
		mutate(&s)
		if _, err := HTTPS2Authorization(key, s); err == nil {
			t.Fatalf("%s: authorization accepted", name)
		}
		if _, err := NewHTTPS2Codec(key, s); err == nil {
			t.Fatalf("%s: codec accepted", name)
		}
	}
	if _, err := HTTPS2Authorization(key[:16], session); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestAppendDatagramCapsule(t *testing.T) {
	envelope := bytes.Repeat([]byte{0xee}, 1000)
	capsule := appendDatagramCapsule([]byte{9}, envelope)
	parser := http3.NewCapsuleParser(bytes.NewReader(capsule[1:]))
	var scratch [MaxDatagramSize]byte
	got, err := ReadConnectUDPCapsule(parser, scratch[:])
	if err != nil || !bytes.Equal(got, envelope) || capsule[0] != 9 {
		t.Fatalf("capsule did not round-trip: %v", err)
	}
}

// The relay's writer queue: data first, cover only while no data waits, at
// most four cover capsules, and coalesced writes of at most 16 KiB. The clock
// is frozen, so CoDel (internal/sendq) never drops here.
func TestCapsuleQueue(t *testing.T) {
	q := sendq.New(h2DataQueue, h2CoverQueue)
	frozen := time.Now()
	q.SetClock(func() time.Time { return frozen })
	done := make(chan struct{})
	capsule := func(value byte, size int) []byte { return bytes.Repeat([]byte{value}, size) }
	for i := range h2CoverQueue {
		if !q.PushCover(capsule(byte(0xc0+i), 10)) {
			t.Fatal("cover queue refused below its limit")
		}
	}
	if q.PushCover(capsule(0xcf, 10)) {
		t.Fatal("cover queue holds more than four")
	}
	for i := range h2DataQueue {
		// Data bytes stay below 0x80, so they never look like the cover's 0xc0-0xc3.
		if !q.PushData(capsule(byte(i%0x80), 1000)) {
			t.Fatal("data queue refused below its limit")
		}
	}
	if q.PushData(capsule(0xff, 10)) || !q.Waiting() {
		t.Fatalf("data queue holds more than %d", h2DataQueue)
	}
	var written []byte
	writes := 0
	for q.Waiting() || q.CoverQueued() > 0 {
		buf, ok := q.Next(nil, h2WriteBuffer, done)
		if !ok || len(buf) > h2WriteBuffer {
			t.Fatalf("write of %d bytes", len(buf))
		}
		// Cover only once no data remains queued: here in the last write.
		if cover := bytes.IndexByte(buf, 0xc0); cover >= 0 && q.DataQueued() > 0 {
			t.Fatal("cover written while data waited")
		}
		written = append(written, buf...)
		writes++
		q.Written()
	}
	if want := h2DataQueue / 16; writes != want || len(written) != h2DataQueue*1000+40 {
		t.Fatalf("%d writes of %d bytes, want %d of %d", writes, len(written), want, h2DataQueue*1000+40)
	}
	if cover := written[h2DataQueue*1000:]; cover[0] != 0xc0 || cover[39] != 0xc3 || bytes.ContainsAny(written[:h2DataQueue*1000], "\xc0\xc1\xc2\xc3") {
		t.Fatal("cover was not written after all data, in order")
	}
	// While data is still queued after a full write, cover waits.
	for i := range 20 {
		q.PushData(capsule(byte(i), 1000))
	}
	q.PushCover(capsule(0xc0, 10))
	if buf, _ := q.Next(nil, h2WriteBuffer, done); len(buf) != 16000 || bytes.IndexByte(buf, 0xc0) >= 0 {
		t.Fatalf("first write of %d bytes carried cover", len(buf))
	}
	q.Written()
	if buf, _ := q.Next(nil, h2WriteBuffer, done); len(buf) != 4010 || buf[4000] != 0xc0 {
		t.Fatalf("second write of %d bytes", len(buf))
	}
	q.Written()
	close(done)
	if _, ok := q.Next(nil, h2WriteBuffer, done); ok {
		t.Fatal("next returned after done")
	}
}
