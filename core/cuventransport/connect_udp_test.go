package cuventransport

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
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
