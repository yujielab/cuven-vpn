package rome

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// A real ClientHello (crypto/tls, with its X25519MLKEM768 key share) is recognized whole; what is not one is not.
func TestClientHelloLen(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "example.org", MinVersion: tls.VersionTLS13}).Handshake()
	}()
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	hello := make([]byte, 8<<10)
	n, err := b.Read(hello)
	if err != nil {
		t.Fatal(err)
	}
	hello = hello[:n]
	if got := ClientHelloLen(hello); got != n {
		t.Fatalf("a %d-byte ClientHello record counted as %d", n, got)
	}
	if got := ClientHelloLen(hello[:200]); got != n {
		t.Fatalf("the hello's first part: %d, want the record's %d", got, n)
	}
	if got := ClientHelloLen(append(append([]byte(nil), hello...), 0x17, 3, 3, 0, 1, 0)); got != n {
		t.Fatalf("early data behind the hello counted: %d, want %d", got, n)
	}
	for name, b := range map[string][]byte{
		"empty":         nil,
		"short":         hello[:8],
		"http":          []byte("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"),
		"lab probe":     []byte("GET 1\n"),
		"server hello":  append([]byte{0x16, 3, 3, 0, 60, 0x02, 0, 0, 56}, make([]byte, 56)...),
		"app data":      append([]byte{0x17, 3, 3, 0, 60, 0x01, 0, 0, 56}, make([]byte, 56)...),
		"ssl2":          append([]byte{0x80, 0x2e, 0x01, 0x00, 0x02}, make([]byte, 60)...),
		"tiny hello":    {0x16, 3, 1, 0, 8, 0x01, 0, 0, 4, 0, 0, 0, 0},
		"two messages":  append([]byte{0x16, 3, 1, 0, 100, 0x01, 0, 0, 40}, make([]byte, 100)...),
		"over the cap":  append([]byte{0x16, 3, 1, 0x40, 0x00, 0x01, 0, 0x3f, 0xfc}, make([]byte, 100)...),
		"empty record":  {0x16, 3, 1, 0, 0, 0x01, 0, 0, 40},
		"wrong version": append([]byte{0x16, 2, 0, 0, 60, 0x01, 0, 0, 56}, make([]byte, 56)...),
	} {
		if got := ClientHelloLen(b); got != 0 {
			t.Errorf("%s: counted %d bytes as a ClientHello", name, got)
		}
	}
	// A hello split over records: the first record only.
	split := append([]byte{0x16, 3, 1, 0, 50, 0x01, 0, 1, 0}, make([]byte, 300)...)
	if got := ClientHelloLen(split); got != 55 {
		t.Fatalf("split hello: %d, want 55", got)
	}
}
