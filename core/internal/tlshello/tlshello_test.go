package tlshello

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// clientHello returns the first bytes a crypto/tls client sends for serverName: TLS records holding its ClientHello.
func clientHello(t testing.TB, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: serverName, InsecureSkipVerify: serverName == ""})
		_ = conn.Handshake()
		_ = conn.Close()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	var out []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := server.Read(buf)
		out = append(out, buf[:n]...)
		if err != nil {
			t.Fatalf("read the ClientHello: %v", err)
		}
		if len(out) >= 5 && len(out) >= 5+int(binary.BigEndian.Uint16(out[3:5])) {
			return out
		}
	}
}

// records splits a handshake byte stream into TLS handshake records of at most size bytes each.
func records(handshake []byte, size int) []byte {
	var out []byte
	for len(handshake) > 0 {
		n := min(len(handshake), size)
		out = append(out, 0x16, 3, 1)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
		out = append(out, handshake[:n]...)
		handshake = handshake[n:]
	}
	return out
}

func TestParseRealClientHello(t *testing.T) {
	for _, name := range []string{"example.com", "a.b.c.example.net", ""} {
		data := clientHello(t, name)
		if result, sni := Parse(data); result != Done || sni != name {
			t.Fatalf("Parse(%q hello) = %v, %q", name, result, sni)
		}
		handshake := data[5:]
		if result, sni := ParseHandshake(handshake); result != Done || sni != name {
			t.Fatalf("ParseHandshake(%q hello) = %v, %q", name, result, sni)
		}
		// Every prefix is a valid beginning, in both layers.
		for n := range len(data) {
			if result, _ := Parse(data[:n]); result != More {
				t.Fatalf("Parse of the first %d of %d bytes = %v", n, len(data), result)
			}
		}
		for n := range len(handshake) {
			if result, _ := ParseHandshake(handshake[:n]); result != More {
				t.Fatalf("ParseHandshake of the first %d of %d bytes = %v", n, len(handshake), result)
			}
		}
		// The same message split into small records, and with bytes after it.
		for _, size := range []int{1, 7, 100, 512} {
			if result, sni := Parse(records(handshake, size)); result != Done || sni != name {
				t.Fatalf("Parse in %d-byte records = %v, %q", size, result, sni)
			}
		}
		if result, sni := ParseHandshake(append(bytes.Clone(handshake), 0x14, 0, 0, 1, 1)); result != Done || sni != name {
			t.Fatalf("ParseHandshake with trailing bytes = %v, %q", result, sni)
		}
	}
}

func TestParseRefuses(t *testing.T) {
	hello := clientHello(t, "example.com")[5:]
	serverHello := bytes.Clone(hello)
	serverHello[0] = 2
	oversized := []byte{1, 0, 0x40, 1} // MaxHello + 1
	badSession := append([]byte{1, 0, 0, 40}, make([]byte, 40)...)
	badSession[4+34] = 0xff // a session id longer than the message
	for name, handshake := range map[string][]byte{
		"not a ClientHello": serverHello,
		"oversized":         oversized,
		"bad session id":    badSession,
	} {
		if result, _ := ParseHandshake(handshake); result != Invalid {
			t.Errorf("ParseHandshake(%s) = %v", name, result)
		}
		if result, _ := Parse(records(handshake, 16<<10)); result != Invalid {
			t.Errorf("Parse(%s) = %v", name, result)
		}
	}
	for name, data := range map[string][]byte{
		"application data": {0x17, 3, 3, 0, 1, 0},
		"SSLv2 version":    {0x16, 2, 0, 0, 1, 1},
		"empty record":     {0x16, 3, 1, 0, 0},
		"oversized record": {0x16, 3, 1, 0x41, 1},
	} {
		if result, _ := Parse(data); result != Invalid {
			t.Errorf("Parse(%s) = %v", name, result)
		}
	}
}

// FuzzParseHandshake checks that neither parser panics and that Parse of any handshake stream in records agrees with
// ParseHandshake of the stream.
func FuzzParseHandshake(f *testing.F) {
	for _, name := range []string{"example.com", ""} {
		f.Add(clientHello(f, name)[5:], uint16(512))
	}
	f.Add([]byte{1, 0, 0, 0}, uint16(1))
	f.Add([]byte{1, 0, 0, 2, 3, 3}, uint16(3))
	f.Fuzz(func(t *testing.T, handshake []byte, size uint16) {
		size = max(size%(16<<10), 1)
		want, wantSNI := ParseHandshake(handshake)
		got, gotSNI := Parse(records(handshake, int(size)))
		if got != want || gotSNI != wantSNI {
			t.Fatalf("Parse in %d-byte records = %v %q, ParseHandshake = %v %q", size, got, gotSNI, want, wantSNI)
		}
		_, _ = Parse(handshake)
	})
}
