package chrometls

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"

	utls "github.com/refraction-networking/utls"
)

// helloTap records the first TLS record a server reads.
type helloTap struct {
	net.Conn
	mu    *sync.Mutex
	hello *[]byte
	buf   []byte
	done  bool // this connection's hello was captured
}

func (h *helloTap) Read(b []byte) (int, error) {
	n, err := h.Conn.Read(b)
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.done {
		h.buf = append(h.buf, b[:n]...)
		if len(h.buf) >= 5 {
			l := int(h.buf[3])<<8 | int(h.buf[4])
			if len(h.buf) >= 5+l {
				*h.hello = bytes.Clone(h.buf[5 : 5+l])
				h.done = true
			}
		}
	}
	return n, err
}

type tapListener struct {
	net.Listener
	mu    sync.Mutex
	hello []byte
}

func (l *tapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.hello = nil
	l.mu.Unlock()
	return &helloTap{Conn: c, mu: &l.mu, hello: &l.hello}, nil
}

func (l *tapListener) last() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.hello)
}

func tokenOf(transcript []byte) []byte {
	mac := hmac.New(sha256.New, []byte("test key"))
	mac.Write(transcript)
	return mac.Sum(nil)
}

func TestClientRandomHook(t *testing.T) {
	config, _, pin := newServerTLS(t)
	inner, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapListener{Listener: inner}
	ln := tls.NewListener(tap, config)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.(*tls.Conn).Handshake()
				c.Write([]byte{1})
				io.Copy(io.Discard, c)
			}()
		}
	}()
	cache := utls.NewLRUClientSessionCache(4)
	var seen [][]byte
	hook := func(transcript []byte) ([]byte, error) {
		prime, err := helloPrime(transcript)
		if err != nil {
			return nil, err
		}
		seen = append(seen, prime)
		return tokenOf(prime), nil
	}
	for i, wantResume := range []bool{false, true} {
		conn, err := net.Dial("tcp4", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c, err := Client(t.Context(), conn, Options{Pin: pin, ServerName: "relay.test", SessionCache: cache, ClientRandom: hook})
		if err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		var b [1]byte
		io.ReadFull(c, b[:]) // delivers the session ticket
		if c.ConnectionState().DidResume != wantResume {
			t.Fatalf("handshake %d: resumed %v", i, !wantResume)
		}
		c.Close()
		raw := tap.last()
		random := raw[6:38]
		transcript, err := truncateBeforeBinders(raw)
		if err != nil {
			t.Fatal(err)
		}
		zeroed := bytes.Clone(transcript)
		clear(zeroed[6:38])
		if !bytes.Equal(zeroed, seen[i]) {
			t.Fatalf("handshake %d: the server's hello differs from the hook's transcript", i)
		}
		if !bytes.Equal(random, tokenOf(zeroed)) {
			t.Fatalf("handshake %d: client_random is not the hook's", i)
		}
		if wantResume && len(transcript) == len(raw) {
			t.Fatal("resumed hello has no binders")
		}
	}
	for name, bad := range map[string]ClientRandomFunc{
		"error": func([]byte) ([]byte, error) { return nil, errors.New("no") },
		"short": func([]byte) ([]byte, error) { return make([]byte, 31), nil },
	} {
		conn, _ := net.Dial("tcp4", inner.Addr().String())
		if c, err := Client(t.Context(), conn, Options{Pin: pin, ClientRandom: bad}); err == nil {
			c.Close()
			t.Fatalf("%s: handshake succeeded", name)
		}
	}
}

func TestTruncateBeforeBinders(t *testing.T) {
	for _, bad := range [][]byte{nil, {1, 0, 0, 1, 0}, append([]byte{1, 0, 0, 41}, make([]byte, 40)...), append([]byte{1, 0, 0, 40}, append(make([]byte, 39), 9)...)} {
		if _, err := truncateBeforeBinders(bad); err == nil {
			t.Fatalf("%x accepted", bad)
		}
	}
}

func FuzzTruncateBeforeBinders(f *testing.F) {
	f.Add(append([]byte{1, 0, 0, 40}, make([]byte, 40)...))
	f.Fuzz(func(t *testing.T, m []byte) {
		out, err := truncateBeforeBinders(m)
		if err == nil && (len(out) > len(m) || !bytes.Equal(out, m[:len(out)])) {
			t.Fatal("not a prefix")
		}
	})
}

// helloPrime is what mirage.Digest hashes (X4): the hook's input must be a
// whole ClientHello handshake message with a zero random; hello′ is it cut
// before the PSK binders.
func helloPrime(m []byte) ([]byte, error) {
	if len(m) < 38 || int(m[1])<<16|int(m[2])<<8|int(m[3]) != len(m)-4 {
		return nil, errors.New("the hook was not given a whole ClientHello")
	}
	if !bytes.Equal(m[6:38], make([]byte, 32)) {
		return nil, errors.New("the hook's ClientHello has a random")
	}
	return truncateBeforeBinders(m)
}
