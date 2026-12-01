package exempt

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

// The guard holds a direct TCP flow's first client bytes until they show which host the connection is for. A TLS
// ClientHello must name (SNI) a host the rules cover; an HTTP/1 request's Host must too. A connection that names
// another host, names none, or speaks HTTP/2 without TLS is reset before any byte leaves. Other protocols pass:
// they cannot select another site behind a shared address. Only the client-to-server direction is held, and the
// dial runs in parallel, so a server-first protocol is never delayed.

const (
	guardMaxHold  = 16 << 10
	guardDeadline = 2 * time.Second
)

type verdict uint8

const (
	verdictMore verdict = iota
	verdictPass
	verdictReject
)

var errGuardRejected = errors.New("direct flow rejected by the host check")

// classify decides on the client bytes seen so far.
func classify(data []byte, allowed func(string) bool) verdict {
	if len(data) == 0 {
		return verdictMore
	}
	if data[0] == 0x16 {
		return classifyTLS(data, allowed)
	}
	if v, ok := classifyHTTP(data, allowed); ok {
		return v
	}
	return verdictPass
}

// classifyTLS reassembles the first handshake message across records and reads its SNI.
func classifyTLS(data []byte, allowed func(string) bool) verdict {
	var handshake []byte
	for len(data) > 0 {
		if len(data) < 5 {
			return verdictMore
		}
		if data[0] != 0x16 || data[1] != 3 {
			return verdictReject
		}
		length := int(binary.BigEndian.Uint16(data[3:5]))
		if length == 0 || length > 1<<14+256 {
			return verdictReject
		}
		if len(data) < 5+length {
			handshake = append(handshake, data[5:]...)
			break
		}
		handshake = append(handshake, data[5:5+length]...)
		data = data[5+length:]
		if len(handshake) >= 4 && len(handshake) >= 4+int(handshake[1])<<16|int(handshake[2])<<8|int(handshake[3]) {
			break
		}
	}
	if len(handshake) < 4 {
		return verdictMore
	}
	if handshake[0] != 1 {
		return verdictReject
	}
	size := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if size > guardMaxHold {
		return verdictReject
	}
	if len(handshake) < 4+size {
		return verdictMore
	}
	sni, ok := clientHelloSNI(handshake[4 : 4+size])
	if !ok || sni == "" {
		return verdictReject
	}
	name, _, code := names.Normalize(sni)
	if code != names.OK || !allowed(name) {
		return verdictReject
	}
	return verdictPass
}

// clientHelloSNI returns the host_name of the server_name extension of a ClientHello body. ok is false for a
// malformed message.
func clientHelloSNI(body []byte) (string, bool) {
	r := reader{b: body}
	r.skip(2 + 32) // legacy_version, random
	r.skip(int(r.u8()))
	r.skip(int(r.u16()))
	r.skip(int(r.u8()))
	if r.bad {
		return "", false
	}
	if r.empty() {
		return "", true
	}
	extensions := reader{b: r.bytes(int(r.u16()))}
	if r.bad {
		return "", false
	}
	for !extensions.empty() {
		kind := extensions.u16()
		data := extensions.bytes(int(extensions.u16()))
		if extensions.bad {
			return "", false
		}
		if kind != 0 {
			continue
		}
		list := reader{b: data}
		entries := reader{b: list.bytes(int(list.u16()))}
		for !entries.empty() {
			nameType := entries.u8()
			host := entries.bytes(int(entries.u16()))
			if entries.bad {
				return "", false
			}
			if nameType == 0 {
				return string(host), true
			}
		}
		return "", !list.bad
	}
	return "", true
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) empty() bool { return len(r.b) == 0 }

func (r *reader) bytes(n int) []byte {
	if r.bad || n < 0 || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) u8() uint8 {
	b := r.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16() uint16 {
	b := r.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

var httpMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PRI "}

// classifyHTTP recognizes an HTTP/1 request (or the HTTP/2 prior-knowledge preface). ok is false when data is not
// HTTP.
func classifyHTTP(data []byte, allowed func(string) bool) (verdict, bool) {
	prefix := data
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	isHTTP := false
	for _, method := range httpMethods {
		if bytes.HasPrefix(data, []byte(method)) {
			isHTTP = true
			break
		}
		if len(data) < len(method) && strings.HasPrefix(method, string(prefix)) {
			return verdictMore, true
		}
	}
	if !isHTTP {
		return verdictPass, false
	}
	if bytes.HasPrefix(data, []byte("PRI ")) {
		return verdictReject, true // h2c: no Host header to check
	}
	end := bytes.Index(data, []byte("\r\n\r\n"))
	if end < 0 {
		return verdictMore, true
	}
	lines := strings.Split(string(data[:end]), "\r\n")
	request := strings.Fields(lines[0])
	if len(request) != 3 {
		return verdictReject, true
	}
	var hosts []string
	if target := request[1]; strings.Contains(target, "://") {
		rest := target[strings.Index(target, "://")+3:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		hosts = append(hosts, rest)
	} else if request[0] == "CONNECT" {
		hosts = append(hosts, target)
	}
	for _, line := range lines[1:] {
		colon := strings.IndexByte(line, ':')
		if colon > 0 && strings.EqualFold(strings.TrimSpace(line[:colon]), "host") {
			hosts = append(hosts, strings.TrimSpace(line[colon+1:]))
		}
	}
	if len(hosts) == 0 {
		return verdictReject, true
	}
	for _, host := range hosts {
		name, _, code := names.Normalize(host)
		if code != names.OK || !allowed(name) {
			return verdictReject, true
		}
	}
	return verdictPass, true
}

// guardConn holds the client's bytes until classify decides.
type guardConn struct {
	net.Conn
	allowed func(string) bool

	mu      sync.Mutex
	state   verdict
	held    []byte
	timer   *time.Timer
	onReset func()
}

func newGuardConn(conn net.Conn, allowed func(string) bool, onReset func()) *guardConn {
	g := &guardConn{Conn: conn, allowed: allowed, onReset: onReset}
	g.timer = time.AfterFunc(guardDeadline, func() {
		g.mu.Lock()
		undecided := g.state == verdictMore
		if undecided {
			g.state = verdictReject
			g.held = nil
		}
		g.mu.Unlock()
		if undecided {
			g.reset()
		}
	})
	return g
}

func (g *guardConn) reset() {
	if g.onReset != nil {
		g.onReset()
	}
	_ = g.Conn.Close()
}

func (g *guardConn) Write(b []byte) (int, error) {
	g.mu.Lock()
	switch g.state {
	case verdictPass:
		g.mu.Unlock()
		return g.Conn.Write(b)
	case verdictReject:
		g.mu.Unlock()
		return 0, errGuardRejected
	}
	if len(g.held)+len(b) > guardMaxHold {
		g.state = verdictReject
		g.held = nil
		g.mu.Unlock()
		g.timer.Stop()
		g.reset()
		return 0, errGuardRejected
	}
	g.held = append(g.held, b...)
	v := classify(g.held, g.allowed)
	switch v {
	case verdictMore:
		g.mu.Unlock()
		return len(b), nil
	case verdictReject:
		g.state = verdictReject
		g.held = nil
		g.mu.Unlock()
		g.timer.Stop()
		g.reset()
		return 0, errGuardRejected
	}
	g.state = verdictPass
	held := g.held
	g.held = nil
	// Flush under the lock so a concurrent Write cannot overtake the held bytes.
	_, err := g.Conn.Write(held)
	g.mu.Unlock()
	g.timer.Stop()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (g *guardConn) Close() error {
	g.timer.Stop()
	return g.Conn.Close()
}

// CloseWrite half-closes like the wrapped TCP connection, so copy loops can propagate a client's FIN.
func (g *guardConn) CloseWrite() error {
	if c, ok := g.Conn.(interface{ CloseWrite() error }); ok {
		return c.CloseWrite()
	}
	return nil
}
