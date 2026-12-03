package doh

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// Plain is 标准's fallback upstream (DESIGN13 §3.4): plain DNS to the profile's server, inside the tunnel, through
// the core's client stack: exactly where the system's queries go today, so falling back is never weaker than today.
// Strict modes never use it. A truncated UDP answer is asked again over TCP.
type Plain struct {
	server netip.AddrPort
	stack  *tunnel.Client
}

// NewPlain returns a plain upstream to server (port 53 when zero).
func NewPlain(server netip.AddrPort, stack *tunnel.Client) (*Plain, error) {
	if !server.Addr().IsValid() || stack == nil {
		return nil, errors.New("doh: plain upstream needs a server and the client stack")
	}
	if server.Port() == 0 {
		server = netip.AddrPortFrom(server.Addr(), 53)
	}
	return &Plain{server: netip.AddrPortFrom(server.Addr().Unmap(), server.Port()), stack: stack}, nil
}

var errPlainAnswer = errors.New("doh: no matching plain answer")

// Exchange sends query (whose ID is replaced by a random one on the wire and restored in the answer) and returns the
// answer appended to buf[:0].
func (p *Plain) Exchange(ctx context.Context, query, buf []byte) ([]byte, error) {
	if len(query) < 12 || len(query) > MaxMessage {
		return nil, errTooLarge
	}
	if err := ctx.Err(); err != nil {
		return nil, err // never start a plain query for a caller that has given up (a closing resolver)
	}
	id := uint16(rand.Uint32())
	wire := append(make([]byte, 0, len(query)), query...)
	defer clear(wire)
	original := binary.BigEndian.Uint16(wire)
	binary.BigEndian.PutUint16(wire, id)
	answer, err := p.udp(ctx, wire, buf, id)
	if err == nil && len(answer) >= 12 && answer[2]&0x02 != 0 {
		answer, err = p.tcp(ctx, wire, answer, id)
	}
	if err != nil {
		return nil, err
	}
	binary.BigEndian.PutUint16(answer, original)
	return answer, nil
}

func (p *Plain) udp(ctx context.Context, wire, buf []byte, id uint16) ([]byte, error) {
	conn, err := p.stack.DialUDP(p.server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(DefaultTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	answer := buf[:cap(buf)]
	if len(answer) < 4096 {
		answer = make([]byte, 4096)
	}
	for {
		n, err := conn.Read(answer)
		if err != nil {
			clear(answer)
			return nil, err
		}
		// A stray datagram is skipped; only the answer with our ID ends the wait.
		if n >= 12 && binary.BigEndian.Uint16(answer) == id && answer[2]&0x80 != 0 {
			return answer[:n], nil
		}
	}
}

func (p *Plain) tcp(ctx context.Context, wire, buf []byte, id uint16) ([]byte, error) {
	conn, err := p.stack.DialTCP(ctx, p.server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(wire)), uint16(len(wire)))
	framed = append(framed, wire...)
	defer clear(framed)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	clear(buf[:cap(buf)])
	answer := buf[:0]
	if cap(answer) < n {
		answer = make([]byte, 0, n)
	}
	answer = answer[:n]
	if _, err := io.ReadFull(conn, answer); err != nil {
		clear(answer)
		return nil, err
	}
	if n < 12 || binary.BigEndian.Uint16(answer) != id {
		clear(answer)
		return nil, errPlainAnswer
	}
	return answer, nil
}
