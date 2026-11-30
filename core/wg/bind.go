package wg

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"golang.zx2c4.com/wireguard/conn"
)

type probeAttempt struct {
	token [cuventransport.TokenSize]byte
	ack   chan struct{}
}

type relayCarrier interface {
	readPacket([]byte) ([]byte, error)
	writePacket([]byte) error
	// maxEnvelope is the largest envelope the carrier currently sends
	// without falling back to a slower path.
	maxEnvelope() int
	localPort() uint16
	// done is closed when the carrier can no longer exchange envelopes.
	done() <-chan struct{}
	// packetsReceived counts authenticated transport packets below the
	// envelopes, or is zero for a carrier without them. It never decreases.
	packetsReceived() uint64
	Close() error
}

type relaySession struct {
	relayCarrier
	codec *cuventransport.Codec
}

type relayDial func(uint16) (*relaySession, error)

type relayBind struct {
	endpoint *conn.StdNetEndpoint
	dial     relayDial

	mu     sync.Mutex
	socket *relaySession
	waiter atomic.Pointer[probeAttempt]
	// received counts envelopes from the relay that passed authentication.
	received atomic.Uint64
}

var _ conn.Bind = (*relayBind)(nil)

func newRelayBind(endpoint netip.AddrPort, dial relayDial) *relayBind {
	return &relayBind{endpoint: &conn.StdNetEndpoint{AddrPort: endpoint}, dial: dial}
}

func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	if b.dial == nil {
		return nil, 0, net.ErrClosed
	}
	dial := b.dial
	// A reconnect creates a fresh Tunnel and reconnects with the latest
	// network settings. Release the startup closure after this attempt.
	b.dial = nil
	socket, err := dial(port)
	if err != nil {
		return nil, 0, err
	}
	b.socket = socket
	var datagram [cuventransport.MaxDatagramSize + 1]byte
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		if len(packets[0]) < cuventransport.MaxPayloadSize {
			return 0, io.ErrShortBuffer
		}
		for {
			packet, err := socket.readPacket(datagram[:])
			if err != nil {
				return 0, err
			}
			kind, payload, err := socket.codec.OpenTo(cuventransport.ServerToClient, packets[0][:0], packet)
			if err != nil {
				continue
			}
			b.received.Add(1)
			switch kind {
			case cuventransport.Data:
				sizes[0] = len(payload)
				endpoints[0] = b.endpoint
				return 1, nil
			case cuventransport.ProbeAck:
				wait := b.waiter.Load()
				if wait != nil && bytes.Equal(wait.token[:], payload) && b.waiter.CompareAndSwap(wait, nil) {
					close(wait.ack)
				}
			}
		}
	}
	return []conn.ReceiveFunc{receive}, socket.localPort(), nil
}

// session returns the open carrier session, or nil.
func (b *relayBind) session() *relaySession {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.socket
}

func (b *relayBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.socket == nil {
		return nil
	}
	err := b.socket.Close()
	b.socket = nil
	return err
}

func (b *relayBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || endpoint != b.endpoint.AddrPort {
		return nil, errors.New("WireGuard endpoint must match the Cuven relay")
	}
	return b.endpoint, nil
}

func (b *relayBind) BatchSize() int { return packetBatchSize }

func (b *relayBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("Cuven relay does not support packet markings")
	}
	return nil
}

func (b *relayBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	if endpoint != b.endpoint {
		return conn.ErrWrongEndpointType
	}
	for _, data := range buffers {
		if err := b.send(cuventransport.Data, data); err != nil {
			return err
		}
	}
	return nil
}

func (b *relayBind) send(kind cuventransport.Kind, payload []byte) error {
	b.mu.Lock()
	socket := b.socket
	b.mu.Unlock()
	if socket == nil {
		return net.ErrClosed
	}
	limit := socket.maxEnvelope()
	if len(payload)+envelopeOverhead > limit {
		// The envelope takes the fallback path whatever its padding, so
		// pad it as usual rather than reveal its exact length there.
		limit = cuventransport.MaxDatagramSize
	}
	packet, err := socket.codec.SealLimit(cuventransport.ClientToServer, kind, payload, limit)
	if err != nil {
		return err
	}
	return socket.writePacket(packet)
}

// transientBackoff is the pause between consecutive transient read errors,
// so a stream of ICMP errors cannot turn the receive loop into a busy loop.
const transientBackoff = 100 * time.Millisecond

type udpCarrier struct {
	*net.UDPConn
	closed chan struct{}
	close  sync.Once
}

func dialUDPRelay(endpoint netip.AddrPort, port uint16) (relayCarrier, error) {
	socket, err := net.DialUDP("udp", &net.UDPAddr{Port: int(port)}, net.UDPAddrFromAddrPort(endpoint))
	if err != nil {
		return nil, err
	}
	return &udpCarrier{UDPConn: socket, closed: make(chan struct{})}, nil
}

func (s *udpCarrier) readPacket(buffer []byte) ([]byte, error) {
	n, err := readSkippingTransient(s.Read, buffer, s.closed)
	return buffer[:n], err
}

// readSkippingTransient retries reads that failed because of an ICMP error
// or a temporary loss of the route. Such errors leave a connected UDP socket
// usable, but WireGuard stops its receive loop on any error it does not
// consider temporary. The first retry is immediate; later consecutive
// retries wait transientBackoff unless done is closed.
func readSkippingTransient(read func([]byte) (int, error), buffer []byte, done <-chan struct{}) (int, error) {
	var backoff *time.Timer
	defer func() {
		if backoff != nil {
			backoff.Stop()
		}
	}()
	for failures := 0; ; failures++ {
		n, err := read(buffer)
		if err == nil || !transientSocketError(err) {
			return n, err
		}
		if failures == 0 {
			continue
		}
		if backoff == nil {
			backoff = time.NewTimer(transientBackoff)
		} else {
			backoff.Reset(transientBackoff)
		}
		select {
		case <-done:
			return 0, net.ErrClosed
		case <-backoff.C:
		}
	}
}

func transientSocketError(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ENETDOWN)
}

func (s *udpCarrier) writePacket(packet []byte) error {
	_, err := s.Write(packet)
	return err
}

func (s *udpCarrier) maxEnvelope() int { return cuventransport.MaxDatagramSize }

func (s *udpCarrier) done() <-chan struct{} { return s.closed }

func (s *udpCarrier) packetsReceived() uint64 { return 0 }

func (s *udpCarrier) localPort() uint16 {
	return uint16(s.LocalAddr().(*net.UDPAddr).Port)
}

func (s *udpCarrier) Close() error {
	s.close.Do(func() { close(s.closed) })
	return s.UDPConn.Close()
}

func (b *relayBind) probe(ctx context.Context) error {
	wait := &probeAttempt{ack: make(chan struct{})}
	if _, err := rand.Read(wait.token[:]); err != nil {
		return err
	}
	b.waiter.Store(wait)
	defer b.waiter.CompareAndSwap(wait, nil)
	retry := time.NewTicker(350 * time.Millisecond)
	defer retry.Stop()
	for {
		if err := b.send(cuventransport.Probe, wait.token[:]); errors.Is(err, net.ErrClosed) {
			return err
		}
		select {
		case <-wait.ack:
			return nil
		case <-ctx.Done():
			return fmt.Errorf("Cuven relay probe: %w", ctx.Err())
		case <-retry.C:
		}
	}
}
