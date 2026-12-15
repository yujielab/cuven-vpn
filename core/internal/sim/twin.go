//go:build sim

package sim

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The real stack in the bubble (F8): the client is a real wg.Tunnel (wireguard-go, the HTTPS/3 carrier with its
// envelopes, the throttle controller), dialing over the Path through netpath.SimRoute; the relay is the real
// cuventransport HTTPS/3 relay serving on the Path's relay end; behind it a real wireguard-go server, reached through
// an in-memory upstream (cuventransport.SimUpstream). Inner traffic is the TCP model, carried in IPv4/UDP packets
// through the tunnel. Only the sockets are in-memory; every protocol layer is the production code.

// Addresses of the stack. The relay's address is only a name for the route; nothing leaves the process.
var (
	relayAddr    = endpointAddrs[1]
	upstreamAddr = netip.MustParseAddrPort("127.0.0.1:51820")
	clientInner  = netip.MustParseAddr("10.77.0.2")
	serverInner  = netip.MustParseAddr("10.77.0.1")
)

// Stack is the real client, relay and WireGuard server over one Path, in a bubble.
type Stack struct {
	Path   *Path
	Client *wg.Tunnel
	server *device.Device
	srvTUN *chanTUN
	up     *upstream
	cancel context.CancelFunc
	relay  chan error
	// restoreDownlink undoes installDownlinkSwitch (downlink.go).
	restoreDownlink func()
}

// StartStack builds the stack over path inside the caller's bubble. carriers is the client's carrier list (nil: 仅
// HTTPS/3). Close it before the bubble ends.
func StartStack(path *Path, carriers []wg.Carrier) (*Stack, error) {
	return StartStackWith(path, StackOptions{Carriers: carriers})
}

// StackOptions varies StartStackWith.
type StackOptions struct {
	// Carriers is the client's carrier list (nil: 仅 HTTPS/3).
	Carriers []wg.Carrier
	// RelayConn, when set, is the relay's socket in place of the Path's relay end, and Endpoint the address the
	// client dials over the real network (no SimRoute): the stack then runs in real time on real sockets, as the
	// field lab's runs do (DESIGN18), and path may be nil.
	RelayConn net.PacketConn
	Endpoint  string
	// TCPListener, when set with RelayConn (a *net.UDPConn) or alone, makes the relay serve the TCP carrier too
	// (cuventransport.ServeHTTPSRelay), as a deployed relay does.
	TCPListener net.Listener
	// Config, when set, changes the client's configuration before it opens.
	Config func(*wg.Config)
	// Relay, when set, changes the relay's configuration before it serves (its WP-NEG offer, for one).
	Relay func(*cuventransport.RelayConfig)
	// RelayKey, when set, is the relay's transport key (32 bytes) in place of a random one, so stacks opened one
	// after another meet the same relay identity (the client remembers relays by key and address).
	RelayKey []byte
	// ToServer, when set, sees every WireGuard message the relay forwards to the server, when it arrives (the
	// field lab marks the handshake initiation in its traces with it).
	ToServer func(msg []byte)
	// HTTPS3 is the relay's HTTPS/3 options (zero: no cover, as before).
	HTTPS3 cuventransport.HTTPS3Options
}

// StartStackWith is StartStack with options.
func StartStackWith(path *Path, o StackOptions) (*Stack, error) {
	carriers := o.Carriers
	serverTLS, clientTLS, err := SelfSigned()
	if err != nil {
		return nil, err
	}
	clientKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	serverKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	psk, relayKey := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(psk)
	_, _ = rand.Read(relayKey)
	if len(o.RelayKey) == 32 {
		relayKey = append([]byte(nil), o.RelayKey...)
	}

	s := &Stack{Path: path, srvTUN: newChanTUN(1420), relay: make(chan error, 1)}
	up := newUpstream()
	up.observe = o.ToServer
	s.up = up
	s.server = device.NewDevice(s.srvTUN, up.bind(), device.NewLogger(device.LogLevelSilent, ""))
	// Kept from creation, not only once closed: a stack that fails before Close is returned to no caller.
	keptMu.Lock()
	keptStacks = append(keptStacks, s)
	keptMu.Unlock()
	if err := s.server.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(serverKey.Bytes()), upstreamAddr.Port(), hex.EncodeToString(clientKey.PublicKey().Bytes()),
		hex.EncodeToString(psk), clientInner)); err != nil {
		return nil, err
	}
	// The server's peer holds the queues whose finalizers would run outside the bubble once Close drops it
	// (keptStacks's note); keep it with the stack.
	var clientPub device.NoisePublicKey
	copy(clientPub[:], clientKey.PublicKey().Bytes())
	if p := s.server.LookupPeer(clientPub); p != nil {
		keptMu.Lock()
		keptPeers = append(keptPeers, p)
		keptMu.Unlock()
	}
	if err := s.server.Up(); err != nil {
		return nil, err
	}
	cuventransport.SimUpstream(up.dial)
	relayConn, endpoint := o.RelayConn, o.Endpoint
	if relayConn == nil && o.TCPListener == nil {
		netpath.SimRoute(func(remote netip.AddrPort) (net.PacketConn, net.Addr, error) {
			if remote != relayAddr {
				return nil, nil, errors.New("sim: unknown relay")
			}
			return path.Endpoint(0), path.Endpoint(0).RemoteAddr(), nil
		})
		relayConn, endpoint = path.Endpoint(1), relayAddr.String()
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.restoreDownlink = installDownlinkSwitch()
	relayCfg := cuventransport.RelayConfig{Key: relayKey, Upstream: upstreamAddr, MaxPeersPerIP: 64}
	if o.Relay != nil {
		o.Relay(&relayCfg)
	}
	go func() {
		if o.TCPListener != nil {
			udp, _ := relayConn.(*net.UDPConn)
			tcpTLS := serverTLS.Clone()
			tcpTLS.NextProtos = nil // the relay sets the TCP carrier's ALPN
			s.relay <- cuventransport.ServeHTTPSRelay(ctx, udp, o.TCPListener, serverTLS, tcpTLS, relayCfg, o.HTTPS3)
			return
		}
		s.relay <- cuventransport.ServeHTTPS3RelayOver(ctx, relayConn, serverTLS, relayCfg, o.HTTPS3)
	}()
	leaf := sha256.Sum256(serverTLS.Certificates[0].Certificate[0])
	if carriers == nil {
		carriers = []wg.Carrier{wg.CarrierHTTPS3}
	}
	cfg := wg.Config{
		Endpoint:       endpoint,
		PrivateKey:     base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey:  base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:   base64.StdEncoding.EncodeToString(psk),
		TransportKey:   base64.RawStdEncoding.EncodeToString(relayKey),
		HTTPS3:         true,
		ServerName:     clientTLS.ServerName,
		CertificatePin: leaf[:],
		Carriers:       carriers,
	}
	if o.Config != nil {
		o.Config(&cfg)
	}
	s.Client, err = wg.Open(ctx, cfg, 1280)
	if err != nil {
		s.Close()
		if path == nil {
			return nil, fmt.Errorf("open the tunnel: %w", err)
		}
		up2, down2 := path.Stats()
		return nil, fmt.Errorf("open the tunnel: %w (path up %+v down %+v; upstream dials %d, to server %d, from server %d)",
			err, up2, down2, up.dials.get(), up.toServer.get(), up.fromServer.get())
	}
	return s, nil
}

// Conns returns the inner endpoints: the client's (in the tunnel) and the server's (behind the WireGuard server),
// each a net.PacketConn of IPv4/UDP packets to the other. ctx ends their readers.
func (s *Stack) Conns(ctx context.Context) (client, server net.PacketConn) {
	return &innerConn{ctx: ctx, local: clientInner, remote: serverInner,
			write: s.Client.WritePacket, read: s.Client.ReadPacket},
		&innerConn{ctx: ctx, local: serverInner, remote: clientInner,
			write: s.srvTUN.inject, read: s.srvTUN.receive}
}

// Close stops the client, the relay and the server and restores the process's sockets.
func (s *Stack) Close() {
	if s.Client != nil {
		_ = s.Client.Close()
	}
	s.cancel()
	<-s.relay
	if s.restoreDownlink != nil {
		s.restoreDownlink()
	}
	s.server.Close()
	s.up.close()
	netpath.SimRoute(nil)
	cuventransport.SimUpstream(nil)
	keptMu.Lock()
	keptStacks = append(keptStacks, s)
	keptMu.Unlock()
}

// keptStacks holds every closed stack for the test binary's life. wireguard-go sets finalizers on its queues
// (device.flushInboundQueue) that receive from channels made in the bubble; a finalizer runs outside any bubble, so Go
// aborts the binary ("receive on synctest channel from outside bubble", seen once in CI's -tags sim run). Kept
// reachable, the devices are never finalized.
var (
	keptMu     sync.Mutex
	keptStacks []*Stack
	keptPeers  []*device.Peer // the server's peers: Close drops them from the kept device
)

// upstream is the relay's in-memory link to the WireGuard server: every relay session dials its own pair; the
// server's bind receives from all of them and answers each on its own.
type upstream struct {
	// dials, toServer and fromServer count sessions and packets, for diagnostics.
	dials, toServer, fromServer atomicCounter
	mu                          sync.Mutex
	sessions                    map[int]*dgramEnd
	next                        int
	in                          chan upstreamPacket
	closed                      chan struct{}
	once                        sync.Once
	observe                     func([]byte)
}

type upstreamPacket struct {
	data    []byte
	session int
}

func newUpstream() *upstream {
	return &upstream{sessions: map[int]*dgramEnd{}, in: make(chan upstreamPacket, 4096), closed: make(chan struct{})}
}

// close ends the session readers.
func (u *upstream) close() {
	close(u.closed)
}

// dial is cuventransport's dialUpstream in the bubble.
func (u *upstream) dial(*net.UDPAddr) (net.Conn, error) {
	u.dials.add()
	relaySide, serverSide := dgramPair()
	u.mu.Lock()
	id := u.next
	u.next++
	u.sessions[id] = serverSide
	u.mu.Unlock()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := serverSide.Read(buf)
			if err != nil {
				return
			}
			u.toServer.add()
			if u.observe != nil {
				u.observe(buf[:n])
			}
			select {
			case u.in <- upstreamPacket{data: append([]byte(nil), buf[:n]...), session: id}:
			case <-u.closed:
				return
			}
		}
	}()
	return relaySide, nil
}

func (u *upstream) bind() conn.Bind { return &upstreamBind{u: u} }

// upstreamBind is the WireGuard server's conn.Bind on the upstream. wireguard-go closes and reopens its bind (at Up,
// on a port change), so each Open has its own stop channel.
type upstreamBind struct {
	u    *upstream
	mu   sync.Mutex
	stop chan struct{}
}

type upstreamEndpoint struct{ session int }

func (upstreamEndpoint) ClearSrc()             {}
func (e upstreamEndpoint) SrcToString() string { return "" }
func (e upstreamEndpoint) DstToString() string { return fmt.Sprintf("relay-session-%d", e.session) }
func (e upstreamEndpoint) DstToBytes() []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(e.session))
}
func (e upstreamEndpoint) DstIP() netip.Addr { return upstreamAddr.Addr() }
func (e upstreamEndpoint) SrcIP() netip.Addr { return upstreamAddr.Addr() }

func (b *upstreamBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	stop := make(chan struct{})
	b.mu.Lock()
	b.stop = stop
	b.mu.Unlock()
	receive := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case p := <-b.u.in:
			sizes[0] = copy(packets[0], p.data)
			eps[0] = upstreamEndpoint{session: p.session}
			return 1, nil
		case <-stop:
			return 0, net.ErrClosed
		}
	}
	return []conn.ReceiveFunc{receive}, port, nil
}

func (b *upstreamBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil {
		close(b.stop)
		b.stop = nil
	}
	return nil
}

func (b *upstreamBind) SetMark(uint32) error { return nil }
func (b *upstreamBind) BatchSize() int       { return 1 }

func (b *upstreamBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(upstreamEndpoint)
	if !ok {
		return errors.New("sim: unknown endpoint")
	}
	b.u.mu.Lock()
	end := b.u.sessions[e.session]
	b.u.mu.Unlock()
	if end == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		b.u.fromServer.add()
		if _, err := end.Write(buf); err != nil {
			return err
		}
	}
	return nil
}

func (b *upstreamBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	return upstreamEndpoint{}, nil
}

// dgramEnd is one end of an in-memory datagram pair: a net.Conn whose reads block on a channel (durable in a
// bubble) and whose writes never block (a full queue drops, as a socket buffer does).
type dgramEnd struct {
	in, out chan []byte
	closed  chan struct{}
	peer    *dgramEnd
	once    sync.Once
}

func dgramPair() (*dgramEnd, *dgramEnd) {
	a2b, b2a := make(chan []byte, 4096), make(chan []byte, 4096)
	a := &dgramEnd{in: b2a, out: a2b, closed: make(chan struct{})}
	b := &dgramEnd{in: a2b, out: b2a, closed: make(chan struct{})}
	a.peer, b.peer = b, a
	return a, b
}

func (d *dgramEnd) Read(p []byte) (int, error) {
	select {
	case m := <-d.in:
		return copy(p, m), nil
	case <-d.closed:
		return 0, net.ErrClosed
	case <-d.peer.closed:
		return 0, net.ErrClosed
	}
}

func (d *dgramEnd) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, net.ErrClosed
	case d.out <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}

func (d *dgramEnd) Close() error {
	d.once.Do(func() { close(d.closed) })
	return nil
}

func (d *dgramEnd) LocalAddr() net.Addr              { return net.UDPAddrFromAddrPort(upstreamAddr) }
func (d *dgramEnd) RemoteAddr() net.Addr             { return net.UDPAddrFromAddrPort(upstreamAddr) }
func (d *dgramEnd) SetDeadline(time.Time) error      { return nil }
func (d *dgramEnd) SetReadDeadline(time.Time) error  { return nil }
func (d *dgramEnd) SetWriteDeadline(time.Time) error { return nil }

// chanTUN is the WireGuard server's tun.Device: packets the server decrypts come out of receive; packets injected
// go to the server to encrypt.
type chanTUN struct {
	mtu     int
	ingress chan []byte // to the server
	egress  chan []byte // from the server
	events  chan tun.Event
	done    chan struct{}
	once    sync.Once
}

func newChanTUN(mtu int) *chanTUN {
	t := &chanTUN{mtu: mtu, ingress: make(chan []byte, 1024), egress: make(chan []byte, 1024),
		events: make(chan tun.Event, 1), done: make(chan struct{})}
	t.events <- tun.EventUp
	return t
}

func (t *chanTUN) File() *os.File           { return nil }
func (t *chanTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *chanTUN) Name() (string, error)    { return "sim", nil }
func (t *chanTUN) Events() <-chan tun.Event { return t.events }
func (t *chanTUN) BatchSize() int           { return 1 }

func (t *chanTUN) Close() error {
	t.once.Do(func() {
		close(t.done)
		close(t.events) // ends wireguard-go's TUN event reader
	})
	return nil
}

func (t *chanTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case p := <-t.ingress:
		sizes[0] = copy(bufs[0][offset:], p)
		return 1, nil
	case <-t.done:
		return 0, os.ErrClosed
	}
}

func (t *chanTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		select {
		case t.egress <- append([]byte(nil), b[offset:]...):
		case <-t.done:
			return 0, os.ErrClosed
		default: // full: dropped, as a TUN queue drops
		}
	}
	return len(bufs), nil
}

func (t *chanTUN) inject(p []byte) error {
	select {
	case t.ingress <- append([]byte(nil), p...):
	case <-t.done:
		return net.ErrClosed
	default:
	}
	return nil
}

func (t *chanTUN) receive(ctx context.Context) ([]byte, error) {
	select {
	case p := <-t.egress:
		return p, nil
	case <-t.done:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// innerConn is a net.PacketConn of IPv4/UDP packets inside the tunnel: WriteTo wraps the payload, ReadFrom unwraps
// it. Checksums are left zero: nothing on the way checks them.
type innerConn struct {
	ctx           context.Context
	local, remote netip.Addr
	write         func([]byte) error
	read          func(context.Context) ([]byte, error)
}

const innerPort = 5001

func (c *innerConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	packet := make([]byte, 28+len(b))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	packet[8] = 64
	packet[9] = 17
	src, dst := c.local.As4(), c.remote.As4()
	copy(packet[12:16], src[:])
	copy(packet[16:20], dst[:])
	binary.BigEndian.PutUint16(packet[10:], ipv4Checksum(packet[:20]))
	binary.BigEndian.PutUint16(packet[20:], innerPort)
	binary.BigEndian.PutUint16(packet[22:], innerPort)
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(b)))
	copy(packet[28:], b)
	if err := c.write(packet); err != nil {
		return 0, err
	}
	return len(b), nil
}

func ipv4Checksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func (c *innerConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		p, err := c.read(c.ctx)
		if err != nil {
			return 0, nil, net.ErrClosed
		}
		if len(p) < 28 || p[0]>>4 != 4 || p[9] != 17 {
			continue
		}
		return copy(b, p[28:]), tunnelAddr{}, nil
	}
}

func (c *innerConn) Close() error                     { return nil }
func (c *innerConn) LocalAddr() net.Addr              { return tunnelAddr{} }
func (c *innerConn) RemoteAddr() net.Addr             { return tunnelAddr{} }
func (c *innerConn) SetDeadline(time.Time) error      { return nil }
func (c *innerConn) SetReadDeadline(time.Time) error  { return nil }
func (c *innerConn) SetWriteDeadline(time.Time) error { return nil }

type atomicCounter struct{ n atomic.Int64 }

func (c *atomicCounter) add()       { c.n.Add(1) }
func (c *atomicCounter) get() int64 { return c.n.Load() }
