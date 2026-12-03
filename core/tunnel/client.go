package tunnel

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// The core's own client stack (DESIGN13 §3.4, D13-RESOLVE): a small gVisor stack whose connections leave as IP packets
// from the device's tunnel address into the tunnel itself (the engine's writeCore), and whose replies the engine
// diverts back by their exact 4-tuple before the device sees them. It is the only way the resolver reaches its
// upstream: the stack has no socket, no route outside the tunnel and no listener, and the resolver's DNS-over-HTTPS
// client takes nothing but a *Client (TestDialerOnlyInTunnel). One path for WireGuard and Hysteria 2: both carry the
// packets like the device's.

// ClientPortFirst and ClientPortCount fix the client stack's local ports, 20000–20999: outside iOS's ephemeral range
// (49152–65535). A caller that tracks the device's flows may also pass ClientOptions.InUse to skip a port a device
// flow uses; core/mobile does not track flows in every mode and passes none, relying on that range.
const (
	ClientPortFirst = 20000
	ClientPortCount = 1000
)

const (
	clientQueueSize = 64
	// clientTCPBuffer bounds each direction of a client TCP connection: answers are ≤ 64 KiB and DoH responses
	// usually a few KiB (the resolver's heap budget is 1 MiB at 64 queries in flight).
	clientTCPBuffer = 16 << 10
	// clientTimeWait keeps a closed connection's port reserved, so a late segment of its peer is still diverted and
	// never reaches the device.
	clientTimeWait = 5 * time.Second
)

// ClientLinger is how long a retired client stack should still be offered the tunnel's packets (Deliver): a closed
// connection's late segments stay the stack's for its TIME_WAIT, never the device's.
const ClientLinger = clientTimeWait + time.Second

// ErrClientClosed is returned once the client stack is closed.
var ErrClientClosed = errors.New("tunnel client stack closed")

// errNoClientPort is returned when every port of the range is taken.
var errNoClientPort = errors.New("tunnel client stack: no free local port")

// ClientOptions configure a client stack.
type ClientOptions struct {
	// Local4 and Local6 are the device's tunnel addresses; at least one is valid. A connection uses the one of its
	// remote address's family.
	Local4, Local6 netip.Addr
	// MTU is the tunnel's; zero selects 1280.
	MTU uint32
	// Output sends the stack's packets into the tunnel (the engine's writeCore). It must not keep the slices.
	Output func(packets [][]byte) error
	// InUse, when set, reports whether a device flow uses local port port with protocol proto (6 TCP, 17 UDP); such
	// ports are skipped.
	InUse func(proto uint8, port uint16) bool
}

// portOwner is what a reserved local port belongs to: the exact remote of its connection.
type portOwner struct {
	proto  uint8
	local  netip.Addr
	remote netip.AddrPort
}

// Client is the core's client stack. Its methods are safe for concurrent use.
type Client struct {
	opts   ClientOptions
	stack  *stack.Stack
	link   *channel.Endpoint
	nic    tcpip.NICID
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	// ports[i] owns local port ClientPortFirst+i; nil is free. Deliver reads it without a lock.
	ports [ClientPortCount]atomic.Pointer[portOwner]
	next  atomic.Uint32

	injectMu  sync.Mutex
	closeOnce sync.Once

	// Counters for the resolver's report: packets out, packets diverted in, output errors.
	sent, diverted, outputErrors atomic.Uint64
}

// NewClient builds a client stack. The caller closes it.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Output == nil {
		return nil, errors.New("tunnel client stack: no output")
	}
	if !opts.Local4.Is4() {
		opts.Local4 = netip.Addr{}
	}
	if !opts.Local6.Is6() || opts.Local6.Is4In6() {
		opts.Local6 = netip.Addr{}
	}
	if !opts.Local4.IsValid() && !opts.Local6.IsValid() {
		return nil, errors.New("tunnel client stack: no local address")
	}
	if opts.MTU == 0 {
		opts.MTU = defaultMTU
	}
	if opts.MTU < defaultMTU || opts.MTU > 65535 {
		return nil, fmt.Errorf("tunnel client stack: unsupported MTU %d", opts.MTU)
	}
	// No NDP, DAD, MLD or IGMP: the zero options send nothing by themselves, so the stack is silent while idle.
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		opts: opts, stack: st, link: channel.New(clientQueueSize, opts.MTU, ""), nic: st.NextNICID(),
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	if err := c.configure(); err != nil {
		cancel()
		st.Close()
		st.Wait()
		return nil, fmt.Errorf("tunnel client stack: %s", err)
	}
	go c.output()
	return c, nil
}

func (c *Client) configure() tcpip.Error {
	st := c.stack
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: clientTCPBuffer, Max: clientTCPBuffer}
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: clientTCPBuffer, Max: clientTCPBuffer}
	timeWait := tcpip.TCPTimeWaitTimeoutOption(clientTimeWait)
	for _, opt := range []tcpip.SettableTransportProtocolOption{&send, &receive, &timeWait} {
		if err := st.SetTransportProtocolOption(tcp.ProtocolNumber, opt); err != nil {
			return err
		}
	}
	if err := st.CreateNIC(c.nic, c.link); err != nil {
		return err
	}
	var routes []tcpip.Route
	for _, local := range []netip.Addr{c.opts.Local4, c.opts.Local6} {
		if !local.IsValid() {
			continue
		}
		proto, subnet := tcpip.NetworkProtocolNumber(ipv4.ProtocolNumber), header.IPv4EmptySubnet
		if local.Is6() {
			proto, subnet = ipv6.ProtocolNumber, header.IPv6EmptySubnet
		}
		address := tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: tcpip.AddrFromSlice(local.AsSlice()).WithPrefix()}
		if err := st.AddProtocolAddress(c.nic, address, stack.AddressProperties{}); err != nil {
			return err
		}
		routes = append(routes, tcpip.Route{Destination: subnet, NIC: c.nic})
	}
	st.SetRouteTable(routes)
	return nil
}

// output hands the stack's packets to the tunnel, a few at a time.
func (c *Client) output() {
	defer close(c.done)
	var batch [16][]byte
	for {
		pkt := c.link.ReadContext(c.ctx)
		if pkt == nil {
			return
		}
		n := 0
		batch[n] = copyPacket(pkt)
		n++
		for n < len(batch) {
			more := c.link.Read()
			if more == nil {
				break
			}
			batch[n] = copyPacket(more)
			n++
		}
		if err := c.opts.Output(batch[:n]); err != nil {
			c.outputErrors.Add(1)
		} else {
			c.sent.Add(uint64(n))
		}
		for i := range batch[:n] {
			batch[i] = nil
		}
	}
}

// localFor returns the local address for remote's family.
func (c *Client) localFor(remote netip.Addr) (netip.Addr, tcpip.NetworkProtocolNumber, error) {
	remote = remote.Unmap()
	switch {
	case remote.Is4() && c.opts.Local4.IsValid():
		return c.opts.Local4, ipv4.ProtocolNumber, nil
	case remote.Is6() && c.opts.Local6.IsValid():
		return c.opts.Local6, ipv6.ProtocolNumber, nil
	}
	return netip.Addr{}, 0, fmt.Errorf("tunnel client stack: no local address for %s", familyName(remote))
}

func familyName(a netip.Addr) string {
	if a.Is4() {
		return "IPv4"
	}
	return "IPv6"
}

// reserve takes a free local port for owner and returns its index, trying each port of the range at most once.
func (c *Client) reserve(owner *portOwner, try func(port uint16) bool) (int, error) {
	start := int(c.next.Add(1))
	for i := range ClientPortCount {
		index := (start + i) % ClientPortCount
		port := uint16(ClientPortFirst + index)
		if c.opts.InUse != nil && c.opts.InUse(owner.proto, port) {
			continue
		}
		if !c.ports[index].CompareAndSwap(nil, owner) {
			continue
		}
		if c.ctx.Err() != nil {
			c.ports[index].Store(nil)
			return 0, ErrClientClosed
		}
		if try(port) {
			return index, nil
		}
		c.ports[index].Store(nil)
	}
	return 0, errNoClientPort
}

// release frees a port after its connection closed, once a late segment can no longer arrive.
func (c *Client) release(index int, owner *portOwner, linger time.Duration) {
	if c.ctx.Err() != nil {
		return
	}
	if linger <= 0 {
		c.ports[index].CompareAndSwap(owner, nil)
		return
	}
	time.AfterFunc(linger, func() { c.ports[index].CompareAndSwap(owner, nil) })
}

// DialTCP opens a TCP connection to remote through the tunnel.
func (c *Client) DialTCP(ctx context.Context, remote netip.AddrPort) (net.Conn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	local, proto, err := c.localFor(remote.Addr())
	if err != nil {
		return nil, err
	}
	owner := &portOwner{proto: 6, local: local, remote: remote}
	var conn *gonet.TCPConn
	var dialErr error
	index, err := c.reserve(owner, func(port uint16) bool {
		var inUse bool
		conn, inUse, dialErr = c.dialTCP(ctx, proto,
			tcpip.FullAddress{NIC: c.nic, Addr: tcpip.AddrFromSlice(local.AsSlice()), Port: port},
			tcpip.FullAddress{NIC: c.nic, Addr: tcpip.AddrFromSlice(remote.Addr().AsSlice()), Port: remote.Port()})
		// A port gVisor still holds (TIME_WAIT of an earlier connection) is skipped; any other error ends the dial.
		return !inUse
	})
	if err != nil {
		return nil, err
	}
	if dialErr != nil {
		// A SYN went out: a late SYN-ACK must still be the stack's, never the device's.
		c.release(index, owner, clientTimeWait)
		return nil, dialErr
	}
	return &clientTCPConn{TCPConn: conn, client: c, index: index, owner: owner}, nil
}

// DialUDP opens a connected UDP socket to remote through the tunnel.
func (c *Client) DialUDP(remote netip.AddrPort) (net.Conn, error) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	local, proto, err := c.localFor(remote.Addr())
	if err != nil {
		return nil, err
	}
	owner := &portOwner{proto: 17, local: local, remote: remote}
	var conn *gonet.UDPConn
	var dialErr error
	index, err := c.reserve(owner, func(port uint16) bool {
		conn, dialErr = gonet.DialUDP(c.stack,
			&tcpip.FullAddress{NIC: c.nic, Addr: tcpip.AddrFromSlice(local.AsSlice()), Port: port},
			&tcpip.FullAddress{NIC: c.nic, Addr: tcpip.AddrFromSlice(remote.Addr().AsSlice()), Port: remote.Port()},
			proto)
		return dialErr == nil || !strings.Contains(dialErr.Error(), "in use")
	})
	if err != nil {
		return nil, err
	}
	if dialErr != nil {
		c.release(index, owner, 0)
		return nil, dialErr
	}
	return &clientUDPConn{UDPConn: conn, client: c, index: index, owner: owner}, nil
}

// dialTCP binds a TCP endpoint to local and connects it to remote. inUse reports a local port the stack still holds.
// Unlike gonet.DialTCPWithBind it closes the endpoint on every error.
func (c *Client) dialTCP(ctx context.Context, proto tcpip.NetworkProtocolNumber, local, remote tcpip.FullAddress) (*gonet.TCPConn, bool, error) {
	var wq waiter.Queue
	ep, err := c.stack.NewEndpoint(tcp.ProtocolNumber, proto, &wq)
	if err != nil {
		return nil, false, errors.New(err.String())
	}
	if err := ep.Bind(local); err != nil {
		ep.Close()
		switch err.(type) {
		case *tcpip.ErrPortInUse, *tcpip.ErrDuplicateAddress:
			return nil, true, nil
		}
		return nil, false, errors.New(err.String())
	}
	entry, notify := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	defer wq.EventUnregister(&entry)
	err = ep.Connect(remote)
	if _, started := err.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ctx.Done():
			ep.Close()
			return nil, false, ctx.Err()
		case <-c.ctx.Done():
			ep.Close()
			return nil, false, ErrClientClosed
		case <-notify:
		}
		err = ep.LastError()
	}
	if err != nil {
		ep.Close()
		return nil, false, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New(err.String())}
	}
	return gonet.NewTCPConn(&wq, ep), false, nil
}

type clientTCPConn struct {
	*gonet.TCPConn
	client *Client
	index  int
	owner  *portOwner
	once   sync.Once
}

func (c *clientTCPConn) Close() error {
	err := c.TCPConn.Close()
	c.once.Do(func() { c.client.release(c.index, c.owner, clientTimeWait+time.Second) })
	return err
}

type clientUDPConn struct {
	*gonet.UDPConn
	client *Client
	index  int
	owner  *portOwner
	once   sync.Once
}

func (c *clientUDPConn) Close() error {
	err := c.UDPConn.Close()
	c.once.Do(func() { c.client.release(c.index, c.owner, time.Second) })
	return err
}

// Owns reports whether packet, read from the tunnel, belongs to one of the client stack's connections: TCP or UDP,
// to a local address of the stack and a reserved port, from exactly that port's remote. It does not allocate.
func (c *Client) Owns(packet []byte) bool {
	_, ok := c.owner(packet)
	return ok
}

func (c *Client) owner(packet []byte) (tcpip.NetworkProtocolNumber, bool) {
	var proto uint8
	var src, dst netip.Addr
	var transport []byte
	switch {
	case len(packet) >= header.IPv4MinimumSize && packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if ihl < header.IPv4MinimumSize || len(packet) < ihl+4 {
			return 0, false
		}
		// A fragment carries no ports where they would be read.
		if flags := uint16(packet[6])<<8 | uint16(packet[7]); flags&0x3fff != 0 {
			return 0, false
		}
		proto = packet[9]
		src, dst = netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20]))
		transport = packet[ihl:]
	case len(packet) >= header.IPv6MinimumSize+4 && packet[0]>>4 == 6:
		proto = packet[6]
		src, dst = netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40]))
		transport = packet[header.IPv6MinimumSize:]
	default:
		return 0, false
	}
	if proto != 6 && proto != 17 {
		return 0, false
	}
	dstPort := uint16(transport[2])<<8 | uint16(transport[3])
	index := int(dstPort) - ClientPortFirst
	if index < 0 || index >= ClientPortCount {
		return 0, false
	}
	owner := c.ports[index].Load()
	if owner == nil || owner.proto != proto || owner.local != dst {
		return 0, false
	}
	srcPort := uint16(transport[0])<<8 | uint16(transport[1])
	if owner.remote != netip.AddrPortFrom(src, srcPort) {
		return 0, false
	}
	if dst.Is4() {
		return ipv4.ProtocolNumber, true
	}
	return ipv6.ProtocolNumber, true
}

// Deliver takes a packet read from the tunnel and, when it belongs to the client stack (Owns), hands a copy to the
// stack and reports true: the packet must not reach the device. Anything else is left alone.
func (c *Client) Deliver(packet []byte) bool {
	proto, ok := c.owner(packet)
	if !ok {
		return false
	}
	c.injectMu.Lock()
	defer c.injectMu.Unlock()
	if c.ctx.Err() != nil {
		// Closed: the packet is still the stack's, and is dropped.
		return true
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	c.link.InjectInbound(proto, pkt)
	pkt.DecRef()
	c.diverted.Add(1)
	return true
}

// ClientCounters are the client stack's packet counts.
type ClientCounters struct {
	Sent, Diverted, OutputErrors uint64
}

// Counters returns the client stack's packet counts.
func (c *Client) Counters() ClientCounters {
	return ClientCounters{Sent: c.sent.Load(), Diverted: c.diverted.Load(), OutputErrors: c.outputErrors.Load()}
}

// Close closes every connection and the stack. Ports stay reserved, so late segments of the closed connections are
// still diverted and dropped.
func (c *Client) Close() error {
	c.closeOnce.Do(func() {
		c.cancel()
		c.injectMu.Lock()
		c.link.Close()
		_ = c.stack.RemoveNIC(c.nic)
		c.injectMu.Unlock()
		<-c.done
		c.stack.Close()
		c.stack.Wait()
	})
	return nil
}
