package wg

import (
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// relayBind connects wireguard-go to the carrier manager. It never dials:
// sends go to the current carrier, or are dropped while there is none, and
// receives read the envelopes every carrier delivers to the manager.
type relayBind struct {
	endpoint *conn.StdNetEndpoint
	mgr      *carrierManager
	batch    int // BatchSize, fixed when made (hotLargeBatch)
	// opening, when set, keeps the WireGuard initiation sent while no
	// carrier is up for the next request flight (DESIGN15-I2b, off unless
	// its switch is on).
	opening *openingScheduler
	// tagger, when set, tags each message with its inner flow for the carrier's send queue (flow_sched.go,
	// Config.FlowFairQueue).
	tagger *flowTagger

	mu     sync.Mutex
	closed chan struct{} // nil while the bind is closed
}

var _ conn.Bind = (*relayBind)(nil)

func newRelayBind(endpoint netip.AddrPort, mgr *carrierManager) *relayBind {
	return &relayBind{endpoint: &conn.StdNetEndpoint{AddrPort: endpoint}, mgr: mgr, batch: batchSize()}
}

// Open returns a receive function that reads the manager's envelopes until
// Close. wireguard-go may close and reopen the bind.
func (b *relayBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	closed := make(chan struct{})
	b.closed = closed
	receive := func(packets [][]byte, sizes []int, endpoints []conn.Endpoint) (int, error) {
		return b.mgr.receive(closed, b.endpoint, packets, sizes, endpoints)
	}
	return []conn.ReceiveFunc{receive}, port, nil
}

func (b *relayBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != nil {
		close(b.closed)
		b.closed = nil
	}
	return nil
}

func (b *relayBind) ParseEndpoint(value string) (conn.Endpoint, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || endpoint != b.endpoint.AddrPort {
		return nil, errors.New("WireGuard endpoint must match the Cuven relay")
	}
	return b.endpoint, nil
}

func (b *relayBind) BatchSize() int { return b.batch }

func (b *relayBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("Cuven relay does not support packet markings")
	}
	return nil
}

// Send hands WireGuard messages to the current carrier. Without a carrier
// they are dropped, as a network without a route would; WireGuard retries
// its handshakes itself.
func (b *relayBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	if endpoint != b.endpoint {
		return conn.ErrWrongEndpointType
	}
	b.mu.Lock()
	open := b.closed != nil
	b.mu.Unlock()
	if !open {
		return net.ErrClosed
	}
	// A carrier installed between this check and the send may also carry the
	// initiation; the held copy then goes in the next flight, which
	// WireGuard's timestamp check makes harmless.
	if b.opening != nil && b.mgr.current.Load() == nil {
		for _, msg := range buffers {
			b.opening.hold(msg)
		}
	}
	b.mgr.sendWireGuardTagged(buffers, b.tagger.tags(buffers))
	return nil
}
