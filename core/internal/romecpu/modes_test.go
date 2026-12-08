package romecpu

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/mobile"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// deviceAddr is the device's own address (the TUN device's).
var deviceAddr = netip.MustParseAddr("198.18.0.1")

// dialer opens one connection to the origin in a mode.
type dialer func(ctx context.Context, to netip.AddrPort) (net.Conn, error)

// mode builds a client shape against r and returns its dialer; everything stops with the test.
type mode struct {
	name  string
	setup func(t testing.TB, r *relay) dialer
}

var modes = []mode{
	{"direct", setupDirect},
	{"tunnel", setupTunnel},
	{"engine", setupEngine},
	{"floor", setupFloor},
}

// inClient runs f under side=client and waits for it.
func inClient(f func(ctx context.Context)) {
	pprof.Do(context.Background(), pprof.Labels("side", "client"), f)
}

func startSession(t testing.TB, r *relay) *romeclient.Session {
	t.Helper()
	var s *romeclient.Session
	var err error
	inClient(func(ctx context.Context) {
		s = romeclient.New(romeclient.Config{Link: r.link, Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
		err = s.Start(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func setupDirect(t testing.TB, r *relay) dialer {
	s := startSession(t, r)
	return func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
		var c net.Conn
		var err error
		inClient(func(ctx context.Context) { c, err = s.OpenTCP(ctx, to.String()) })
		return c, err
	}
}

// device returns a device stack wired to pipe, under side=device.
func device(t testing.TB, pipe tunneltest.Pipe) *tunneltest.Device {
	var d *tunneltest.Device
	pprof.Do(context.Background(), pprof.Labels("side", "device"), func(context.Context) {
		d = tunneltest.NewDevice(t, pipe, deviceAddr)
	})
	return d
}

func deviceDialer(d *tunneltest.Device) dialer {
	return func(ctx context.Context, to netip.AddrPort) (net.Conn, error) { return d.DialTCP(ctx, to) }
}

func openTunnel(t testing.TB, relay tunnel.Relay) *tunnel.Tunnel {
	t.Helper()
	var tun *tunnel.Tunnel
	var err error
	inClient(func(ctx context.Context) {
		tun, err = tunnel.OpenRelay(context.Background(), relay, tunnel.Options{MTU: 1280})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tun.Close() })
	return tun
}

func setupTunnel(t testing.TB, r *relay) dialer {
	s := startSession(t, r)
	return deviceDialer(device(t, newHop(openTunnel(t, s.Relay()))))
}

// hop hands the device's packets to the tunnel on a side=client goroutine, as the TUN read loop does: the netstack
// processes an injected packet on the injecting goroutine, which must then be the client's.
type hop struct {
	tunneltest.Pipe
	out chan []byte
}

func newHop(p tunneltest.Pipe) *hop {
	h := &hop{Pipe: p, out: make(chan []byte, 512)}
	pprof.Do(context.Background(), pprof.Labels("side", "client"), func(context.Context) {
		go func() {
			for b := range h.out {
				_ = p.WritePacket(b)
			}
		}()
	})
	return h
}

func (h *hop) WritePacket(b []byte) error {
	h.out <- append([]byte(nil), b...)
	return nil
}

func setupFloor(t testing.TB, _ *relay) dialer {
	var d net.Dialer
	tun := openTunnel(t, tunnel.Relay{
		OpenTCP: func(ctx context.Context, address string) (net.Conn, error) { return d.DialContext(ctx, "tcp", address) },
		OpenUDP: func() (tunnel.UDPSession, error) { return nil, net.ErrClosed },
	})
	return deviceDialer(device(t, newHop(tun)))
}

func setupEngine(t testing.TB, r *relay) dialer {
	text, err := r.link.Encode()
	if err != nil {
		t.Fatal(err)
	}
	e := mobile.NewEngine()
	if err := e.SetTransportPreference(2); err != nil { // HTTPS/3 only: carrier Q, as the lab's smoke row
		t.Fatal(err)
	}
	inClient(func(context.Context) { err = e.StartRome(text, 1280, false, false) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Stop)
	p := newEnginePipe(e)
	return deviceDialer(device(t, p))
}

// enginePipe feeds the engine as cuven-romecore-labclient's TUN pump does: the device's packets go in batches of up
// to 64 (WriteBatch), the engine's batches are split back into packets (ReadBatch). Its goroutines run under
// side=client: they are the lab client's pumpIn/pumpOut, in the client's process.
type enginePipe struct {
	e   *mobile.Engine
	out chan []byte // device → engine
	in  chan []byte // engine → device
}

func newEnginePipe(e *mobile.Engine) *enginePipe {
	p := &enginePipe{e: e, out: make(chan []byte, 512), in: make(chan []byte, 512)}
	pprof.Do(context.Background(), pprof.Labels("side", "client"), func(context.Context) {
		go p.pumpIn()
		go p.pumpOut()
	})
	return p
}

func (p *enginePipe) WritePacket(b []byte) error {
	p.out <- append([]byte(nil), b...)
	return nil
}

func (p *enginePipe) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case b := <-p.in:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *enginePipe) pumpIn() {
	var batch []byte
	for first := range p.out {
		batch = binary.BigEndian.AppendUint16(batch[:0], uint16(len(first)))
		batch = append(batch, first...)
	more:
		for n := 1; n < 64; n++ {
			select {
			case b := <-p.out:
				batch = binary.BigEndian.AppendUint16(batch, uint16(len(b)))
				batch = append(batch, b...)
			default:
				break more
			}
		}
		if p.e.WriteBatch(batch) != nil {
			return
		}
	}
}

func (p *enginePipe) pumpOut() {
	for {
		batch, err := p.e.ReadBatch()
		if err != nil {
			return
		}
		for len(batch) >= 2 {
			n := int(binary.BigEndian.Uint16(batch))
			p.in <- append([]byte(nil), batch[2:2+n]...)
			batch = batch[2+n:]
		}
	}
}

// runErr does one transfer in dial under side=device.
func runErr(dial dialer, origin netip.AddrPort, op byte, size, rate int64) error {
	var err error
	pprof.Do(context.Background(), pprof.Labels("side", "device"), func(ctx context.Context) {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		var c net.Conn
		if c, err = dial(ctx, origin); err != nil {
			return
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			<-ctx.Done()
			c.Close()
		})
		err = transfer(c, op, size, rate)
		c.Close()
		cancel()
		wg.Wait()
	})
	return err
}

// run does one transfer in dial under side=device and returns its wall time.
func run(t testing.TB, dial dialer, origin netip.AddrPort, op byte, size, rate int64) time.Duration {
	t.Helper()
	start := time.Now()
	if err := runErr(dial, origin, op, size, rate); err != nil {
		t.Fatalf("%c %d bytes: %v", op, size, err)
	}
	return time.Since(start)
}
