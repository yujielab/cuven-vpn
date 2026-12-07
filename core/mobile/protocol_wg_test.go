package mobile

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/tunnel"
)

// The real Solomon path for the switch: the engine's StartWireGuard (core/wg) through the Cuven relay
// (cuventransport.ServeRelay) to a WireGuard server (wireguard-go) whose TUN is core/tunnel's netstack, dialing the
// destinations directly as a server's NAT would.

// stackTUN is a wireguard-go TUN on a tunnel.Tunnel.
type stackTUN struct {
	stack  *tunnel.Tunnel
	ctx    context.Context
	events chan tun.Event
	once   sync.Once
	done   chan struct{}
}

func (t *stackTUN) File() *os.File           { return nil }
func (t *stackTUN) MTU() (int, error)        { return 1280, nil }
func (t *stackTUN) Name() (string, error)    { return "test", nil }
func (t *stackTUN) Events() <-chan tun.Event { return t.events }
func (t *stackTUN) BatchSize() int           { return 1 }

func (t *stackTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	p, err := t.stack.ReadPacket(t.ctx)
	if err != nil {
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], p)
	return 1, nil
}

func (t *stackTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		_ = t.stack.WritePacket(append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (t *stackTUN) Close() error {
	t.once.Do(func() { close(t.done); close(t.events) })
	return nil
}

// solomonServer is a running relay and WireGuard server, with StartWireGuard's parameters to reach them.
type solomonServer struct {
	endpoint, privateKey, peerPublicKey, presharedKey, transportKey string
	opened                                                          atomic.Int32 // TCP connections it carried
}

func startSolomonServer(t *testing.T) *solomonServer {
	t.Helper()
	newKey := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	clientKey, serverKey := newKey(), newKey()
	psk, relayKey := make([]byte, 32), make([]byte, 32)
	rand.Read(psk)
	rand.Read(relayKey)
	s := &solomonServer{
		privateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		peerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		presharedKey:  base64.StdEncoding.EncodeToString(psk),
		transportKey:  base64.StdEncoding.EncodeToString(relayKey),
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var d net.Dialer
	stack, err := tunnel.OpenRelay(ctx, tunnel.Relay{
		OpenTCP: func(ctx context.Context, addr string) (net.Conn, error) {
			s.opened.Add(1)
			return d.DialContext(ctx, "tcp", addr)
		},
		OpenUDP: func() (tunnel.UDPSession, error) {
			c, err := net.ListenUDP("udp4", nil)
			if err != nil {
				return nil, err
			}
			return directUDP{c}, nil
		},
	}, tunnel.Options{MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stack.Close() })
	tunDev := &stackTUN{stack: stack, ctx: ctx, events: make(chan tun.Event, 1), done: make(chan struct{})}
	tunDev.events <- tun.EventUp
	var serverAddr netip.AddrPort
	for attempt := 0; ; attempt++ {
		probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		port := probe.LocalAddr().(*net.UDPAddr).Port
		probe.Close()
		dev := wgdevice.NewDevice(tunDev, conn.NewDefaultBind(), wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
		err = dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\npreshared_key=%s\nallowed_ip=%s/32\n",
			hex.EncodeToString(serverKey.Bytes()), port, hex.EncodeToString(clientKey.PublicKey().Bytes()),
			hex.EncodeToString(psk), switchDeviceAddr))
		if err == nil {
			err = dev.Up()
		}
		if err == nil {
			t.Cleanup(dev.Close)
			serverAddr = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
			break
		}
		dev.Close()
		if attempt == 4 {
			t.Fatalf("WireGuard server: %v", err)
		}
	}

	relayUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s.endpoint = relayUDP.LocalAddr().String()
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeRelay(ctx, relayUDP, cuventransport.RelayConfig{Key: relayKey, Upstream: serverAddr,
			MaxPeersPerIP: 64})
	}()
	t.Cleanup(func() { cancel(); <-done })
	return s
}

func (s *solomonServer) start(e *Engine) error {
	return e.StartWireGuard(s.endpoint, s.privateKey, s.peerPublicKey, s.presharedKey, s.transportKey, 1280, false, false,
		false, "", "", 0)
}

func (s *solomonServer) register(e *Engine) error {
	return e.SetSolomonParams(s.endpoint, s.privateKey, s.peerPublicKey, s.presharedKey, s.transportKey, 1280, false,
		false, false, "", "", 0)
}

// TestSwitchProtocolRealSolomon: the switch both ways with Solomon on the real WireGuard relay path. A connection
// open across each switch finishes intact on its backend; new ones use the new protocol.
func TestSwitchProtocolRealSolomon(t *testing.T) {
	fastDrain(t)
	relay := rometest.Start(t, rometest.Options{})
	link := relay.NewUser(t, "")
	sol := startSolomonServer(t)
	echo := echoServer(t)
	liveHeap := func() float64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc) / (1 << 20)
	}
	baseline := liveHeap()

	e := NewEngine()
	defer e.Stop()
	if err := sol.start(e); err != nil {
		t.Fatal(err)
	}
	if err := e.SetRomeLink(mustEncode(t, link), false); err != nil {
		t.Fatal(err)
	}
	dev := newDevice(t, e)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	onSolomon, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, onSolomon, 128<<10, 'a')
	if n := sol.opened.Load(); n != 1 {
		t.Fatalf("the WireGuard server carried %d connections, want 1", n)
	}
	solomonOnly := liveHeap() // Solomon alone, warmed up by a 128 KiB echo
	stopHeap := heapPeak()
	if err := e.SwitchProtocol(ProtocolRome); err != nil {
		t.Fatal(err)
	}
	onRome, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, onRome, 128<<10, 'r')
	peak := stopHeap()
	bothUp := liveHeap()
	t.Logf("heap (real WireGuard path), live after GC: %.1f MiB before the engine, %.1f MiB on Solomon alone, %.1f MiB "+
		"with both backends up: the switch adds %.1f MiB, the engine with both up %.1f MiB; in-use peak %.1f MiB (whole "+
		"process: both relays, the WireGuard server, echo, device stack)", baseline, solomonOnly, bothUp,
		bothUp-solomonOnly, bothUp-baseline, float64(peak)/(1<<20))
	echoRound(t, onSolomon, 128<<10, 'b') // still on Solomon, intact
	if n := sol.opened.Load(); n != 1 {
		t.Fatalf("a connection opened after the switch to Rome reached the WireGuard server (%d)", n)
	}
	_ = onSolomon.Close()
	waitDrained(t, e)

	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	back, err := dev.client.DialTCP(ctx, echo)
	if err != nil {
		t.Fatal(err)
	}
	echoRound(t, back, 128<<10, 's')
	echoRound(t, onRome, 64<<10, 'q') // still on Rome, intact
	if n := sol.opened.Load(); n != 2 {
		t.Fatalf("the WireGuard server carried %d connections after switching back, want 2", n)
	}
	_ = onRome.Close()
	_ = back.Close()
	waitDrained(t, e)
}
