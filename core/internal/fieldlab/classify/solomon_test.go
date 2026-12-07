//go:build advlab && sim

package classify

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/internal/sim"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// relaySide is the relay's sockets for one carrier: a UDP socket (HTTPS/3) or a TCP listener (the TCP carrier),
// reopened on the same port after a warm-up.
type relaySide struct {
	udp *net.UDPConn
	tcp net.Listener
}

func listenSide(carrier wg.Carrier, addr string) (relaySide, error) {
	if carrier == wg.CarrierTCP {
		// The relay serves HTTP/3 beside TCP (it advertises its port), so it gets a UDP socket on the same port.
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return relaySide{}, err
		}
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(ln.Addr().(*net.TCPAddr).AddrPort()))
		if err != nil {
			_ = ln.Close()
			return relaySide{}, err
		}
		return relaySide{tcp: ln, udp: c}, nil
	}
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return relaySide{}, err
	}
	c, err := net.ListenUDP("udp", ua)
	return relaySide{udp: c}, err
}

func (s relaySide) addr() string {
	if s.tcp != nil {
		return s.tcp.Addr().String()
	}
	return s.udp.LocalAddr().String()
}

func (s relaySide) close() {
	if s.tcp != nil {
		_ = s.tcp.Close()
	}
	if s.udp != nil {
		_ = s.udp.Close()
	}
}

func (s relaySide) options(endpoint string, relayKey []byte, level cover.Level, carrier wg.Carrier) sim.StackOptions {
	o := sim.StackOptions{Endpoint: endpoint, RelayKey: relayKey, Carriers: []wg.Carrier{carrier},
		Config: func(c *wg.Config) { c.Obfuscation = level }}
	o.RelayConn = s.udp
	if s.tcp != nil {
		o.TCPListener = s.tcp
	}
	return o
}

// solomonCapture opens a real tunnel (wg.Tunnel on carrier, HTTPS/3 or TCP, the real relay and a wireguard-go
// server) through the field lab relay with delay each way, carries the baseline's workload inside it (a small
// request, a 40 KB response), and returns the relay's trace of the carrier and when, on the trace's clock, the
// WireGuard handshake initiation reached the server (-1 if it never did).
//
// With warm set, a first connection to the same relay (its key and address) opens and closes before the captured
// one, so the client has seen whether the relay grants 握手合并 (cw); it matters only where the client coalesces
// with granting relays alone (wg's coalesceFirstContact false). Each wg.Open has fresh session caches, so a warm
// capture is no TLS resumption either. Both arms of a comparison should be captured the same way.
func solomonCapture(name, label string, carrier wg.Carrier, level cover.Level, delay time.Duration, warm bool) (*trace.Trace, time.Duration, error) {
	side, err := listenSide(carrier, "127.0.0.1:0")
	if err != nil {
		return nil, 0, err
	}
	var relay recorder
	if carrier == wg.CarrierTCP {
		relay, err = NewTCPRelay(side.addr(), delay)
	} else {
		var r *Relay
		if r, err = NewRelay(side.addr(), delay); err == nil {
			r.SetPathMTU(labPath.mtu)
			relay = r
		}
	}
	if err != nil {
		side.close()
		return nil, 0, err
	}
	defer relay.Close()
	relayKey := make([]byte, 32)
	_, _ = rand.Read(relayKey)
	if warm {
		first, err := sim.StartStackWith(nil, side.options(relay.Addr(), relayKey, level, carrier))
		if err != nil {
			return nil, 0, err
		}
		first.Close()
		addr := side.addr()
		side.close()
		if side, err = listenSide(carrier, addr); err != nil {
			return nil, 0, err
		}
		time.Sleep(4 * delay) // the first connection's last packets pass the relay
		if err := relay.Reset(); err != nil {
			return nil, 0, err
		}
	}
	var initiationAt atomic.Pointer[time.Time]
	o := side.options(relay.Addr(), relayKey, level, carrier)
	o.Relay = labPath.relay
	o.ToServer = func(msg []byte) {
		if len(msg) == 148 && msg[0] == 1 {
			now := time.Now()
			initiationAt.CompareAndSwap(nil, &now)
		}
	}
	stack, err := sim.StartStackWith(nil, o)
	if err != nil {
		return nil, 0, err
	}
	closed := false
	defer func() {
		if !closed {
			stack.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, srv := stack.Conns(ctx)
	// The workload: a 300-byte request, then 40 KB from the server over the Sim's inner TCP (Reno with SACK, MSS
	// 1200 to fill the tunnel's 1280-byte MTU), with its acknowledgments going up, as a page load inside the tunnel.
	if _, err := client.WriteTo(make([]byte, 300), nil); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 2048)
	if _, _, err := srv.ReadFrom(buf); err != nil {
		return nil, 0, err
	}
	mss := 1200
	if labPath.mss > 0 {
		mss = labPath.mss
	}
	if r := sim.TCPTransfer(client, srv, sim.TCPOptions{Bytes: int64(labPath.workload()), MSS: mss, CC: sim.Reno, Deadline: 30 * time.Second}); r.Partial {
		return nil, 0, fmt.Errorf("%s: the inner transfer did not complete", name)
	}
	time.Sleep(labPath.hold) // idle, the tunnel open
	if labPath.beforeClose != nil {
		if err := labPath.beforeClose(stack.Client); err != nil {
			return nil, 0, fmt.Errorf("%s: %w", name, err)
		}
	}
	stack.Close()
	closed = true
	time.Sleep(3 * delay) // the close passes the relay
	at := time.Duration(-1)
	if p := initiationAt.Load(); p != nil {
		at = relay.Since(*p)
	}
	carrierName := "HTTPS/3"
	if carrier == wg.CarrierTCP {
		carrierName = "TCP"
	}
	return relay.Trace(trace.Meta{Name: name, Label: label, Source: trace.SourceInProcess,
		Notes: "real wg.Tunnel over " + carrierName + ", real relay and WireGuard server; 40 KB inner TCP; closed; field lab relay"}), at, nil
}
