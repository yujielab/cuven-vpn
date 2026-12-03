//go:build advlab && sim

package classify

import (
	"context"
	"crypto/rand"
	"net"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/advlab/trace"
	"github.com/yujielab/cuven-vpn/core/internal/sim"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// solomonCapture opens a real tunnel (wg.Tunnel, the HTTPS/3 carrier, the real relay and a wireguard-go server)
// through the field lab relay with delay each way, carries the baseline's workload inside it (a small request, a
// 40 KB response), and returns the relay's trace of the carrier and when, on the trace's clock, the WireGuard
// handshake initiation reached the server (-1 if it never did).
//
// With warm set, a first connection to the same relay (its key and address) opens and closes before the captured
// one, as a returning user's does: the client then knows whether the relay grants 握手合并 (cw), which it only uses
// with relays it has seen grant it. Both arms of a comparison should be captured the same way.
func solomonCapture(name, label string, level cover.Level, delay time.Duration, warm bool) (*trace.Trace, time.Duration, error) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, 0, err
	}
	relay, err := NewRelay(server.LocalAddr().String(), delay)
	if err != nil {
		_ = server.Close()
		return nil, 0, err
	}
	defer relay.Close()
	relayKey := make([]byte, 32)
	_, _ = rand.Read(relayKey)
	if warm {
		first, err := sim.StartStackWith(nil, sim.StackOptions{RelayConn: server, Endpoint: relay.Addr(), RelayKey: relayKey,
			Config: func(c *wg.Config) { c.Obfuscation = level }})
		if err != nil {
			return nil, 0, err
		}
		first.Close()
		addr := server.LocalAddr().(*net.UDPAddr)
		_ = server.Close()
		if server, err = net.ListenUDP("udp", addr); err != nil {
			return nil, 0, err
		}
		time.Sleep(4 * delay) // the first connection's last datagrams pass the relay
		relay.Reset()
	}
	var initiationAt atomic.Pointer[time.Time]
	stack, err := sim.StartStackWith(nil, sim.StackOptions{
		RelayConn: server, Endpoint: relay.Addr(), RelayKey: relayKey,
		Config: func(c *wg.Config) { c.Obfuscation = level },
		ToServer: func(msg []byte) {
			if len(msg) == 148 && msg[0] == 1 {
				now := time.Now()
				initiationAt.CompareAndSwap(nil, &now)
			}
		},
	})
	if err != nil {
		return nil, 0, err
	}
	defer stack.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, srv := stack.Conns(ctx)
	served := make(chan struct{})
	go func() {
		defer close(served)
		buf := make([]byte, 2048)
		if _, _, err := srv.ReadFrom(buf); err != nil {
			return
		}
		chunk := make([]byte, 1100)
		for sent := 0; sent < pageBytes; sent += len(chunk) {
			if _, err := srv.WriteTo(chunk, nil); err != nil {
				return
			}
		}
	}()
	if _, err := client.WriteTo(make([]byte, 300), nil); err != nil {
		return nil, 0, err
	}
	received := make(chan struct{})
	go func() {
		defer close(received)
		buf := make([]byte, 2048)
		for got := 0; got < pageBytes-1100; {
			n, _, err := client.ReadFrom(buf)
			if err != nil {
				return
			}
			got += n
		}
	}()
	select {
	case <-received:
	case <-time.After(3 * time.Second): // a lost datagram: the page is as complete as UDP makes it
	}
	<-served
	time.Sleep(2 * delay)
	at := time.Duration(-1)
	if p := initiationAt.Load(); p != nil {
		at = relay.Since(*p)
	}
	return relay.Trace(trace.Meta{Name: name, Label: label, Source: trace.SourceInProcess,
		Notes: "real wg.Tunnel over HTTPS/3, real relay and WireGuard server, 40 KB inner response, field lab relay"}), at, nil
}
