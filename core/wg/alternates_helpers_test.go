package wg

import (
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
)

// udpDrop (from the archived R18 ipblock work, 86b4abf6) is a UDP forwarder from a fixed listen address to the relay; Block() makes it drop every datagram both
// ways (a blackhole: no ICMP, no RST), the loopback stand-in for an IP block of the listen address.
type udpDrop struct {
	blocked atomic.Bool
	// sent records the client's datagrams to the relay while recording is on (the first flights, for H2's test).
	mu        sync.Mutex
	recording bool
	sent      [][]byte
}

// Record starts recording the client's datagrams afresh.
func (d *udpDrop) Record() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.recording, d.sent = true, nil
}

// Sent returns the recorded datagrams.
func (d *udpDrop) Sent() [][]byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.sent)
}

func startUDPDrop(t *testing.T, listen netip.AddrPort, relay netip.AddrPort) *udpDrop {
	t.Helper()
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(listen))
	if err != nil {
		t.Fatalf("listen %v: %v", listen, err)
	}
	t.Cleanup(func() { pc.Close() })
	d := &udpDrop{}
	var mu sync.Mutex
	ups := map[netip.AddrPort]*net.UDPConn{}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range ups {
			u.Close()
		}
	})
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			d.mu.Lock()
			if d.recording && len(d.sent) < 256 {
				d.sent = append(d.sent, slices.Clone(buf[:n]))
			}
			d.mu.Unlock()
			if d.blocked.Load() {
				continue
			}
			mu.Lock()
			u := ups[from]
			if u == nil {
				u, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(relay))
				if err != nil {
					mu.Unlock()
					continue
				}
				ups[from] = u
				go func(u *net.UDPConn, client netip.AddrPort) {
					b := make([]byte, 65535)
					for {
						m, err := u.Read(b)
						if err != nil {
							return
						}
						if d.blocked.Load() {
							continue
						}
						pc.WriteToUDPAddrPort(b[:m], client)
					}
				}(u, from)
			}
			mu.Unlock()
			u.Write(buf[:n])
		}
	}()
	return d
}

func (d *udpDrop) Block()   { d.blocked.Store(true) }
func (d *udpDrop) Unblock() { d.blocked.Store(false) }
