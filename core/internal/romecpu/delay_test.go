package romecpu

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// delayUDP forwards one client's UDP to target with each direction delayed by oneWay (a path's RTT/2), on loopback,
// and returns its address. Carrier Q's timers (ACK delay, pacing, PTO) then run as on a real path.
//
// upPackets and downPackets count the datagrams forwarded each way, upBytes and downBytes their bytes, upMax and downMax the largest.
var upPackets, downPackets, upBytes, downBytes, upMax, downMax atomic.Int64

func delayUDP(t testing.TB, target netip.AddrPort, oneWay time.Duration) netip.AddrPort {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*net.UDPConn{front, back} {
		_ = c.SetReadBuffer(8 << 20)
		_ = c.SetWriteBuffer(8 << 20)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	type packet struct {
		due time.Time
		b   []byte
	}
	clientCh := make(chan netip.AddrPort, 1)
	up, down := make(chan packet, 1<<16), make(chan packet, 1<<16)
	deliver := func(q chan packet, send func([]byte)) {
		for p := range q {
			if d := time.Until(p.due); d > 0 {
				time.Sleep(d)
			}
			send(p.b)
		}
	}
	go func() {
		var client netip.AddrPort
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				close(up)
				return
			}
			if !client.IsValid() {
				client = from
				clientCh <- from
			}
			upPackets.Add(1)
			upBytes.Add(int64(n))
			if int64(n) > upMax.Load() {
				upMax.Store(int64(n))
			}
			up <- packet{time.Now().Add(oneWay), append([]byte(nil), buf[:n]...)}
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			n, err := back.Read(buf)
			if err != nil {
				close(down)
				return
			}
			downPackets.Add(1)
			downBytes.Add(int64(n))
			if int64(n) > downMax.Load() {
				downMax.Store(int64(n))
			}
			down <- packet{time.Now().Add(oneWay), append([]byte(nil), buf[:n]...)}
		}
	}()
	go deliver(up, func(b []byte) { _, _ = back.Write(b) })
	go func() {
		client := <-clientCh
		deliver(down, func(b []byte) { _, _ = front.WriteToUDPAddrPort(b, client) })
	}()
	return netip.MustParseAddrPort(front.LocalAddr().String())
}
