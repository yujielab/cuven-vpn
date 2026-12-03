//go:build sim

package sim

import (
	"context"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/pathclass"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// RunStack runs a cell on the real stack (StartStack) in its own bubble, 仅 HTTPS/3, and returns its closed windows
// read from the real carrier's counters, labelled like Run's. The bulk workload is the TCP model (gVisor's Reno, a
// segment that fills the tunnel's 1280-byte MTU) from the server behind the WireGuard server to the client.
func RunStack(t *testing.T, cell Cell, seed uint64) []pathclass.Labelled {
	t.Helper()
	window := cell.Window
	if window == 0 {
		window = 10 * time.Second
	}
	var out []pathclass.Labelled
	synctest.Test(t, func(t *testing.T) {
		path := NewPath(cell.Phases[0].Up, cell.Phases[0].Down, seed)
		defer func() {
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
			synctest.Wait()
		}()
		stack, err := StartStack(path, []wg.Carrier{wg.CarrierHTTPS3})
		if err != nil {
			t.Error(err)
			return
		}
		start := time.Now()
		for _, p := range cell.Phases[1:] {
			time.AfterFunc(p.At, func() { path.Set(p.Up, p.Down) })
		}
		ctx, cancel := context.WithCancel(context.Background())
		client, server := stack.Conns(ctx)
		work := make(chan struct{})
		go func() {
			defer close(work)
			switch cell.Workload {
			case Bulk:
				TCPTransfer(client, server, TCPOptions{Bytes: 1 << 40, MSS: 1200, CC: innerCC, Deadline: cell.Duration})
			case AppLimited:
				appLimitedOver(client, server, cell.RateBps, cell.Duration)
			}
		}()
		before, _ := stack.Client.SimCounters()
		for at := window; at <= cell.Duration; at += window {
			time.Sleep(start.Add(at).Sub(time.Now()))
			after, ok := stack.Client.SimCounters()
			if !ok || after.Carrier != before.Carrier || after.PacketsSent < before.PacketsSent {
				before = after // a reconnect: the window is not one carrier's
				continue
			}
			out = append(out, pathclass.Labelled{
				Cell: cell.Name, Class: cell.classAt(at-window, at),
				Window: pathclass.Window{
					Elapsed: window,
					Sent:    after.PacketsSent - before.PacketsSent, Lost: after.PacketsLost - before.PacketsLost,
					Received: after.PacketsReceived - before.PacketsReceived, Missing: after.PacketsMissing - before.PacketsMissing,
					Bytes: after.BytesSent - before.BytesSent + after.BytesReceived - before.BytesReceived,
					SRTT:  after.SRTT, MinRTT: after.MinRTT,
				},
			})
			before = after
		}
		cancel()
		<-work
		stack.Close()
	})
	return out
}

// appLimitedOver sends 1100-byte datagrams at rateBps from send for d, and drains recv.
func appLimitedOver(recv, send interface {
	ReadFrom([]byte) (int, net.Addr, error)
	WriteTo([]byte, net.Addr) (int, error)
}, rateBps int64, d time.Duration) {
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := recv.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	packet := make([]byte, 1100)
	gap := time.Duration(int64(len(packet)) * 8 * int64(time.Second) / rateBps)
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(gap) {
		if _, err := send.WriteTo(packet, nil); err != nil {
			return
		}
	}
}
