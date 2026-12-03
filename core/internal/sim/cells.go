//go:build sim

package sim

import (
	"context"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/pathclass"
)

// Workload is what the tunnel carries in a cell.
type Workload int

// Workloads.
const (
	// Bulk is one inner CUBIC download (the TCP model) relay → client through the tunnel's DATAGRAMs, as a WireGuard
	// tunnel carries an app's TCP download.
	Bulk Workload = iota
	// AppLimited is a constant-rate stream of 1100-byte datagrams relay → client (a call or a stream) at RateBps.
	AppLimited
)

// Phase is one stretch of a cell: impairments from At on, and the class they label.
type Phase struct {
	At       time.Duration
	Up, Down Impairment
	Class    pathclass.Class
}

// Cell is one scenario of the path lab: a workload over a path whose impairments change by phase.
type Cell struct {
	Name     string
	Workload Workload
	// RateBps is AppLimited's rate.
	RateBps int64
	// Duration is the cell's virtual length; windows end every Window (0: 10 s, the built-in assessment window).
	Duration time.Duration
	Window   time.Duration
	Phases   []Phase
	// BBR selects BBR at the relay (its -bbr flag); otherwise CUBIC, quic-go's default.
	BBR bool
}

// classAt returns the class of the phase in force over most of [from, to).
func (c Cell) classAt(from, to time.Duration) pathclass.Class {
	best, bestLen := c.Phases[0].Class, time.Duration(-1)
	for i, p := range c.Phases {
		end := c.Duration
		if i+1 < len(c.Phases) {
			end = c.Phases[i+1].At
		}
		overlap := min(end, to) - max(p.At, from)
		if overlap > bestLen {
			best, bestLen = p.Class, overlap
		}
	}
	return best
}

// line is an impairment with the same rate and delay both ways and the given extras downstream.
func line(rateBps int64, rtt time.Duration) Impairment {
	return Impairment{RateBps: rateBps, Delay: rtt / 2}
}

// Cells is the built-in cell library of the throttle lab: the real-time harness's cells (wg/perf_throttle_test.go)
// and DESIGN12 U3's additions, each labelled by phase.
func Cells() []Cell {
	const d = 90 * time.Second
	base := line(50e6, 40*time.Millisecond)
	policed := func(bps int64, burst int) Impairment {
		i := base
		i.PolicerBps, i.PolicerBurst = bps, burst
		return i
	}
	lossy := func(p float64) Impairment { i := base; i.Loss = p; return i }
	bloat := line(10e6, 40*time.Millisecond)
	bloat.QueueBytes = 1250 << 10 // a second at 10 Mbit/s
	jitter := base
	jitter.Jitter = 30 * time.Millisecond
	slow := line(2e6, 80*time.Millisecond)
	slow.QueueBytes = 20 << 10 // one bandwidth-delay product
	cut := base
	cut.Loss = 1
	return []Cell{
		{Name: "clean", Duration: d, Phases: []Phase{{Up: base, Down: base, Class: pathclass.Clean}}},
		{Name: "clean-slow", Duration: d, Phases: []Phase{{Up: slow, Down: slow, Class: pathclass.Clean}}},
		{Name: "app-limited", Workload: AppLimited, RateBps: 3e6, Duration: d, Phases: []Phase{{Up: base, Down: base, Class: pathclass.Clean}}},
		{Name: "jitter", Duration: d, Phases: []Phase{{Up: base, Down: jitter, Class: pathclass.Clean}}},
		{Name: "policed-10mbit-64k", Duration: d, Phases: []Phase{{Up: base, Down: policed(10e6, 64<<10), Class: pathclass.Policed}}},
		// The real-time harness's cell: 2 Mbit/s with an 8 KiB bucket, both directions.
		{Name: "udp-policed-2mbit", Duration: d, Phases: []Phase{{Up: policed(2e6, 8<<10), Down: policed(2e6, 8<<10), Class: pathclass.Policed}}},
		{Name: "policed-later", Duration: d, Phases: []Phase{
			{Up: base, Down: base, Class: pathclass.Clean},
			{At: 40 * time.Second, Up: base, Down: policed(5e6, 64<<10), Class: pathclass.Policed},
		}},
		{Name: "bloat", Duration: d, Phases: []Phase{{Up: bloat, Down: bloat, Class: pathclass.Queue}}},
		{Name: "lossy-1pct", Duration: d, Phases: []Phase{{Up: base, Down: lossy(0.01), Class: pathclass.Lossy}}},
		{Name: "lossy-3pct", Duration: d, Phases: []Phase{{Up: base, Down: lossy(0.03), Class: pathclass.Lossy}}},
		{Name: "cut", Duration: 60 * time.Second, Phases: []Phase{
			{Up: base, Down: base, Class: pathclass.Clean},
			{At: 30 * time.Second, Up: cut, Down: cut, Class: pathclass.Held},
		}},
	}
}

// Run runs a cell in its own bubble and returns its closed windows, labelled by the phase that covered most of each.
// The client's QUIC counters are read at each window's end, as the throttle controller reads them.
func Run(t *testing.T, cell Cell, seed uint64) []pathclass.Labelled {
	t.Helper()
	window := cell.Window
	if window == 0 {
		window = 10 * time.Second
	}
	var out []pathclass.Labelled
	synctest.Test(t, func(t *testing.T) {
		path := NewPath(cell.Phases[0].Up, cell.Phases[0].Down, seed)
		serverTLS, clientTLS, err := SelfSigned()
		if err != nil {
			t.Fatal(err)
		}
		ln, err := quic.Listen(path.Endpoint(1), serverTLS, &quic.Config{EnableDatagrams: true, CongestionControlBBR: cell.BBR, MaxIdleTimeout: time.Hour, InitialPacketSize: simPacketSize})
		if err != nil {
			t.Fatal(err)
		}
		accepted := make(chan *quic.Conn, 1)
		go func() {
			conn, err := ln.Accept(context.Background())
			if err == nil {
				accepted <- conn
			}
			close(accepted)
		}()
		client, err := quic.Dial(context.Background(), path.Endpoint(0), path.Endpoint(0).RemoteAddr(), clientTLS,
			&quic.Config{EnableDatagrams: true, MaxIdleTimeout: time.Hour, KeepAlivePeriod: 5 * time.Second, InitialPacketSize: simPacketSize})
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		server := <-accepted
		if server == nil {
			t.Fatal("no connection accepted")
		}
		start := time.Now()
		for _, p := range cell.Phases[1:] {
			time.AfterFunc(p.At, func() { path.Set(p.Up, p.Down) })
		}
		recv, send := NewDatagramConn(client), NewDatagramConn(server)
		work := make(chan struct{})
		go func() {
			defer close(work)
			switch cell.Workload {
			case Bulk:
				TCPTransfer(recv, send, TCPOptions{Bytes: 1 << 40, MSS: innerMSS, CC: innerCC, Deadline: cell.Duration})
			case AppLimited:
				appLimited(recv, send, cell.RateBps, cell.Duration)
			}
		}()
		before := client.ConnectionStats()
		for at := window; at <= cell.Duration; at += window {
			time.Sleep(start.Add(at).Sub(time.Now()))
			after := client.ConnectionStats()
			out = append(out, pathclass.Labelled{
				Cell: cell.Name, Class: cell.classAt(at-window, at),
				Window: pathclass.Window{
					Elapsed: window,
					Sent:    after.PacketsSent - before.PacketsSent, Lost: after.PacketsLost - before.PacketsLost,
					Received: after.PacketsReceived - before.PacketsReceived, Missing: after.PacketsMissing - before.PacketsMissing,
					Bytes: after.BytesSent - before.BytesSent + after.BytesReceived - before.BytesReceived,
					SRTT:  after.SmoothedRTT, MinRTT: after.MinRTT,
				},
			})
			before = after
		}
		_ = recv.Close()
		_ = send.Close()
		<-work
		_ = client.CloseWithError(0, "")
		_ = server.CloseWithError(0, "")
		_ = ln.Close()
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
	})
	return out
}

// appLimited sends 1100-byte datagrams at rateBps from send for d, and drains recv.
func appLimited(recv, send *DatagramConn, rateBps int64, d time.Duration) {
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
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if _, err := send.WriteTo(packet, nil); err != nil {
			return
		}
		time.Sleep(gap)
	}
}

// String names a workload.
func (w Workload) String() string {
	switch w {
	case Bulk:
		return "bulk"
	case AppLimited:
		return "app-limited"
	}
	return fmt.Sprintf("workload(%d)", int(w))
}

// The inner TCP of the cells: gVisor's defaults in the real-time harness (Reno with SACK), and segments that fit one
// QUIC DATAGRAM before path MTU discovery raises the limit.
var (
	// simPacketSize is the QUIC packet size the real tunnel reaches by path MTU discovery on a 1500-byte path;
	// quic-go does not probe over a net.PacketConn that is not a *net.UDPConn, so the Sim starts there.
	simPacketSize uint16 = 1452
	innerCC              = Reno
	innerMSS             = 1300
)
