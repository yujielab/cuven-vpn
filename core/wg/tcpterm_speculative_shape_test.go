package wg

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestSpeculativeFirstFlightShape is a measurement, not a check (CUVEN_SPEC_SHAPE=1 runs it; CUVEN_SPEC_SHAPE_N
// openings per arm, default 20): what an on-path observer sees of a cold connect's first 350 ms with the
// speculative first flight off and on, for the same workload (the device opens one TCP connection as soon as the
// tunnel is ready, sends 517 bytes, a ClientHello's size, and reads 517 back). The path is the test forwarder at
// 100 ms round trip; sizes are UDP payloads. It prints, per arm, the datagrams and bytes each way per 50 ms bin
// (medians over the openings) and the most common size sequence of the client's first datagrams.
func TestSpeculativeFirstFlightShape(t *testing.T) {
	if os.Getenv("CUVEN_SPEC_SHAPE") == "" {
		t.Skip("CUVEN_SPEC_SHAPE=1 prints the first-flight shape")
	}
	n := 20
	if v := os.Getenv("CUVEN_SPEC_SHAPE_N"); v != "" {
		fmt.Sscan(v, &n)
	}
	type datagram struct {
		at   time.Duration
		up   bool
		size int
	}
	const window, bin = 350 * time.Millisecond, 50 * time.Millisecond
	capture := func(speculative bool) []datagram {
		env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc))
		SetSpeculativeFirstFlight(speculative)
		echo := specEchoServer(t)
		var mu sync.Mutex
		var first time.Time
		var seen []datagram
		observe := func(up bool, size int) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			if first.IsZero() {
				first = now
			}
			seen = append(seen, datagram{now.Sub(first), up, size})
		}
		env.quic.observe.Store(&observe)
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		tunnel, err := Open(ctx, env.cfg, 1280)
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
		conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := conn.Write(make([]byte, 517)); err != nil {
			t.Fatal(err)
		}
		got := 0
		buf := make([]byte, 1024)
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		for got < 517 {
			m, err := conn.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			got += m
		}
		mu.Lock()
		start := first
		mu.Unlock()
		time.Sleep(time.Until(start.Add(window + 50*time.Millisecond)))
		env.quic.observe.Store(nil)
		mu.Lock()
		defer mu.Unlock()
		return slices.DeleteFunc(slices.Clone(seen), func(d datagram) bool { return d.at > window })
	}
	median := func(v []int) int { sort.Ints(v); return v[len(v)/2] }
	for _, speculative := range []bool{false, true} {
		bins := int(window / bin)
		upCount, upBytes := make([][]int, bins), make([][]int, bins)
		downCount, downBytes := make([][]int, bins), make([][]int, bins)
		sequences := map[string]int{}
		var totalUp, totalUpBytes []int
		for range n {
			run := capture(speculative)
			uc, ub, dc, db := make([]int, bins), make([]int, bins), make([]int, bins), make([]int, bins)
			var sizes []string
			ups, upb := 0, 0
			for _, d := range run {
				b := min(int(d.at/bin), bins-1)
				if d.up {
					uc[b]++
					ub[b] += d.size
					ups++
					upb += d.size
					if len(sizes) < 12 {
						sizes = append(sizes, fmt.Sprint(d.size))
					}
				} else {
					dc[b]++
					db[b] += d.size
				}
			}
			sequences[strings.Join(sizes, " ")]++
			totalUp, totalUpBytes = append(totalUp, ups), append(totalUpBytes, upb)
			for b := range bins {
				upCount[b], upBytes[b] = append(upCount[b], uc[b]), append(upBytes[b], ub[b])
				downCount[b], downBytes[b] = append(downCount[b], dc[b]), append(downBytes[b], db[b])
			}
		}
		t.Logf("speculative first flight %v, %d openings, first %v, 100 ms round trip:", speculative, n, window)
		for b := range bins {
			t.Logf("  %3d-%3d ms: client→relay %2d datagrams %5d B | relay→client %2d datagrams %5d B (medians)",
				b*int(bin/time.Millisecond), (b+1)*int(bin/time.Millisecond),
				median(upCount[b]), median(upBytes[b]), median(downCount[b]), median(downBytes[b]))
		}
		t.Logf("  client→relay in the window: %d datagrams, %d B (medians)", median(totalUp), median(totalUpBytes))
		type seq struct {
			s string
			n int
		}
		var common []seq
		for s, c := range sequences {
			common = append(common, seq{s, c})
		}
		sort.Slice(common, func(i, j int) bool { return common[i].n > common[j].n })
		for _, c := range common[:min(3, len(common))] {
			t.Logf("  first client datagram sizes, %d of %d openings: %s", c.n, n, c.s)
		}
	}
}
