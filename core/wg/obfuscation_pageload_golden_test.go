package wg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// Page-load golden traces: bursts of new inner flows (dozens within a few hundred milliseconds, as a page load
// opens connections) with their data, so flow blunting reaches its per-second cap (BluntPerSecond, the v0
// FlowLimiter, blunt-v1's OpRate). Recorded from the engine of 7e1f516 (in a worktree of 0cb4384, which holds
// that engine and this harness), before the Cuven Machine Runtime; the runtime must reproduce them byte for byte.
func coverGoldenPageloadRun(t testing.TB, level cover.Level, seed uint64) string {
	t.Helper()
	var b strings.Builder
	script := rand.New(rand.NewPCG(seed, 0x9a9e))
	clock := &coverTestClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	start := clock.now
	link := &coverFakeLink{clock: clock, kind: CarrierHTTPS3, relay: level, maxData: 1405, activity: clock.now}
	o := newClientObfuscationWith(level, cover.NewState(), nil, link, clock.Now, cover.SeededRand(seed))
	link.obf = o
	o.running.Store(true)
	rel := func(at time.Time) int64 { return int64(at.Sub(start)) }
	covers, keeps, datas := 0, 0, 0
	flush := func() {
		link.mu.Lock()
		c, k, d := link.covers[covers:], link.keepalives[keeps:], link.data[datas:]
		covers, keeps, datas = len(link.covers), len(link.keepalives), len(link.data)
		link.mu.Unlock()
		for _, x := range c {
			fmt.Fprintf(&b, "cover %d %d %s\n", rel(x.at), x.dataLen, hex.EncodeToString(x.body))
		}
		for _, at := range k {
			fmt.Fprintf(&b, "keepalive %d\n", rel(at))
		}
		for _, msg := range d {
			sum := sha256.Sum256(msg)
			fmt.Fprintf(&b, "data %d %s\n", len(msg), hex.EncodeToString(sum[:8]))
		}
	}
	drive := func(until time.Time) {
		for range 100000 {
			now := clock.Now()
			if o.delay != nil {
				for _, payload := range o.delay.Pop(now) {
					link.sendData(payload)
				}
			}
			next := o.step(now)
			fmt.Fprintf(&b, "step %d next %d\n", rel(now), rel(next))
			flush()
			if o.delay != nil {
				if at, ok := o.delay.Next(); ok && at.Before(next) {
					next = at
				}
			}
			if next.After(until) {
				clock.mu.Lock()
				clock.now = until
				clock.mu.Unlock()
				return
			}
			if !next.After(now) {
				next = now.Add(time.Microsecond)
			}
			clock.mu.Lock()
			clock.now = next
			clock.mu.Unlock()
		}
		t.Fatal("drive did not converge")
	}
	o.carrierUp(false)
	for load := range 12 {
		drive(clock.Now().Add(time.Duration(500+script.IntN(4000)) * time.Millisecond))
		fmt.Fprintf(&b, "load %d %d\n", load, rel(clock.Now()))
		for flow := range 20 + script.IntN(40) {
			drive(clock.Now().Add(time.Duration(script.Int64N(int64(25 * time.Millisecond)))))
			link.mu.Lock()
			link.st.srtt = time.Duration(20+script.IntN(200)) * time.Millisecond
			link.mu.Unlock()
			inner := time.Duration(0)
			if script.IntN(3) > 0 {
				inner = time.Duration(script.Int64N(int64(300 * time.Millisecond)))
			}
			o.flowStarted(inner)
			fmt.Fprintf(&b, "flow %d %d\n", flow, rel(clock.Now()))
			for j := range 1 + script.IntN(4) {
				msg := coverTransportMessage(byte(flow+j), 33+script.IntN(1380))
				if !o.holdData(msg) {
					link.sendData(msg)
				}
				reply := coverTransportMessage(byte(j), 33+script.IntN(1380))
				o.receivedData(len(reply)+coverOverhead, reply)
			}
			flush()
		}
	}
	drive(clock.Now().Add(20 * time.Second))
	sent, received := o.coverBytes()
	fmt.Fprintf(&b, "end cover %d %d\n", sent, received)
	return b.String()
}

func TestCoverGoldenPageload(t *testing.T) {
	for seed := uint64(1); seed <= 8; seed++ {
		level := cover.Balanced
		if seed%2 == 0 {
			level = cover.Strong
		}
		t.Run(fmt.Sprintf("l%d-s%d", level, seed), func(t *testing.T) {
			trace := coverGoldenPageloadRun(t, level, seed)
			if strings.Count(trace, "\ncover ") < 20 {
				t.Fatal("scenario sends almost no cover")
			}
			coverGoldenCheck(t, coverGoldenPath("pageload", level, seed), trace)
		})
	}
}
