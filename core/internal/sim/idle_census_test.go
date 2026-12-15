//go:build sim

package sim

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/wg"
)

// The idle-send census (R21 mobile-9 step 1): what an idle Solomon tunnel sends, by source, over one hour of
// virtual time. The real client, relay and WireGuard server run in a bubble on a clean 20 Mbit/s, 80 ms path; one
// exchange opens the tunnel, then nothing crosses it. The window starts after censusSettle (the idle boundary at
// 30 s and the keepers' ramp of at most 120 s are over).
//
// Each client packet on the path is named by the sources that tagged a send at the same virtual instant
// (wg.SetSendCensus). A packet nothing tagged is QUIC's own: "quic-ack" when a packet from the relay arrived within
// censusAckWindow before it (the acknowledgement of a relay send), else "quic-timer" (a PING, a probe timeout, or
// anything else QUIC sends on a timer). A wake-up is a client send at least censusWakeGap after the previous one:
// one radio wake each, as wg's TestIdleWakesLab counts them.
const (
	censusSettle    = 5 * time.Minute
	censusWindow    = time.Hour
	censusAckWindow = 60 * time.Millisecond
	censusWakeGap   = time.Second
)

// censusResult is one arm's hour.
type censusResult struct {
	sources    map[string]int // client packets by source
	packets    int            // client packets
	relay      int            // relay packets
	wakes      int            // client sends at least censusWakeGap apart
	radioWakes int            // packets of either direction at least censusWakeGap apart
	keepers    int            // wake-ups that carry a keeper
	wakeFirst  map[string]int // wake-ups by the source of their first packet
	note       string
}

func (r censusResult) table() string {
	var names []string
	for name := range r.sources {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		fmt.Fprintf(&b, "  %-34s %5d /h\n", name, r.sources[name])
	}
	names = names[:0]
	for name := range r.wakeFirst {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&b, "  wake-ups begun by %-16s %5d /h\n", name, r.wakeFirst[name])
	}
	fmt.Fprintf(&b, "  client packets %d /h, relay packets %d /h, client wake-ups %d /h (with a keeper: %d), wake-ups of either direction %d /h",
		r.packets, r.relay, r.wakes, r.keepers, r.radioWakes)
	return b.String()
}

func idleCensus(t *testing.T, level cover.Level, seed uint64) (r censusResult) {
	r.sources, r.wakeFirst = map[string]int{}, map[string]int{}
	synctest.Test(t, func(t *testing.T) {
		imp := Impairment{RateBps: 20e6, Delay: 40 * time.Millisecond, Overhead: 28}
		path := NewPath(imp, imp, seed)
		var mu sync.Mutex
		var measuring bool
		var pending []string // the sources that tagged a send since the last client packet
		var lastDown, lastUp, lastAny time.Time
		keeperWake := false // the wake-up under way has carried a keeper
		wg.SetSendCensus(func(source string) {
			mu.Lock()
			defer mu.Unlock()
			if measuring {
				pending = append(pending, source)
			}
		})
		defer wg.SetSendCensus(nil)
		path.Tap = func(from, size int, arrived bool) {
			mu.Lock()
			defer mu.Unlock()
			now := time.Now()
			if !measuring || arrived != (from == 1) { // a client packet when sent, a relay packet when it arrives
				if from == 1 && !arrived && measuring {
					r.relay++
				}
				return
			}
			if lastAny.IsZero() || now.Sub(lastAny) >= censusWakeGap {
				r.radioWakes++
			}
			lastAny = now
			if from == 1 {
				lastDown = now
				return
			}
			r.packets++
			keeper := false
			name := "quic-timer"
			if len(pending) > 0 {
				seen := map[string]bool{}
				var parts []string
				for _, s := range pending {
					keeper = keeper || strings.HasPrefix(s, "keeper-")
					if !seen[s] {
						seen[s] = true
						parts = append(parts, s)
					}
				}
				pending = pending[:0]
				sort.Strings(parts)
				name = strings.Join(parts, "+")
			} else if !lastDown.IsZero() && now.Sub(lastDown) <= censusAckWindow {
				name = "quic-ack"
			}
			r.sources[name]++
			if lastUp.IsZero() || now.Sub(lastUp) >= censusWakeGap {
				r.wakes++
				keeperWake = false
				r.wakeFirst[name]++
			}
			if keeper && !keeperWake {
				keeperWake = true
				r.keepers++
			}
			lastUp = now
		}
		defer func() {
			_ = path.Endpoint(0).Close()
			_ = path.Endpoint(1).Close()
		}()
		stack, err := StartStackWith(path, StackOptions{
			Config: func(c *wg.Config) { c.Obfuscation = level },
			HTTPS3: cuventransport.HTTPS3Options{MaxCoverLevel: cuventransport.MaxCoverLevel},
		})
		if err != nil {
			r.note = "start: " + err.Error()
			return
		}
		defer synctest.Wait()
		defer stack.Close()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, server := stack.Conns(ctx)
		got := make(chan struct{}, 16)
		go func() {
			buf := make([]byte, 2048)
			for {
				if _, _, err := server.ReadFrom(buf); err != nil {
					return
				}
				got <- struct{}{}
			}
		}()
		for i := 0; ; i++ {
			_, _ = client.WriteTo([]byte("hello"), nil)
			select {
			case <-got:
			case <-time.After(time.Second):
				if i < 10 {
					continue
				}
				r.note = "no first exchange"
				return
			}
			break
		}
		time.Sleep(censusSettle)
		mu.Lock()
		measuring = true
		mu.Unlock()
		time.Sleep(censusWindow)
		mu.Lock()
		measuring = false
		mu.Unlock()
		r.note = "carrier " + stack.Client.Carrier()
	})
	return r
}

// TestIdleSendCensus lists an idle tunnel's sends by source per hour, with today's built-in defaults, at each cover
// level and with the idle keepers off (高安全's rhythm). Simulated (virtual time, one hour per arm): the counts are
// the client's and the relay's own schedules on a clean path, not a radio measurement.
//
// With cover on and the idle keepers on (the app's default, 平衡; and 强), every wake-up is the single keeper's:
// the health probe, WireGuard's rekey handshakes, the idle cover of 强 and QUIC's acknowledgements all leave within
// a second of a keeper send. The test pins that: no wake-up without a keeper, and no more wake-ups than the keeper's
// shortest silence allows.
//
// With cover off, and with the idle keepers off, there are several clocks, and the test only reports them. They are
// not aligned here because it cannot be done without changing what the wire shows (docs/research/idle-census.md).
//
//	cd core && go test -tags sim -run TestIdleSendCensus ./internal/sim -v
func TestIdleSendCensus(t *testing.T) {
	defer wg.EnableIdleKeepers(true)
	for _, arm := range []struct {
		name    string
		level   cover.Level
		keepers bool
		aligned bool
	}{
		{"cover 平衡 (the default)", cover.Balanced, true, true},
		{"cover 强", cover.Strong, true, true},
		{"cover off", cover.Off, true, false},
		{"cover 平衡, idle keepers off (高安全's rhythm)", cover.Balanced, false, false},
	} {
		wg.EnableIdleKeepers(arm.keepers)
		r := idleCensus(t, arm.level, 1)
		if r.packets == 0 {
			t.Fatalf("%s: no client packet in the window (%s)", arm.name, r.note)
		}
		t.Logf("%s (%s), one idle hour:\n%s", arm.name, r.note, r.table())
		if !arm.aligned {
			continue
		}
		if r.wakes != r.keepers {
			t.Errorf("%s: %d wake-ups, %d of them with a keeper: a send has a clock of its own", arm.name, r.wakes, r.keepers)
		}
		if most := int(censusWindow/cover.IdleKeeperMin) + 1; r.wakes > most {
			t.Errorf("%s: %d wake-ups, more than one per keeper silence (%d)", arm.name, r.wakes, most)
		}
		if r.radioWakes > r.wakes {
			t.Errorf("%s: %d wake-ups counting the relay's packets, %d of the client's own: the relay sends on a clock of its own",
				arm.name, r.radioWakes, r.wakes)
		}
	}
}
