package cuventransport

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// The golden traces of the relay cover engine (WP-CMR, ROADMAP16 W2 gate "CMR golden traces byte for byte"): a
// relayCover driven through a seeded script of client requests (valid, truncated and malformed), downstream data and
// keepalives, busy periods and size changes, stepped at every deadline. Recorded from the engine of 7e1f516 (caa0d38 + W0)
// before the Cuven Machine Runtime replaced it; the runtime's built-in relay machines v1 must reproduce them byte for
// byte. Regenerate only on purpose: go test ./cuventransport -run TestCoverGoldenRelay -cover-golden-update.

var coverGoldenUpdate = flag.Bool("cover-golden-update", false, "rewrite testdata/cover_golden")

type coverGoldenOutput struct {
	clock   *coverClock
	start   time.Time
	b       *strings.Builder
	maxData int
	isBusy  bool
}

func (o *coverGoldenOutput) sendData(payload []byte) error {
	sum := sha256.Sum256(payload)
	fmt.Fprintf(o.b, "data %d %d %s\n", o.clock.Now().Sub(o.start), len(payload), hex.EncodeToString(sum[:8]))
	return nil
}

func (o *coverGoldenOutput) sendCover(body []byte, dataLen int) bool {
	fmt.Fprintf(o.b, "cover %d %d %s\n", o.clock.Now().Sub(o.start), dataLen, hex.EncodeToString(body))
	return true
}

func (o *coverGoldenOutput) maxDataLen() int { return o.maxData }
func (o *coverGoldenOutput) busy() bool      { return o.isBusy }

func coverGoldenRelayRun(t testing.TB, level cover.Level, seed uint64) string {
	t.Helper()
	var b strings.Builder
	script := rand.New(rand.NewPCG(seed, 0xbeef))
	clock := &coverClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	out := &coverGoldenOutput{clock: clock, start: clock.now, b: &b, maxData: 1405}
	limiter := newCoverLimiter(script.IntN(3) * 200_000)
	c := newRelayCover(level, out, limiter)
	if c == nil {
		t.Fatal("no relay cover")
	}
	c.now = clock.Now
	c.setRand(cover.SeededRand(seed))
	if c.delay != nil {
		c.delay = cover.NewDelayLine(c.params.MaxJitter, cover.SeededRand(seed+1000))
	}
	c.running.Store(true)
	rel := func(at time.Time) int64 { return int64(at.Sub(out.start)) }
	release := func(now time.Time) {
		if c.delay == nil {
			return
		}
		for _, payload := range c.delay.Pop(now) {
			c.release(payload)
		}
	}
	drive := func(until time.Time) {
		for range 100000 {
			now := clock.Now()
			release(now)
			next := c.step(now)
			fmt.Fprintf(&b, "step %d next %d\n", rel(now), rel(next))
			if c.delay != nil {
				if at, ok := c.delay.Next(); ok && (next.IsZero() || at.Before(next)) {
					next = at
				}
			}
			if next.IsZero() || next.After(until) {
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
	for i := range 160 {
		gap := time.Duration(script.Int64N(int64(2 * time.Second)))
		if script.IntN(5) == 0 {
			gap = time.Duration(script.Int64N(int64(20 * time.Millisecond)))
		}
		drive(clock.Now().Add(gap))
		op := script.IntN(100)
		fmt.Fprintf(&b, "op %d %d %d\n", i, rel(clock.Now()), op)
		switch {
		case op < 25:
			req := cover.Request{
				Count:  1 + script.IntN(2500),
				Window: time.Duration(script.Int64N(int64(25 * time.Second))),
				Delay:  time.Duration(script.Int64N(int64(12 * time.Second))),
				Mix:    cover.Mix(script.IntN(3)),
			}
			body := req.Body()
			switch script.IntN(8) {
			case 0:
				body = cover.PlainBody()
			case 1:
				body[7] = 9 // Out-of-range mix: ignored as a whole.
			case 2:
				body[0] = cover.FlagMachineFragment
			}
			c.request(body)
		case op < 70:
			payload := coverData(byte(i))
			if n := script.IntN(1380); n > 100 {
				payload = append(payload, bytes.Repeat([]byte{byte(n)}, n-100)...)
			}
			if !c.downstream(payload) {
				_ = out.sendData(payload)
				c.realSent()
			}
		case op < 82:
			k := coverKeepalive(byte(i))
			if !c.downstream(k) {
				_ = out.sendData(k)
			}
		case op < 90:
			out.isBusy = script.IntN(3) == 0
		default:
			out.maxData = []int{1405, 1200, 0, 700}[script.IntN(4)]
		}
	}
	drive(clock.Now().Add(30 * time.Second))
	fmt.Fprintf(&b, "end sent %d\n", c.sent.Load())
	return b.String()
}

func TestCoverGoldenRelay(t *testing.T) {
	for seed := uint64(1); seed <= 12; seed++ {
		level := cover.Balanced
		if seed%2 == 0 {
			level = cover.Strong
		}
		t.Run(fmt.Sprintf("l%d-s%d", level, seed), func(t *testing.T) {
			trace := coverGoldenRelayRun(t, level, seed)
			if strings.Count(trace, "\ncover ") < 50 {
				t.Fatalf("scenario sends almost no cover")
			}
			path := filepath.Join("testdata", "cover_golden", fmt.Sprintf("relay-l%d-s%02d.trace.gz", level, seed))
			if *coverGoldenUpdate {
				var buf bytes.Buffer
				zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
				_, _ = zw.Write([]byte(trace))
				if err := zw.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			var want bytes.Buffer
			if _, err := want.ReadFrom(zr); err != nil {
				t.Fatal(err)
			}
			if want.String() == trace {
				return
			}
			got, exp := bufio.NewScanner(strings.NewReader(trace)), bufio.NewScanner(&want)
			for line := 1; ; line++ {
				g, e := got.Scan(), exp.Scan()
				if !g || !e || got.Text() != exp.Text() {
					t.Fatalf("%s differs at line %d:\n got  %q\n want %q", path, line, got.Text(), exp.Text())
				}
			}
		})
	}
}

// TestRelayCoverBoundsHostileMachines: whatever a machine set schedules, the relay engine keeps its schedule within
// MaxOutstanding plus one event's worth.
func TestRelayCoverBoundsHostileMachines(t *testing.T) {
	out := &coverGoldenOutput{clock: &coverClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}, b: &strings.Builder{}}
	c := newRelayCover(cover.Strong, out, nil)
	c.now = out.clock.Now
	m := cover.Machine{Name: "flood", Side: cover.SideRelay, Profiles: 0b11, States: 1,
		Consts: [][]int64{{cover.MaxEmit}, {cover.MaxEmit}},
		Handlers: []cover.Handler{{Event: cover.EvRealSent, States: 1, Ops: []cover.Op{
			{Code: cover.OpOffsets, Kind: cover.DistUniform, A: cover.Const(0), B: cover.Imm(0), C: cover.Imm(100)},
			{Code: cover.OpEmit, A: cover.Imm(0)},
		}}}}
	set := &cover.Set{Side: cover.SideRelay, Machines: []cover.Machine{m}}
	if err := set.Validate(); err != nil {
		t.Fatal(err)
	}
	c.machines = cover.NewRuntime(set, cover.SeededRand(1), c.now(), nil)
	for range 20 {
		c.realSent()
	}
	if n := c.schedule.Len(); n > c.params.MaxOutstanding+cover.MaxEmit || n < c.params.MaxOutstanding {
		t.Fatalf("schedule holds %d", n)
	}
}
