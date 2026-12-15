package wg

import (
	"bufio"
	"context"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// TestWarmLossLab is the matrix's warm connect cell in process (Solomon connect track, SGT 12/9): on a running
// tunnel, a new device TCP connection writes one line and the figure is the time to its first response byte, the
// driver's connectOnce. The forwarder holds CUVEN_WARM_RTT/2 each way and drops CUVEN_WARM_LOSS_PPM per million at
// random in each direction, as the matrix's loss paths do. The session is granted dup (on by default in 标准), and
// the arms alternate connect by connect on the same tunnel: the TCP-TERM flow-start copy (cuventransport.
// TCPTermRepeat, quic-go patch 38) on and off. It reports each arm, the paired difference with its 95 % interval,
// the share of connects over 1.5 RTT (the tail that sets the mean) and the datagrams each direction carried during
// the first connects (the flight a loss can hit).
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=200 CUVEN_WARM_LOSS_PPM=30000 go test ./wg -run '^TestWarmLossLab$' -count=1 -v
func TestWarmLossLab(t *testing.T) {
	perfRequire(t)
	n := perfRuns()
	rtt := envDuration("CUVEN_WARM_RTT", 80*time.Millisecond)
	loss, _ := strconv.ParseInt(os.Getenv("CUVEN_WARM_LOSS_PPM"), 10, 64)
	was := cuventransport.TCPTermRepeat.Load()
	t.Cleanup(func() { cuventransport.TCPTermRepeat.Store(was) })
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc, cuventransport.NegDup))
	env.cfg.FlowDuplication = true
	env.quic.delay.Store(int64(rtt / 2))
	var up, down atomic.Int64
	observe := func(isUp bool, size int) {
		if isUp {
			up.Add(1)
		} else {
			down.Add(1)
		}
	}
	env.quic.observe.Store(&observe)
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(2*n)*10*time.Second+time.Minute)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	specEcho(t, ctx, device, echo)
	awaitCarrier(t, tunnel)
	time.Sleep(time.Second) // past the opening's own traffic
	env.quic.loss.Store(loss)
	type arm struct {
		name    string
		repeat  int64
		copies  int64
		ms      []float64
		tail    int
		flights []string
	}
	// CUVEN_WARM_ARMS names the two arms' copy counts (0: no copy); the paired figure is the second minus the first.
	counts := []int64{1, 0}
	if v := strings.Split(os.Getenv("CUVEN_WARM_ARMS"), ","); len(v) == 2 {
		for k := range v {
			counts[k], _ = strconv.ParseInt(v[k], 10, 64)
		}
	}
	arms := make([]*arm, 2)
	for k, c := range counts {
		arms[k] = &arm{name: fmt.Sprintf("%d copies", c), repeat: was, copies: max(c, 1)}
		if c == 0 {
			arms[k].repeat = 0
		}
	}
	wasCopies := cuventransport.TCPTermRepeatCopies.Load()
	t.Cleanup(func() { cuventransport.TCPTermRepeatCopies.Store(wasCopies) })
	for i := range 2 * n {
		a := arms[i%2]
		if i/2%2 == 1 { // alternate which arm goes first in each pair
			a = arms[1-i%2]
		}
		cuventransport.TCPTermRepeat.Store(a.repeat)
		cuventransport.TCPTermRepeatCopies.Store(a.copies)
		time.Sleep(300 * time.Millisecond) // quiet between connects, so the counts are this connect's flight
		u0, d0 := up.Load(), down.Load()
		start := time.Now()
		conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		if _, err := conn.Write([]byte("warm\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(conn).ReadByte(); err != nil {
			t.Fatalf("connect %d: %v", i, err)
		}
		took := time.Since(start)
		u, d := up.Load()-u0, down.Load()-d0
		_ = conn.Close()
		a.ms = append(a.ms, float64(took)/float64(time.Millisecond))
		if took > rtt*3/2 {
			a.tail++
		}
		if len(a.flights) < 10 {
			a.flights = append(a.flights, fmt.Sprintf("%d/%d", u, d))
		}
	}
	for _, a := range arms {
		t.Logf("WARM %s rtt=%v loss=%d ppm: %s; over 1.5 RTT %d of %d; datagrams up/down during the first connects %s",
			a.name, rtt, loss, outageSummary(a.ms), a.tail, len(a.ms), strings.Join(a.flights, " "))
	}
	mean, half := pairedInterval(arms[1].ms, arms[0].ms)
	t.Logf("WARM paired (second arm − first) rtt=%v loss=%d ppm: %+.1f ms ± %.1f (95 %%), %+.1f %% of the second arm's mean, n=%d",
		rtt, loss, mean, half, 100*mean/meanOf(arms[1].ms), len(arms[0].ms))
}

func meanOf(s []float64) float64 {
	var sum float64
	for _, v := range s {
		sum += v
	}
	return sum / float64(len(s))
}

// pairedInterval is the mean of a[i]−b[i] and its 95 % half-width (normal approximation; n is large here).
func pairedInterval(a, b []float64) (float64, float64) {
	k := min(len(a), len(b))
	d := make([]float64, k)
	for i := range k {
		d[i] = a[i] - b[i]
	}
	m := meanOf(d)
	var ss float64
	for _, v := range d {
		ss += (v - m) * (v - m)
	}
	return m, 1.96 * math.Sqrt(ss/float64(k-1)/float64(k))
}

// TestTermRepeatPageLab checks the copy's cost where it could hurt: a link-bound page load. Over CUVEN_WARM_RTT and a
// CUVEN_PAGE_MBIT (20) link each way, clean, a page is one document and then 49 objects at once, each on a new
// device connection, sizes log-uniform in 1–200 KB (the matrix's PageSizes, seed = run). The arms alternate page by
// page on one tunnel; the figures are the page time and the bytes the forwarder carried, paired.
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=10 go test ./wg -run '^TestTermRepeatPageLab$' -count=1 -v
func TestTermRepeatPageLab(t *testing.T) {
	perfRequire(t)
	n := perfRuns()
	rtt := envDuration("CUVEN_WARM_RTT", 80*time.Millisecond)
	mbit := int64(20)
	if v, err := strconv.ParseInt(os.Getenv("CUVEN_PAGE_MBIT"), 10, 64); err == nil && v > 0 {
		mbit = v
	}
	was := cuventransport.TCPTermRepeat.Load()
	t.Cleanup(func() { cuventransport.TCPTermRepeat.Store(was) })
	env := specStart(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc, cuventransport.NegDup))
	env.cfg.FlowDuplication = true
	env.quic.delay.Store(int64(rtt / 2))
	env.quic.rate.Store(mbit * 1_000_000)
	var wire atomic.Int64
	observe := func(_ bool, size int) { wire.Add(int64(size)) }
	env.quic.observe.Store(&observe)
	origin := sizedServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(2*n)*30*time.Second+time.Minute)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	awaitCarrier(t, tunnel)
	fetch := func(size int) error {
		conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(origin))
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprintf(conn, "%d\n", size); err != nil {
			return err
		}
		buf := make([]byte, 32<<10)
		for got := 0; got < size; {
			k, err := conn.Read(buf)
			if err != nil {
				return err
			}
			got += k
		}
		return nil
	}
	_ = fetch(1000) // the tunnel's first flow
	time.Sleep(time.Second)
	type arm struct {
		name   string
		repeat int64
		ms, kb []float64
	}
	arms := []*arm{{name: "copy", repeat: was}, {name: "no copy", repeat: 0}}
	for i := range 2 * n {
		a := arms[i%2]
		if i/2%2 == 1 {
			a = arms[1-i%2]
		}
		cuventransport.TCPTermRepeat.Store(a.repeat)
		sizes := pageSizes(uint64(i/2+1), 50)
		time.Sleep(500 * time.Millisecond)
		w0 := wire.Load()
		start := time.Now()
		if err := fetch(sizes[0]); err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, len(sizes))
		for _, size := range sizes[1:] {
			go func() { errs <- fetch(size) }()
		}
		for range sizes[1:] {
			if err := <-errs; err != nil {
				t.Fatal(err)
			}
		}
		a.ms = append(a.ms, float64(time.Since(start))/float64(time.Millisecond))
		time.Sleep(300 * time.Millisecond) // the last ACKs and copies
		a.kb = append(a.kb, float64(wire.Load()-w0)/1000)
	}
	for _, a := range arms {
		t.Logf("PAGE %s rtt=%v %d Mbit/s: %s; wire kB %s", a.name, rtt, mbit, outageSummary(a.ms), outageSummary(a.kb))
	}
	dm, dh := pairedInterval(arms[0].ms, arms[1].ms)
	bm, bh := pairedInterval(arms[0].kb, arms[1].kb)
	t.Logf("PAGE paired (copy − no copy): %+.1f ms ± %.1f (%+.2f %%), %+.1f kB ± %.1f (%+.2f %%), n=%d", dm, dh,
		100*dm/meanOf(arms[1].ms), bm, bh, 100*bm/meanOf(arms[1].kb), len(arms[0].ms))
}

// pageSizes is the matrix's speed.PageSizes (log-uniform 1–200 KB from seed).
func pageSizes(seed uint64, hosts int) []int {
	rng := mrand.New(mrand.NewPCG(seed, 0x70616765))
	sizes := make([]int, hosts)
	for i := range sizes {
		sizes[i] = int(math.Exp(math.Log(1000) + rng.Float64()*(math.Log(200_000)-math.Log(1000))))
	}
	return sizes
}

// sizedServer answers a line "n" with n bytes, on the host's address.
func sizedServer(t *testing.T) string {
	t.Helper()
	own, ok := hostAddr()
	if !ok {
		t.Skip("this host has no non-loopback IPv4 address for the device's destination")
	}
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(own, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				size, _ := strconv.Atoi(strings.TrimSpace(line))
				_, _ = c.Write(make([]byte, size))
			}()
		}
	}()
	return ln.Addr().String()
}

// TestReconnectLossLab is the matrix's reconnect cell in process: on a running tunnel (relay cover granted at level 2,
// -cover-pause-silent as built in), every datagram is dropped both ways for CUVEN_OUTAGE (10 s); from the path's
// return a new device connection starts every 100 ms, overlapping, and the figure is the return to the first
// response byte of any of them. The lab's driver start (9–12 ms for every row) is not in it. The forwarder holds
// CUVEN_WARM_RTT/2 each way and drops CUVEN_WARM_LOSS_PPM per million each way. The arms (CUVEN_WARM_ARMS, copy
// counts; 0: no copy) alternate run by run, each run a fresh tunnel. CUVEN_QUIC_PROBE_CEILING and
// CUVEN_OUTAGE_RELAY_CEILING (ms) set the probe ceilings of the final row's switches.
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=20 CUVEN_WARM_LOSS_PPM=100000 go test ./wg -run '^TestReconnectLossLab$' -count=1 -v
func TestReconnectLossLab(t *testing.T) {
	perfRequire(t)
	n := perfRuns()
	rtt := envDuration("CUVEN_WARM_RTT", 80*time.Millisecond)
	outage := envDuration("CUVEN_OUTAGE", 10*time.Second)
	loss, _ := strconv.ParseInt(os.Getenv("CUVEN_WARM_LOSS_PPM"), 10, 64)
	opts := cuventransport.HTTPS3Options{MaxCoverLevel: 2, CoverPauseSilent: true}
	if v, err := strconv.Atoi(os.Getenv("CUVEN_OUTAGE_RELAY_CEILING")); err == nil {
		opts.ProbeCeiling = time.Duration(v) * time.Millisecond
	}
	if v, err := strconv.Atoi(os.Getenv("CUVEN_QUIC_PROBE_CEILING")); err == nil {
		SetQUICProbeCeiling(time.Duration(v) * time.Millisecond)
		t.Cleanup(func() { SetQUICProbeCeiling(0) })
	}
	counts := []int64{2, 0}
	if v := strings.Split(os.Getenv("CUVEN_WARM_ARMS"), ","); len(v) == 2 {
		for k := range v {
			counts[k], _ = strconv.ParseInt(v[k], 10, 64)
		}
	}
	was, wasCopies := cuventransport.TCPTermRepeat.Load(), cuventransport.TCPTermRepeatCopies.Load()
	t.Cleanup(func() { cuventransport.TCPTermRepeat.Store(was); cuventransport.TCPTermRepeatCopies.Store(wasCopies) })
	figures := [2][]float64{}
	for i := range 2 * n {
		k := i % 2
		if i/2%2 == 1 {
			k = 1 - k
		}
		if counts[k] == 0 {
			cuventransport.TCPTermRepeat.Store(0)
		} else {
			cuventransport.TCPTermRepeat.Store(was)
			cuventransport.TCPTermRepeatCopies.Store(counts[k])
		}
		t.Run(fmt.Sprintf("run%d/copies%d", i+1, counts[k]), func(t *testing.T) {
			ms := reconnectLossRun(t, opts, rtt, outage, loss)
			t.Logf("run %d, %d copies: %.0f ms", i+1, counts[k], ms)
			figures[k] = append(figures[k], ms)
		})
	}
	for k := range 2 {
		t.Logf("RECONNECT %d copies rtt=%v loss=%d ppm: %s", counts[k], rtt, loss, outageSummary(figures[k]))
	}
	mean, half := pairedInterval(figures[1], figures[0])
	t.Logf("RECONNECT paired (second arm − first) rtt=%v loss=%d ppm: %+.1f ms ± %.1f (95 %%), n=%d", rtt, loss, mean,
		half, min(len(figures[0]), len(figures[1])))
}

func reconnectLossRun(t *testing.T, opts cuventransport.HTTPS3Options, rtt, outage time.Duration, loss int64) float64 {
	env := specStartWith(t, cuventransport.NegSetOf(cuventransport.NegTrm, cuventransport.NegSpc, cuventransport.NegDup), opts)
	env.cfg.FlowDuplication = true
	env.quic.delay.Store(int64(rtt / 2))
	echo := specEchoServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), outage+90*time.Second)
	defer cancel()
	tunnel := specOpen(t, ctx, env.cfg)
	device := tunneltest.NewDevice(t, tunnel, netip.MustParseAddr("10.0.0.2"))
	specEcho(t, ctx, device, echo)
	awaitCarrier(t, tunnel)
	env.quic.loss.Store(loss)
	attempt := func(ctx context.Context) error {
		conn, err := device.DialTCP(ctx, netip.MustParseAddrPort(echo))
		if err != nil {
			return err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		if _, err := conn.Write([]byte("warm\n")); err != nil {
			return err
		}
		_, err = bufio.NewReader(conn).ReadByte()
		return err
	}
	if err := attempt(ctx); err != nil { // the connect before the outage
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	env.quic.blocked.Store(true)
	time.Sleep(outage)
	env.quic.blocked.Store(false)
	back := time.Now()
	won := make(chan time.Time, 1)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	deadline := time.After(60 * time.Second)
	for {
		go func() {
			actx, acancel := context.WithTimeout(ctx, max(time.Second, 4*rtt))
			defer acancel()
			if attempt(actx) == nil {
				select {
				case won <- time.Now():
				default:
				}
			}
		}()
		select {
		case at := <-won:
			return float64(at.Sub(back)) / float64(time.Millisecond)
		case <-deadline:
			t.Fatal("no inner connection within 60 s of the path's return")
		case <-tick.C:
		}
	}
}
