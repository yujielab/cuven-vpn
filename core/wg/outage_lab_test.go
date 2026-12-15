package wg

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// TestOutageLab emulates two cells of the matrix in process, over loopback, on HTTPS/3 (Solomon reconnect track):
//
//   - reconnect: one round trip proves the tunnel, every packet is dropped both ways for CUVEN_OUTAGE (10 s), then
//     an inner packet is sent every 100 ms; the figure is the time from the path's return to the first answer the
//     client reads (the server's TUN answers each one at once), the matrix's "first byte after the path is back";
//   - blackout: the server's TUN sends the client a packet every 2 ms (a download), every packet is dropped for
//     CUVEN_BLACKOUT (3 s); the figure is the longest gap in what the client receives minus the blackout itself.
//
// The path is a userspace UDP forwarder with CUVEN_OUTAGE_RTT (80 ms) of round-trip delay. It counts what each side
// put on the wire during the outage and the spacing of the client's packets there: the tell of a probe ceiling.
//
//	cd core && CUVEN_PERF=1 CUVEN_PERF_RUNS=3 go test ./wg -run '^TestOutageLab$' -count=1 -v
//
// CUVEN_OUTAGE_CASES picks cases (reconnect,blackout). Switches under test are set in the environment as the matrix's
// row sets them (CUVEN_QUIC_PROBE_CEILING).
func TestOutageLab(t *testing.T) {
	perfRequire(t)
	n := perfRuns()
	was := testHTTPS3Options
	t.Cleanup(func() { testHTTPS3Options = was })
	if v, err := strconv.Atoi(os.Getenv("CUVEN_OUTAGE_RELAY_COVER")); err == nil {
		testHTTPS3Options.MaxCoverLevel = v
	}
	if v, err := strconv.Atoi(os.Getenv("CUVEN_OUTAGE_RELAY_CEILING")); err == nil {
		testHTTPS3Options.ProbeCeiling = time.Duration(v) * time.Millisecond
	}
	testHTTPS3Options.CoverPauseSilent = os.Getenv("CUVEN_OUTAGE_COVER_PAUSE") == "1"
	if v, err := strconv.Atoi(os.Getenv("CUVEN_QUIC_PROBE_CEILING")); err == nil {
		SetQUICProbeCeiling(time.Duration(v) * time.Millisecond)
		t.Cleanup(func() { SetQUICProbeCeiling(0) })
	}
	if os.Getenv("CUVEN_QUIC_PROBE_SPLIT") == "1" { // P7 (outage_recover.go): both sides
		SetQUICProbeSplit(true)
		testHTTPS3Options.ProbeSplit = true
		t.Cleanup(func() { SetQUICProbeSplit(false) })
	}
	rtt := envDuration("CUVEN_OUTAGE_RTT", 80*time.Millisecond)
	cases := []string{"reconnect", "blackout"}
	if v := os.Getenv("CUVEN_OUTAGE_CASES"); v != "" {
		cases = strings.Split(v, ",")
	}
	for _, c := range cases {
		var figures []float64
		for run := range n {
			t.Run(fmt.Sprintf("%s/run%d", c, run+1), func(t *testing.T) {
				var ms float64
				var wire string
				switch c {
				case "reconnect":
					ms, wire = outageReconnect(t, rtt, envDuration("CUVEN_OUTAGE", 10*time.Second))
				case "blackout":
					ms, wire = outageBlackout(t, rtt, envDuration("CUVEN_BLACKOUT", 3*time.Second))
				default:
					t.Fatalf("unknown case %q", c)
				}
				t.Logf("%s run %d: %.0f ms; during the outage %s", c, run+1, ms, wire)
				figures = append(figures, ms)
			})
		}
		t.Logf("OUTAGE %s rtt=%v client ceiling=%q relay ceiling=%v cover=%d: %s", c, rtt,
			os.Getenv("CUVEN_QUIC_PROBE_CEILING"), testHTTPS3Options.ProbeCeiling, testHTTPS3Options.MaxCoverLevel, outageSummary(figures))
	}
}

func envDuration(key string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(key)); err == nil && d > 0 {
		return d
	}
	return fallback
}

func outageSummary(s []float64) string {
	if len(s) == 0 {
		return "no figures"
	}
	s = slices.Clone(s)
	slices.Sort(s)
	var sum float64
	for _, v := range s {
		sum += v
	}
	return fmt.Sprintf("mean %.0f ms, median %.0f ms, min %.0f, max %.0f (n=%d) %v", sum/float64(len(s)), s[len(s)/2],
		s[0], s[len(s)-1], len(s), s)
}

// outageReconnect runs one reconnect run and returns the figure and the outage's wire counts.
func outageReconnect(t *testing.T, rtt, outage time.Duration) (float64, string) {
	env := newTestEnv(t, true, 0)
	path := startOutagePath(t, env.cfg.Endpoint, rtt/2)
	cfg := env.cfg
	cfg.Endpoint = path.addr
	if v, err := strconv.Atoi(os.Getenv("CUVEN_OUTAGE_OBF")); err == nil {
		cfg.Obfuscation = cover.Level(v)
	}
	ctx, cancel := context.WithTimeout(t.Context(), outage+60*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	time.Sleep(500 * time.Millisecond)
	path.black(true)
	time.Sleep(outage)
	wire := path.outageWire()
	path.black(false)
	back := time.Now()
	drainEgress(env)
	// The server answers every numbered packet at once.
	go func() {
		for {
			select {
			case got := <-env.server.tun.egress:
				if len(got) == itestNumbered {
					seq := binary.BigEndian.Uint64(got[itestNumbered-8:])
					_ = env.server.tun.inject(itestNumberedPacket(itestServer, itestClient, seq))
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for seq := uint64(1); ; seq++ {
			_ = client.WritePacket(itestNumberedPacket(itestClient, itestServer, seq))
			select {
			case <-tick.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		got, err := client.ReadPacket(ctx)
		if err != nil {
			t.Fatalf("no answer after the path's return: %v", err)
		}
		if len(got) == itestNumbered {
			return float64(time.Since(back)) / float64(time.Millisecond), wire
		}
	}
}

// outageOnOpen and outageOnBack, when set, run with outageBlackout's client once its tunnel is proven and right
// after the path returns.
var outageOnOpen, outageOnBack func(client *Tunnel)

// outageBlackout runs one blackout run in a download and returns the stall beyond the blackout.
func outageBlackout(t *testing.T, rtt, blackout time.Duration) (float64, string) {
	env := newTestEnv(t, true, 0)
	path := startOutagePath(t, env.cfg.Endpoint, rtt/2)
	cfg := env.cfg
	cfg.Endpoint = path.addr
	if v, err := strconv.Atoi(os.Getenv("CUVEN_OUTAGE_OBF")); err == nil {
		cfg.Obfuscation = cover.Level(v)
	}
	ctx, cancel := context.WithTimeout(t.Context(), blackout+60*time.Second)
	defer cancel()
	client, err := Open(ctx, cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
	if outageOnOpen != nil {
		outageOnOpen(client)
	}
	go func() {
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for seq := uint64(1); ; seq++ {
			_ = env.server.tun.inject(itestNumberedPacket(itestServer, itestClient, seq))
			select {
			case <-tick.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	var last atomic.Int64
	var worst atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			got, err := client.ReadPacket(ctx)
			if err != nil {
				return
			}
			if len(got) != itestNumbered {
				continue
			}
			now := time.Now().UnixNano()
			if prev := last.Swap(now); prev != 0 && now-prev > worst.Load() {
				worst.Store(now - prev)
			}
		}
	}()
	time.Sleep(2 * time.Second)
	worst.Store(0)
	path.black(true)
	time.Sleep(blackout)
	wire := path.outageWire()
	path.black(false)
	if outageOnBack != nil {
		outageOnBack(client) // R20: what the device does when the OS reports the network back
	}
	time.Sleep(5 * time.Second)
	cancel()
	<-done
	stall := time.Duration(worst.Load()) - blackout
	return float64(stall) / float64(time.Millisecond), wire
}

// outagePath forwards UDP between clients and target with a one-way delay each way and a switch that drops
// everything; it counts what each side sent while the switch was on and the client's send times.
type outagePath struct {
	addr  string
	delay time.Duration
	dark  atomic.Bool

	mu      sync.Mutex
	upSent  []time.Time // client packets sent into the outage
	downCnt int         // relay packets sent into the outage
	downAt  []time.Time // and when
}

func startOutagePath(t *testing.T, target string, delay time.Duration) *outagePath {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	to, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	p := &outagePath{addr: front.LocalAddr().String(), delay: delay}
	var mu sync.Mutex
	ups := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		for _, up := range ups {
			up.Close()
		}
		mu.Unlock()
	})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if p.dark.Load() {
				p.mu.Lock()
				p.upSent = append(p.upSent, time.Now())
				p.mu.Unlock()
				continue
			}
			mu.Lock()
			up, ok := ups[from.String()]
			if !ok {
				if up, err = net.DialUDP("udp", nil, to); err != nil {
					mu.Unlock()
					continue
				}
				ups[from.String()] = up
				client := from
				go func() {
					rb := make([]byte, 65536)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						if p.dark.Load() {
							p.mu.Lock()
							p.downCnt++
							p.downAt = append(p.downAt, time.Now())
							p.mu.Unlock()
							continue
						}
						b := slices.Clone(rb[:n])
						time.AfterFunc(p.delay, func() {
							if !p.dark.Load() {
								_, _ = front.WriteToUDP(b, client)
							}
						})
					}
				}()
			}
			mu.Unlock()
			b := slices.Clone(buf[:n])
			time.AfterFunc(p.delay, func() {
				if !p.dark.Load() {
					_, _ = up.Write(b)
				}
			})
		}
	}()
	return p
}

func (p *outagePath) black(on bool) {
	if on {
		p.mu.Lock()
		p.upSent, p.downCnt, p.downAt = nil, 0, nil
		p.mu.Unlock()
	}
	p.dark.Store(on)
}

// outageWire describes what was sent into the outage: the client's packet count and gaps, the relay's count.
func (p *outagePath) outageWire() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var gaps []string
	for i := 1; i < len(p.upSent); i++ {
		gaps = append(gaps, fmt.Sprint(p.upSent[i].Sub(p.upSent[i-1]).Round(10*time.Millisecond).Milliseconds()))
	}
	var down []string
	for i := 1; i < len(p.downAt); i++ {
		down = append(down, fmt.Sprint(p.downAt[i].Sub(p.downAt[i-1]).Round(10*time.Millisecond).Milliseconds()))
	}
	return fmt.Sprintf("client %d packets (gaps ms: %s), relay %d packets (gaps ms: %s)", len(p.upSent), strings.Join(gaps, " "),
		p.downCnt, strings.Join(down, " "))
}
