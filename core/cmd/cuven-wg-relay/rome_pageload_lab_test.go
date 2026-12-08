//go:build fieldlab && advlab

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/emulate"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"github.com/yujielab/cuven-vpn/core/tunnel"
	"github.com/yujielab/cuven-vpn/core/tunnel/tunneltest"
)

// Page-load emulation for Rome's per-flow latency (the rome-page task): the product path in one process. A device
// (gVisor, as the app's connect() through the TUN) opens TCP connections into core/tunnel's netstack, which opens
// romeclient flows over carrier Q to the installer-flag relay; the relay dials a loopback origin. Between client and
// relay sits pathEmu: a fixed one-way delay (RTT/2 each way) and a 20 Mbit/s bottleneck with a one-RTT queue, the
// matrix's page path without loss. Run it with
//
//	CUVEN_ROME_PAGE=1 go test -tags 'fieldlab advlab' ./cmd/cuven-wg-relay -run TestRomePageEmulation -v
//
// CUVEN_ROME_PAGE_RTTS (ms, default 80,150,300), CUVEN_ROME_PAGE_N (runs per RTT, default 3) and CUVEN_ROME_EXP
// (core/rome/exp switches, set in this process for client and relay alike) pick the cell.
// CUVEN_ROME_PAGE_LOSS (per-mille random loss per direction, "ge" for the matrix's bursty cell, or "a1400" for its 1400 B access link) adds loss, and
// CUVEN_ROME_RELAY_ARGS adds relay flags.

// pathEmu relays UDP between one client and the relay through two advlab emulate.Links (the matrix's own path
// model: delay, rate, BDP queue, loss or Gilbert-Elliott), one per direction.
type pathEmu struct {
	conn   *net.UDPConn
	mtu    int // downstream IP packets above it are dropped (the access-1400 cell); 0: none
	mu     sync.Mutex
	client *net.UDPAddr
}

func startPathEmu(t *testing.T, relay string, cfg emulate.Config, seed uint64, mtu int) *pathEmu {
	t.Helper()
	ra, err := net.ResolveUDPAddr("udp4", relay)
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.DialUDP("udp4", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); up.Close() })
	_ = c.SetReadBuffer(8 << 20)
	_ = up.SetReadBuffer(8 << 20)
	e := &pathEmu{conn: c, mtu: mtu}
	go e.pump(c, emulate.NewLink(cfg, seed), func(b []byte) { _, _ = up.Write(b) }, true)
	go e.pump(up, emulate.NewLink(cfg, seed+1), func(b []byte) {
		e.mu.Lock()
		to := e.client
		e.mu.Unlock()
		if to != nil {
			_, _ = c.WriteToUDP(b, to)
		}
	}, false)
	return e
}

func (e *pathEmu) addr() netip.AddrPort { return e.conn.LocalAddr().(*net.UDPAddr).AddrPort() }

func (e *pathEmu) pump(src *net.UDPConn, link *emulate.Link, send func([]byte), fromClient bool) {
	type pkt struct {
		b  []byte
		at time.Time
	}
	ch := make(chan pkt, 1<<16)
	go func() {
		for p := range ch {
			if d := time.Until(p.at); d > 0 {
				time.Sleep(d)
			}
			send(p.b)
		}
	}()
	defer close(ch)
	buf := make([]byte, 65536)
	for {
		n, from, err := src.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if fromClient {
			e.mu.Lock()
			e.client = from
			e.mu.Unlock()
		}
		if !fromClient && e.mtu > 0 && n+28 > e.mtu {
			continue
		}
		quic, long := emulate.QUICClassifier(buf[:n])
		at, why := link.Process(time.Now(), emulate.Packet{Size: n + 28, QUIC: quic, QUICLong: long})
		if why != emulate.Delivered {
			continue
		}
		select {
		case ch <- pkt{b: slices.Clone(buf[:n]), at: at}:
		default:
		}
	}
}

// pageOrigin serves "GET n\n" with n bytes, as fieldlab/speed's origin does.
func pageOrigin(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	filler := make([]byte, 64<<10)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(line), "GET "))
				if err != nil {
					return
				}
				for n > 0 {
					k := min(n, len(filler))
					if _, err := c.Write(filler[:k]); err != nil {
						return
					}
					n -= k
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// pageSizes are fieldlab/speed.PageSizes: hosts objects, log-uniform in 1–200 KB.
func pageSizes(seed uint64, hosts int) []int {
	rng := rand.New(rand.NewPCG(seed, 0x70616765))
	sizes := make([]int, hosts)
	for i := range sizes {
		sizes[i] = int(math.Exp(math.Log(1000) + rng.Float64()*(math.Log(200_000)-math.Log(1000))))
	}
	return sizes
}

// fakeOrigin is the address the device dials; the tunnel's opens are steered to the loopback origin.
var fakeOrigin = netip.MustParseAddr("198.51.100.7")

type romeBench struct {
	device *tunneltest.Device
	sess   *romeclient.Session
}

func startRomeBench(t *testing.T, cfg emulate.Config, seed uint64, mtu int) *romeBench {
	t.Helper()
	r := startDualRelay(t, true)
	exp.Set(os.Getenv("CUVEN_ROME_EXP")) // the relay's flags set it from -rome-exp ("" unless CUVEN_ROME_RELAY_ARGS names it)
	emu := startPathEmu(t, r.addr, cfg, seed, mtu)
	link := r.link
	link.Port = emu.addr().Port()
	s := romeclient.New(romeclient.Config{Link: link, Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
	t.Cleanup(func() { s.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	origin := pageOrigin(t)
	relay := s.Relay()
	open := relay.OpenTCP
	relay.OpenTCP = func(ctx context.Context, address string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || ap.Addr() != fakeOrigin {
			return nil, errors.New("unexpected destination " + address)
		}
		return open(ctx, origin.String())
	}
	pipe, err := tunnel.OpenRelay(t.Context(), relay, tunnel.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipe.Close() })
	return &romeBench{device: tunneltest.NewDevice(t, pipe, netip.MustParseAddr("198.18.0.1")), sess: s}
}

// fetch opens a new connection, sends "GET size", and returns the time to the first byte and to the last.
func (b *romeBench) fetch(ctx context.Context, host, size int) (first, all time.Duration, err error) {
	start := time.Now()
	c, err := b.device.DialTCP(ctx, netip.AddrPortFrom(fakeOrigin, uint16(10000+host)))
	if err != nil {
		return 0, 0, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if _, err := fmt.Fprintf(c, "GET %d\n", size); err != nil {
		return 0, 0, err
	}
	buf := make([]byte, 32<<10)
	got := 0
	for got < size {
		n, err := c.Read(buf)
		if n > 0 && got == 0 {
			first = time.Since(start)
		}
		got += n
		if err != nil {
			if err == io.EOF && got == size {
				break
			}
			return 0, 0, fmt.Errorf("host %d: %d of %d bytes: %w", host, got, size, err)
		}
	}
	return first, time.Since(start), nil
}

func (b *romeBench) page(ctx context.Context, seed uint64, hosts int) (time.Duration, error) {
	sizes := pageSizes(seed, hosts)
	start := time.Now()
	if _, _, err := b.fetch(ctx, 0, sizes[0]); err != nil {
		return 0, err
	}
	errs := make(chan error, hosts)
	burst := time.Now()
	for i := 1; i < hosts; i++ {
		go func() {
			first, all, err := b.fetch(ctx, i, sizes[i])
			if os.Getenv("CUVEN_ROME_PAGE_TRACE") != "" && err == nil {
				fmt.Printf("TRACE host %2d size %6d first %4dms done %4dms (at %4dms)\n", i, sizes[i],
					first.Milliseconds(), all.Milliseconds(), time.Since(burst).Milliseconds())
			}
			errs <- err
		}()
	}
	var first error
	for range hosts - 1 {
		if err := <-errs; err != nil && first == nil {
			first = err
		}
	}
	return time.Since(start), first
}

func envInts(name string, def []int) []int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	var out []int
	for _, f := range strings.Split(v, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}

func median(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[len(s)/2]
}

// TestRomePageEmulation measures, per RTT and per run on a fresh session: the time from the device's SYN to the
// first response byte of a new flow on the established session (median of 10 sequential 1 KB fetches; the minimum is
// one RTT, as the origin is local to the relay), and a 50-host page load after one warm-up page.
func TestRomePageEmulation(t *testing.T) {
	if os.Getenv("CUVEN_ROME_PAGE") == "" {
		t.Skip("set CUVEN_ROME_PAGE=1 to run the page-load emulation")
	}
	exp.Set(os.Getenv("CUVEN_ROME_EXP"))
	t.Cleanup(func() { exp.Set("") })
	n := envInts("CUVEN_ROME_PAGE_N", []int{3})[0]
	// CUVEN_ROME_PAGE_LOSS: see the file comment.
	losses := strings.Split(os.Getenv("CUVEN_ROME_PAGE_LOSS"), ",")
	for _, ms := range envInts("CUVEN_ROME_PAGE_RTTS", []int{80, 150, 300}) {
		for _, loss := range losses {
			rtt := time.Duration(ms) * time.Millisecond
			cfg := emulate.Config{Delay: rtt / 2, RateBps: 20e6}
			name := fmt.Sprintf("rtt%d", ms)
			mtu := 0
			if loss == "a1400" {
				mtu = 1400
				name += "-access1400"
			} else if loss == "ge" {
				cfg.GE = &emulate.GilbertElliott{PGoodToBad: 0.01, PBadToGood: 0.25, LossBad: 0.5}
				name += "-ge"
			} else if pm, _ := strconv.Atoi(loss); pm > 0 {
				cfg.Loss = float64(pm) / 1000
				name += fmt.Sprintf("-loss%.1f%%", cfg.Loss*100)
			}
			t.Run(name, func(t *testing.T) {
				var ttfbs, pages []time.Duration
				for run := range n {
					t.Run(strconv.Itoa(run), func(t *testing.T) {
						b := startRomeBench(t, cfg, uint64(run)*7+1, mtu)
						ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
						defer cancel()
						var firsts []time.Duration
						for i := range 10 {
							first, _, err := b.fetch(ctx, i, 1000)
							if err != nil {
								t.Fatal(err)
							}
							firsts = append(firsts, first)
						}
						if _, err := b.page(ctx, 1, 50); err != nil {
							t.Fatalf("warm-up page: %v", err)
						}
						p, err := b.page(ctx, 1, 50)
						if err != nil {
							t.Fatal(err)
						}
						ttfbs = append(ttfbs, median(firsts))
						pages = append(pages, p)
						t.Logf("run %d: new-flow first byte %v (%.2f RTT), page %v", run, median(firsts),
							float64(median(firsts))/float64(rtt), p)
					})
				}
				if len(pages) > 0 {
					t.Logf("RESULT %s exp=%q n=%d first-byte p50 %v (%.2f RTT) page p50 %v all %v",
						name, exp.String(), len(pages), median(ttfbs), float64(median(ttfbs))/float64(rtt), median(pages), pages)
				}
			})
		}
	}
}
