//go:build oldrelay

package wg

import (
	"context"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// wanProxy is a UDP path between the client and a relay with the field's impairments: a datagram size cap in both
// directions (a path MTU that drops instead of fragmenting), the first client datagram dropped (a lost first
// Initial), seeded random loss and a one-way delay.
type wanProxy struct {
	addr string
	// dropped counts datagrams dropped for size, per direction.
	bigUp, bigDown atomic.Int64
	// maxUp is the largest client datagram seen.
	maxUp atomic.Int64
}

type wanImpairment struct {
	maxSize   int // 0: no cap
	dropFirst bool
	loss      float64
	oneWay    time.Duration
}

func startWANProxy(t *testing.T, target string, imp wanImpairment) *wanProxy {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	targetUDP, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	p := &wanProxy{addr: front.LocalAddr().String()}
	rng := rand.New(rand.NewPCG(1, 2))
	var rngMu sync.Mutex
	lose := func() bool {
		rngMu.Lock()
		defer rngMu.Unlock()
		return imp.loss > 0 && rng.Float64() < imp.loss
	}
	var wg sync.WaitGroup
	closed := make(chan struct{})
	t.Cleanup(func() { close(closed); front.Close(); wg.Wait() })
	var mu sync.Mutex
	upstreams := map[string]*net.UDPConn{}
	var first atomic.Bool
	wg.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			pkt := slices.Clone(buf[:n])
			for m := p.maxUp.Load(); int64(n) > m && !p.maxUp.CompareAndSwap(m, int64(n)); m = p.maxUp.Load() {
			}
			if imp.dropFirst && first.CompareAndSwap(false, true) {
				continue
			}
			if imp.maxSize > 0 && n > imp.maxSize {
				p.bigUp.Add(1)
				continue
			}
			if lose() {
				continue
			}
			mu.Lock()
			up, ok := upstreams[from.String()]
			if !ok {
				up, err = net.DialUDP("udp", nil, targetUDP)
				if err != nil {
					mu.Unlock()
					continue
				}
				upstreams[from.String()] = up
				client := from
				wg.Go(func() {
					rb := make([]byte, 65536)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						back := slices.Clone(rb[:n])
						if imp.maxSize > 0 && n > imp.maxSize {
							p.bigDown.Add(1)
							continue
						}
						if lose() {
							continue
						}
						time.AfterFunc(imp.oneWay, func() { _, _ = front.WriteToUDP(back, client) })
					}
				})
				go func() { <-closed; up.Close() }()
			}
			mu.Unlock()
			time.AfterFunc(imp.oneWay, func() { _, _ = up.Write(pkt) })
		}
	})
	return p
}

// TestFieldWANConnect: the HTTPS/3-only client (the app's configuration: defaults, no experiments) against the v0.2.0
// and the v0.2.1-beta.1 relays through the field's impairments. It reports connect and the first round trip, its
// time, the client's error, and how many datagrams the size cap dropped each way.
//
//	cd core && go test -tags oldrelay ./wg -run '^TestFieldWANConnect' -count=1 -v
func TestFieldWANConnect(t *testing.T) {
	relays := []struct{ name, commit string }{
		{"v0.2.0", v020Commit},
		{"v0.2.1-beta.1", "fb56bfed0c132d206586d5b24691e17300a7e9aa"},
		{"current", ""},
	}
	cases := []struct {
		name string
		imp  wanImpairment
	}{
		{"clean-80ms", wanImpairment{oneWay: 40 * time.Millisecond}},
		{"mtu1500", wanImpairment{maxSize: 1472, oneWay: 40 * time.Millisecond}},
		{"mtu1400", wanImpairment{maxSize: 1372, oneWay: 40 * time.Millisecond}},
		{"mtu1280-v4(>1252)", wanImpairment{maxSize: 1252, oneWay: 40 * time.Millisecond}},
		{"mtu1280-v6(>1232)", wanImpairment{maxSize: 1232, oneWay: 40 * time.Millisecond}},
		{"first-initial-lost", wanImpairment{dropFirst: true, oneWay: 40 * time.Millisecond}},
		{"loss1%", wanImpairment{loss: 0.01, oneWay: 40 * time.Millisecond}},
	}
	for _, relay := range relays {
		var bin string
		if relay.commit == "" {
			bin = buildCurrentRelay(t)
		} else {
			bin = buildOldRelay(t, relay.commit)
		}
		for _, c := range cases {
			t.Run(relay.name+"/"+c.name, func(t *testing.T) {
				r := startInteropRelay(t, bin, true)
				proxy := startWANProxy(t, r.addr, c.imp)
				cfg := r.env.cfg
				cfg.Endpoint, cfg.Carriers = proxy.addr, []Carrier{CarrierHTTPS3}
				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
				defer cancel()
				spaceOpens()
				start := time.Now()
				client, err := open(ctx, cfg, 1280, itestHealth())
				if err != nil {
					t.Errorf("%s %s: connect FAILED after %v: %v (size-capped up %d, down %d)", relay.name, c.name,
						time.Since(start).Round(time.Millisecond), err, proxy.bigUp.Load(), proxy.bigDown.Load())
					return
				}
				defer client.Close()
				eventuallyRoundTrip(t, ctx, client, r.env.server.tun, 1200)
				t.Logf("%s %s: connect + round trip %v (size-capped up %d, down %d; largest client datagram %d B)", relay.name, c.name,
					time.Since(start).Round(time.Millisecond), proxy.bigUp.Load(), proxy.bigDown.Load(), proxy.maxUp.Load())
			})
		}
	}
}
