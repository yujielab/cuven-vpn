package wg

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"golang.zx2c4.com/wireguard/device"
)

// labPath is one emulated physical path for TestStandbyHandoverLab: a UDP front that forwards to target with a
// fixed one-way delay each way (order kept), and that drops everything in both directions, old flows and new,
// while down: a Wi-Fi network that went silent without the link going down.
type labPath struct {
	addr  netip.AddrPort
	down  atomic.Bool
	delay time.Duration
}

type labItem struct {
	at   time.Time
	data []byte
	send func([]byte)
}

func startLabPath(t *testing.T, target netip.AddrPort, oneWay time.Duration) *labPath {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &labPath{addr: front.LocalAddr().(*net.UDPAddr).AddrPort(), delay: oneWay}
	queue := make(chan labItem, 8192)
	done := make(chan struct{})
	var mu sync.Mutex
	ups := map[netip.AddrPort]*net.UDPConn{}
	t.Cleanup(func() {
		close(done)
		front.Close()
		mu.Lock()
		for _, up := range ups {
			up.Close()
		}
		mu.Unlock()
	})
	go func() { // one delay line for both directions keeps each direction's order
		for {
			select {
			case <-done:
				return
			case it := <-queue:
				if wait := time.Until(it.at); wait > 0 {
					time.Sleep(wait)
				}
				if !p.down.Load() {
					it.send(it.data)
				}
			}
		}
	}()
	push := func(data []byte, send func([]byte)) {
		if p.down.Load() {
			return
		}
		select {
		case queue <- labItem{at: time.Now().Add(oneWay), data: data, send: send}:
		default:
		}
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := front.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			mu.Lock()
			up, ok := ups[from]
			if !ok {
				if up, err = net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target)); err != nil {
					mu.Unlock()
					continue
				}
				ups[from] = up
				go func() {
					rb := make([]byte, 65536)
					for {
						n, err := up.Read(rb)
						if err != nil {
							return
						}
						push(append([]byte(nil), rb[:n]...), func(b []byte) { _, _ = front.WriteToUDPAddrPort(b, from) })
					}
				}()
			}
			mu.Unlock()
			push(append([]byte(nil), buf[:n]...), func(b []byte) { _, _ = up.Write(b) })
		}
	}()
	return p
}

// TestStandbyHandoverLab measures how long an inner flow stalls when the primary path (Wi-Fi stand-in, 20 ms RTT)
// goes silent without the link going down, while a second path (cellular stand-in, 60 ms RTT) is available, and the
// OS only moves the default route T later (CUVEN_STANDBY_T_MS, default 5000: a lab parameter, the field value is
// iOS's). An app pushes one numbered inner packet every 10 ms; the stall is the time from the blackhole to the
// first packet sent after it that reaches the WireGuard server's TUN. Arms (CUVEN_STANDBY_ARMS):
//
//   - solomon: today's defaults. The pre-dial on suspicion and the stall recovery redial on the primary path and
//     die with it; the tunnel moves when NetworkChanged reports the other interface at T.
//   - hedge: the standby-path hedge (carriers_standby.go): the swap on the confirmed stall.
//   - eager: the hedge with the eager swap (suspicion plus a finished standby handshake plus silence).
//   - wg: bare wireguard-go, no offloads; at T its endpoint path moves (the roam an iPhone's WireGuard performs
//     when NWPathMonitor reports the change).
//
// The control "falsepos" case (CUVEN_STANDBY_FALSEPOS=1) pauses the primary for 300 ms and lets it resume: the
// eager arm must not move.
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestStandbyHandoverLab$' -count=1 -v
func TestStandbyHandoverLab(t *testing.T) {
	perfRequire(t)
	n := 10
	if os.Getenv(perfRunsEnv) != "" {
		n = perfRuns()
	}
	osDelay := 5000 * time.Millisecond
	if v, err := strconv.Atoi(os.Getenv("CUVEN_STANDBY_T_MS")); err == nil && v > 0 {
		osDelay = time.Duration(v) * time.Millisecond
	}
	arms := []string{"solomon", "hedge", "eager", "wg"}
	if v := os.Getenv("CUVEN_STANDBY_ARMS"); v != "" {
		arms = strings.Split(v, ",")
	}
	samples := map[string][]time.Duration{}
	for run := range n { // interleaved
		for _, arm := range arms {
			t.Run(fmt.Sprintf("%s/run%d", arm, run+1), func(t *testing.T) {
				samples[arm] = append(samples[arm], standbyHandoverCase(t, arm, osDelay))
			})
		}
	}
	var table strings.Builder
	fmt.Fprintf(&table, "OS route move after T = %v; Wi-Fi RTT 20 ms, cellular RTT 60 ms\n", osDelay)
	table.WriteString("| arm | n | p50 ms | p95 ms | max ms | min ms |\n|---|---|---|---|---|---|\n")
	for _, arm := range arms {
		s := samples[arm]
		if len(s) == 0 {
			continue
		}
		p50, p95, worst, _ := reconnectQuantiles(s)
		least := s[0]
		for _, v := range s {
			least = min(least, v)
		}
		fmt.Fprintf(&table, "| %s | %d | %.0f | %.0f | %.0f | %.0f |\n", arm, len(s), ms(p50), ms(p95), ms(worst), ms(least))
		t.Logf("%s samples (ms): %v", arm, reconnectMillis(s))
	}
	t.Log("\n" + table.String())
}

func standbyHandoverCase(t *testing.T, arm string, osDelay time.Duration) time.Duration {
	env := newTestEnv(t, true, 0)
	cellHint := netpath.Hint{Available: true, Name: "pdp_ip0", Type: netpath.InterfaceCellular}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	var write func([]byte)
	var wifi, cell *labPath
	var osMove func()
	if arm == "wg" {
		wifi = startLabPath(t, env.server.addr, 10*time.Millisecond)
		cell = startLabPath(t, env.server.addr, 30*time.Millisecond)
		tun := newMemoryTUN(1280)
		dev := device.NewDevice(tun, &perfNoOffloadBind{}, device.NewLogger(device.LogLevelSilent, ""))
		t.Cleanup(dev.Close)
		key := func(b64 string) string {
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				t.Fatal(err)
			}
			return hex.EncodeToString(raw)
		}
		peer := key(env.cfg.PeerPublicKey)
		err := dev.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\npersistent_keepalive_interval=25\n",
			key(env.cfg.PrivateKey), peer, key(env.cfg.PresharedKey), wifi.addr))
		if err == nil {
			err = dev.Up()
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := waitForHandshake(ctx, dev); err != nil {
			t.Fatal(err)
		}
		write = func(p []byte) { perfPush(tun, p, ctx.Done()) }
		osMove = func() {
			if err := dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", peer, cell.addr)); err != nil {
				t.Errorf("roam: %v", err)
			}
		}
	} else {
		wifi = startLabPath(t, env.relayAddr, 10*time.Millisecond)
		cell = startLabPath(t, env.relayAddr, 30*time.Millisecond)
		netpath.SetLabRoute(func(hint netpath.Hint, remote netip.AddrPort) netip.AddrPort {
			if hint.Name == cellHint.Name {
				return cell.addr
			}
			return wifi.addr
		})
		t.Cleanup(func() { netpath.SetLabRoute(nil) })
		hedge, eager := arm == "hedge" || arm == "eager", arm == "eager"
		wasHedge, wasEager := standbyHedge.Load(), standbyEager.Load()
		EnableStandbyHedge(hedge)
		EnableStandbyEager(eager)
		t.Cleanup(func() { EnableStandbyHedge(wasHedge); EnableStandbyEager(wasEager) })
		cfg := env.cfg
		cfg.Endpoint = wifi.addr.String()
		client, err := Open(ctx, cfg, 1280)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		client.SetStandbyPath(cellHint)
		write = func(p []byte) { _ = client.WritePacket(p) }
		osMove = func() { client.NetworkChanged(cellHint) }
		t.Cleanup(func() {
			t.Logf("%s: reconnects %d migrations %d standby %+v carrier %s", arm, client.mgr.reconnects.Load(),
				client.mgr.migrations.Load(), ReadStandbyStats(), client.Carrier())
		})
	}

	// The app: one numbered packet every 10 ms for the whole run.
	reconnectSequence += 1 << 20
	base := reconnectSequence
	var sent atomic.Uint64
	stop := make(chan struct{})
	var apps sync.WaitGroup
	apps.Go(func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for i := uint64(0); ; i++ {
			write(itestNumberedPacket(itestClient, itestServer, base+i))
			sent.Store(i + 1)
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	})
	defer func() { close(stop); apps.Wait() }()
	// Warm: the flow runs for a second so the RTT is known.
	warm := time.After(time.Second)
warming:
	for {
		select {
		case <-env.server.tun.egress:
		case <-warm:
			break warming
		case <-ctx.Done():
			t.Fatal("warm-up")
		}
	}
	if os.Getenv("CUVEN_STANDBY_FALSEPOS") == "1" {
		// A 300 ms pause that heals: nothing may move.
		before := ReadStandbyStats()
		wifi.down.Store(true)
		time.Sleep(300 * time.Millisecond)
		wifi.down.Store(false)
		time.Sleep(2 * time.Second)
		after := ReadStandbyStats()
		t.Logf("falsepos %s: eager swaps %d, stall swaps %d, spared %d", arm, after.Eager-before.Eager, after.Swaps-before.Swaps, after.Spared-before.Spared)
		return time.Duration(after.Eager-before.Eager+after.Swaps-before.Swaps) * time.Millisecond
	}
	wifi.down.Store(true)
	start := time.Now()
	first := sent.Load() // packets numbered from here were sent after the blackhole
	move := time.AfterFunc(osDelay, osMove)
	defer move.Stop()
	for {
		select {
		case got := <-env.server.tun.egress:
			if len(got) >= itestNumbered {
				if seq := binary.BigEndian.Uint64(got[itestNumbered-8:]); seq >= base+first && seq < base+(1<<20) {
					return time.Since(start)
				}
			}
		case <-ctx.Done():
			t.Fatal("no inner packet reached the server after the blackhole")
		}
	}
}
