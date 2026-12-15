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
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/romeclient"
	"golang.zx2c4.com/wireguard/device"
)

// idleTap is a UDP forwarder that records when each datagram crossed, per direction.
type idleTap struct {
	addr     netip.AddrPort
	mu       sync.Mutex
	up, down []time.Time
	upBytes  int
}

func startIdleTap(t *testing.T, target netip.AddrPort) *idleTap {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &idleTap{addr: front.LocalAddr().(*net.UDPAddr).AddrPort()}
	var mu sync.Mutex
	ups := map[netip.AddrPort]*net.UDPConn{}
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
						p.mu.Lock()
						p.down = append(p.down, time.Now())
						p.mu.Unlock()
						_, _ = front.WriteToUDPAddrPort(rb[:n], from)
					}
				}()
			}
			mu.Unlock()
			p.mu.Lock()
			p.up = append(p.up, time.Now())
			p.upBytes += n
			p.mu.Unlock()
			_, _ = up.Write(buf[:n])
		}
	}()
	return p
}

// window returns, for [from, to): the client's datagrams, the relay's datagrams, the client's bytes, the number of
// wake events (the client's sends grouped when less than a second apart: one radio wake-up each) and the seconds
// the radio would stay up with a tail of tail after the last packet of either direction.
func (p *idleTap) window(from, to time.Time, tail time.Duration) (up, down, wakes int, radio time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var all []time.Time
	var last time.Time
	for _, at := range p.up {
		if at.Before(from) || !at.Before(to) {
			continue
		}
		up++
		if last.IsZero() || at.Sub(last) >= time.Second {
			wakes++
		}
		last = at
		all = append(all, at)
	}
	for _, at := range p.down {
		if !at.Before(from) && at.Before(to) {
			down++
			all = append(all, at)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Before(all[j]) })
	var until time.Time
	for _, at := range all {
		end := at.Add(tail)
		if end.After(to) {
			end = to
		}
		switch {
		case at.After(until):
			radio += end.Sub(at)
		case end.After(until):
			radio += end.Sub(until)
		}
		if end.After(until) {
			until = end
		}
	}
	return up, down, wakes, radio
}

// TestIdleWakesLab counts what each client sends while the tunnel carries no inner traffic (R18 efficiency): the
// outer datagrams that leave the phone per hour, the wake events (sends at least a second apart: one radio wake-up
// each) and the modelled radio-on share with a 10 s tail. A UDP tap on loopback sits between each client and its
// server. Window CUVEN_IDLE_SECONDS (default 600) after a 20 s settle. Arms (CUVEN_IDLE_ARMS):
//
//	solomon-off       Solomon HTTPS/3, cover off (标准 without cover), today's defaults
//	solomon-balanced  Solomon HTTPS/3, cover 平衡, today's defaults
//	solomon-keepers   the same with 闲置时减少心跳 (EnableIdleKeepers; a process-wide switch, so it runs in a second
//	                  window on its own)
//	solomon-hibernate Solomon HTTPS/3, cover off, idle hibernation (EnableHibernation, R18 prototype; its own
//	                  window, which starts once the tunnel has hibernated)
//	wg                bare wireguard-go, no persistent keepalive (the WireGuard app's default)
//	wg-ka25           bare wireguard-go, persistent keepalive 25 s (the value its documentation suggests behind NAT)
//	hysteria2         the hysteria binary (CUVEN_HYSTERIA_BIN), defaults (keepAlivePeriod 10 s)
//	rome              Cuven Rome, carrier Q only (in-process relay and the product client, rometest + romeclient),
//	                  so its idle wake-ups are priced beside Solomon's and the rivals'
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestIdleWakesLab$' -count=1 -v -timeout 40m
func TestIdleWakesLab(t *testing.T) {
	perfRequire(t)
	measure := 600 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_IDLE_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	const settle = 20 * time.Second
	arms := []string{"solomon-off", "solomon-balanced", "wg", "wg-ka25", "hysteria2", "rome", "solomon-keepers", "solomon-hibernate"}
	if v := os.Getenv("CUVEN_IDLE_ARMS"); v != "" {
		arms = strings.Split(v, ",")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*(measure+settle)+4*time.Minute)
	defer cancel()
	var table strings.Builder
	fmt.Fprintf(&table, "idle window %v after %v settle, loopback\n", measure, settle)
	table.WriteString("| arm | client datagrams/h | relay datagrams/h | wake events/h | radio-on, 10 s tail |\n|---|---|---|---|---|\n")
	phase := func(names []string, keepers, hibernate bool) {
		was, wasHib := idleKeepers.Load(), hibernation.Load()
		EnableIdleKeepers(keepers)
		EnableHibernation(hibernate)
		defer EnableIdleKeepers(was)
		defer EnableHibernation(wasHib)
		settle := settle
		if hibernate {
			settle = hibernateAfter() + 15*time.Second // the window starts once the tunnel has hibernated
		}
		taps := map[string]*idleTap{}
		for _, arm := range names {
			if tap := startIdleArm(t, ctx, arm); tap != nil {
				taps[arm] = tap
			}
		}
		time.Sleep(settle)
		from := time.Now()
		time.Sleep(measure)
		to := time.Now()
		perHour := float64(time.Hour) / float64(measure)
		for _, arm := range names {
			tap := taps[arm]
			if tap == nil {
				continue
			}
			up, down, wakes, radio := tap.window(from, to, 10*time.Second)
			fmt.Fprintf(&table, "| %s | %.0f | %.0f | %.0f | %.0f %% |\n", arm, float64(up)*perHour, float64(down)*perHour,
				float64(wakes)*perHour, 100*radio.Seconds()/measure.Seconds())
		}
	}
	var first, second, third []string
	for _, arm := range arms {
		switch arm {
		case "solomon-keepers":
			second = append(second, arm)
		case "solomon-hibernate":
			third = append(third, arm)
		default:
			first = append(first, arm)
		}
	}
	if len(first) > 0 {
		phase(first, false, false)
	}
	if len(second) > 0 {
		phase(second, true, false)
	}
	if len(third) > 0 {
		phase(third, false, true)
		t.Logf("hibernation: %+v", ReadHibernationStats())
	}
	t.Log("\n" + table.String())
}

func startIdleArm(t *testing.T, ctx context.Context, arm string) *idleTap {
	switch arm {
	case "solomon-off", "solomon-balanced", "solomon-keepers", "solomon-hibernate":
		env := newTestEnv(t, true, 0)
		tap := startIdleTap(t, env.relayAddr)
		cfg := env.cfg
		cfg.Endpoint = tap.addr.String()
		if arm != "solomon-off" && arm != "solomon-hibernate" {
			cfg.Obfuscation = cover.Balanced
		}
		client, err := Open(ctx, cfg, 1280)
		if err != nil {
			t.Fatalf("%s: %v", arm, err)
		}
		t.Cleanup(func() { client.Close() })
		assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
		return tap
	case "wg", "wg-ka25":
		env := newTestEnv(t, false, 0)
		tap := startIdleTap(t, env.server.addr)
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
		conf := fmt.Sprintf("private_key=%s\npublic_key=%s\npreshared_key=%s\nendpoint=%s\nallowed_ip=0.0.0.0/0\n",
			key(env.cfg.PrivateKey), key(env.cfg.PeerPublicKey), key(env.cfg.PresharedKey), tap.addr)
		if arm == "wg-ka25" {
			conf += "persistent_keepalive_interval=25\n"
		}
		if err := dev.IpcSet(conf); err != nil {
			t.Fatal(err)
		}
		if err := dev.Up(); err != nil {
			t.Fatal(err)
		}
		// One inner packet brings the session up, as an app's first packet would.
		perfPush(tun, makeTestPacket(itestClient, itestServer, 600), ctx.Done())
		if _, err := waitForHandshake(ctx, dev); err != nil {
			t.Fatal(err)
		}
		return tap
	case "hysteria2":
		bin := os.Getenv("CUVEN_HYSTERIA_BIN")
		if bin == "" {
			t.Log("hysteria2: CUVEN_HYSTERIA_BIN not set, arm skipped")
			return nil
		}
		dir := t.TempDir()
		cert, key := hy2Certificate(t, dir)
		serverPort, forwardPort := int(freeUDPPort(t)), int(freeUDPPort(t))
		tap := startIdleTap(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(serverPort)))
		write := func(name, body string) string {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}
		serverCfg := write("server.yaml", fmt.Sprintf("listen: 127.0.0.1:%d\ntls:\n  cert: %q\n  key: %q\nauth:\n  type: password\n  password: %q\n",
			serverPort, cert, key, hy2Password))
		clientCfg := write("client.yaml", fmt.Sprintf("server: %s\nauth: %q\ntls:\n  sni: cost.test\n  insecure: true\n"+
			"udpForwarding:\n  - listen: 127.0.0.1:%d\n    remote: 127.0.0.1:9\n    timeout: 600s\n", tap.addr, hy2Password, forwardPort))
		for _, args := range [][]string{{"server", "-c", serverCfg}, {"client", "-c", clientCfg}} {
			cmd := exec.Command(bin, args...)
			cmd.Env = append(os.Environ(), "HYSTERIA_LOG_LEVEL=error")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			time.Sleep(500 * time.Millisecond)
		}
		return tap
	case "rome":
		// Cuven Rome, carrier Q only: an in-process Rome relay (rometest) and the product client (romeclient) with
		// the idle tap on the UDP path between them, so the tap counts the session's idle datagrams. Carrier T is
		// TCP and would bypass the UDP tap, so the order is carrier Q alone.
		r := rometest.Start(t, rometest.Options{})
		tap := startIdleTap(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), r.Port))
		link := r.NewUser(t, "")
		link.Port = tap.addr.Port()
		s := romeclient.New(romeclient.Config{Link: link, Order: []romeclient.CarrierKind{romeclient.CarrierQ}})
		t.Cleanup(func() { _ = s.Close() })
		if err := s.Start(ctx); err != nil {
			t.Fatalf("rome: %v", err)
		}
		return tap
	}
	t.Fatalf("unknown arm %q", arm)
	return nil
}

// TestHibernateResumeLab measures what the first packet after a hibernation pays (R18 prototype): the tunnel
// hibernates, the app writes ONE inner packet, and the time until that packet reaches the server's TUN is the resume
// delay (the redial plus the held message's delivery). Then a round trip in both directions must work. Loopback, so
// the figure is the mechanism's own time; in the field add the path's round trips (one with 0-RTT). n =
// CUVEN_PERF_RUNS (default 10); the "-rekey" case expires WireGuard's keypairs first, so the held message is a
// handshake initiation.
func TestHibernateResumeLab(t *testing.T) {
	perfRequire(t)
	n := 10
	if os.Getenv(perfRunsEnv) != "" {
		n = perfRuns()
	}
	if v := os.Getenv("CUVEN_INIT_RESEND"); v != "" {
		wasResend := initiationResend.Load()
		EnableInitiationResend(v == "1")
		t.Cleanup(func() { EnableInitiationResend(wasResend) })
	}
	if v, err := strconv.Atoi(os.Getenv("CUVEN_HIB_SETTLE_MS")); err == nil {
		hibernateSettle = time.Duration(v) * time.Millisecond
		t.Cleanup(func() { hibernateSettle = 0 })
	}
	was, wasAfter := hibernation.Load(), hibernateAfter()
	EnableHibernation(true)
	setHibernateAfter(2 * time.Second)
	t.Cleanup(func() { EnableHibernation(was); setHibernateAfter(wasAfter) })
	var table strings.Builder
	table.WriteString("| case | n | p50 ms | p95 ms | max ms |\n|---|---|---|---|---|\n")
	for _, c := range []string{"resume", "resume-rekey"} {
		var samples []time.Duration
		for run := range n {
			t.Run(fmt.Sprintf("%s/run%d", c, run+1), func(t *testing.T) {
				samples = append(samples, hibernateOnce(t, c == "resume-rekey"))
			})
		}
		if len(samples) > 0 {
			p50, p95, worst, _ := reconnectQuantiles(samples)
			fmt.Fprintf(&table, "| %s | %d | %.0f | %.0f | %.0f |\n", c, len(samples), ms(p50), ms(p95), ms(worst))
			t.Logf("%s samples (ms): %v", c, reconnectMillis(samples))
		}
	}
	t.Logf("\n%s\nhibernation: %+v", table.String(), ReadHibernationStats())
}

// hibernateOnce opens a tunnel (hibernation must be on, with a short hibernateAfter), waits for it to hibernate,
// checks that no carrier is left, writes ONE inner packet through the TUN and returns the time until the server's
// TUN has it; a round trip in both directions must work after. With rekey WireGuard's keypairs are expired first, so
// the held message is a handshake initiation.
func hibernateOnce(t *testing.T, rekey bool) time.Duration {
	t.Helper()
	env := newTestEnv(t, true, 0)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	client, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
	// Hibernation sets its flag first, then turns the keepalive off, pauses the watchdog and drops the carrier
	// (carriers_hibernate.go): wait for the whole transition, the carrier gone included, not the flag alone (under
	// -race the steps between can outlast one poll). A carrier that never goes still fails.
	for !client.mgr.hib.on.Load() || client.Carrier() != "" {
		select {
		case <-ctx.Done():
			t.Fatalf("the tunnel did not hibernate: on=%v carrier %q", client.mgr.hib.on.Load(), client.Carrier())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if rekey {
		public, _ := base64.StdEncoding.DecodeString(env.cfg.PeerPublicKey)
		var key device.NoisePublicKey
		copy(key[:], public)
		time.Sleep(3 * device.HandshakeInitationRate)
		client.device.LookupPeer(key).ExpireCurrentKeypairs()
	}
	drainEgress(env)
	reconnectSequence++
	sequence := reconnectSequence
	packet := itestNumberedPacket(itestClient, itestServer, sequence)
	start := time.Now()
	perfPush(client.tun, packet, ctx.Done()) // through the TUN, as an app's packet arrives: ONE packet
	for {
		select {
		case got := <-env.server.tun.egress:
			if len(got) >= itestNumbered && binary.BigEndian.Uint64(got[itestNumbered-8:]) == sequence {
				took := time.Since(start)
				assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 600)
				return took
			}
		case <-ctx.Done():
			var dump strings.Builder
			_ = pprof.Lookup("goroutine").WriteTo(&dump, 1)
			for _, g := range strings.Split(dump.String(), "\n\n") {
				if strings.Contains(g, "cuven-vpn/core/wg.") {
					t.Log(g)
				}
			}
			t.Logf("hib on=%v stats=%+v carrier=%q", client.mgr.hib.on.Load(), ReadHibernationStats(), client.Carrier())
			t.Fatal("the first packet after hibernation never arrived")
		}
	}
}
