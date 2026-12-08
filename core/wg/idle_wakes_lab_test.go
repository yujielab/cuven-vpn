package wg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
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
//	wg                bare wireguard-go, no persistent keepalive (the WireGuard app's default)
//	wg-ka25           bare wireguard-go, persistent keepalive 25 s (the value its documentation suggests behind NAT)
//	hysteria2         the hysteria binary (CUVEN_HYSTERIA_BIN), defaults (keepAlivePeriod 10 s)
//
//	cd core && CUVEN_PERF=1 go test ./wg -run '^TestIdleWakesLab$' -count=1 -v -timeout 40m
func TestIdleWakesLab(t *testing.T) {
	perfRequire(t)
	measure := 600 * time.Second
	if v, err := strconv.Atoi(os.Getenv("CUVEN_IDLE_SECONDS")); err == nil && v > 0 {
		measure = time.Duration(v) * time.Second
	}
	const settle = 20 * time.Second
	arms := []string{"solomon-off", "solomon-balanced", "wg", "wg-ka25", "hysteria2", "solomon-keepers"}
	if v := os.Getenv("CUVEN_IDLE_ARMS"); v != "" {
		arms = strings.Split(v, ",")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*(measure+settle)+2*time.Minute)
	defer cancel()
	var table strings.Builder
	fmt.Fprintf(&table, "idle window %v after %v settle, loopback\n", measure, settle)
	table.WriteString("| arm | client datagrams/h | relay datagrams/h | wake events/h | radio-on, 10 s tail |\n|---|---|---|---|---|\n")
	phase := func(names []string, keepers bool) {
		was := idleKeepers.Load()
		EnableIdleKeepers(keepers)
		defer EnableIdleKeepers(was)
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
	var first, second []string
	for _, arm := range arms {
		if arm == "solomon-keepers" {
			second = append(second, arm)
		} else {
			first = append(first, arm)
		}
	}
	if len(first) > 0 {
		phase(first, false)
	}
	if len(second) > 0 {
		phase(second, true)
	}
	t.Log("\n" + table.String())
}

func startIdleArm(t *testing.T, ctx context.Context, arm string) *idleTap {
	switch arm {
	case "solomon-off", "solomon-balanced", "solomon-keepers":
		env := newTestEnv(t, true, 0)
		tap := startIdleTap(t, env.relayAddr)
		cfg := env.cfg
		cfg.Endpoint = tap.addr.String()
		if arm != "solomon-off" {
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
	}
	t.Fatalf("unknown arm %q", arm)
	return nil
}
