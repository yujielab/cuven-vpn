//go:build fieldlab && advlab

package probe

import (
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// dropProxy forwards TCP to upstream until Block() is called; after that it accepts connections but drops all
// bytes both ways and tears nothing down with a RST — the loopback stand-in for an IP blackhole (the real block
// also drops the SYN, which only makes a client's failure detection no faster than this). Normal forwarding
// before the block keeps RSTs out of the picture so recovery is timeout-driven, as under a real block.
type dropProxy struct {
	addr     netip.AddrPort
	upstream string
	blocked  atomic.Bool
}

func startDropProxy(t *testing.T, upstream string) *dropProxy {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	p := &dropProxy{addr: netip.MustParseAddrPort(l.Addr().String()), upstream: upstream}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if p.blocked.Load() {
					io.Copy(io.Discard, c) // accept, then drop: the path is dark
					return
				}
				u, err := net.Dial("tcp4", p.upstream)
				if err != nil {
					return
				}
				defer u.Close()
				done := make(chan struct{}, 2)
				cp := func(dst, src net.Conn) {
					for {
						if p.blocked.Load() {
							io.Copy(io.Discard, src)
							break
						}
						src.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
						if _, err := io.CopyN(dst, src, 1<<15); err != nil {
							if ne, ok := err.(net.Error); ok && ne.Timeout() {
								continue
							}
							break
						}
					}
					done <- struct{}{}
				}
				go cp(u, c)
				go cp(c, u)
				<-done
			}()
		}
	}()
	return p
}

func (p *dropProxy) Block() { p.blocked.Store(true) }

// TestRivalUrltestIPBlock (R18 stealth / IP-block area 2, lab only): the realistic best rival — a sing-box urltest
// group over two servers (defaults) — under a mid-transfer BLACKHOLE of server 1 (drop, not RST). Key question:
// is the group's recovery bounded by its probe interval (minutes) or driven per-connection (seconds)?
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalUrltestIPBlock$' -count=1 -v -timeout 20m
func TestRivalUrltestIPBlock(t *testing.T) {
	sb := rivalBin(t, "sing-box")
	dir := t.TempDir()
	target := bulkTarget(t, 8<<10)
	probe204 := startProbe204(t)

	s1 := freeTCPPort(t)
	s2 := freeTCPPort(t)
	socks := freeTCPPort(t)
	pw1 := ssKey(t)
	pw2 := ssKey(t)

	serverCfg := func(listen string, port int, pw string) string {
		cfg := fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[{"type":"shadowsocks","listen":%q,"listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q}],"outbounds":[{"type":"direct"}]}`, listen, port, pw)
		p := filepath.Join(dir, fmt.Sprintf("ss-server-%d.json", port))
		os.WriteFile(p, []byte(cfg), 0o644)
		return p
	}
	run := func(name, cfg string) *exec.Cmd {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		c := exec.CommandContext(ctx, sb, "run", "-c", cfg)
		logf, _ := os.Create(filepath.Join(dir, name+".log"))
		c.Stdout, c.Stderr = logf, logf
		if err := c.Start(); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
		return c
	}
	run("ss1", serverCfg("127.0.0.1", s1, pw1))
	run("ss2", serverCfg("127.0.0.2", s2, pw2))
	if !waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(s1)), 6*time.Second) ||
		!waitTCP(net.JoinHostPort("127.0.0.2", fmt.Sprint(s2)), 6*time.Second) {
		t.Fatal("a shadowsocks server never came up")
	}
	// Each outbound reaches its server through a drop proxy; blocking proxy 1 is the IP blackhole of server 1.
	proxy1 := startDropProxy(t, net.JoinHostPort("127.0.0.1", fmt.Sprint(s1)))
	proxy2 := startDropProxy(t, net.JoinHostPort("127.0.0.1", fmt.Sprint(s2)))

	clientCfg := fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
"outbounds":[
 {"type":"urltest","tag":"auto","outbounds":["ss1","ss2"],"url":"http://%s/"},
 {"type":"shadowsocks","tag":"ss1","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q},
 {"type":"shadowsocks","tag":"ss2","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q}
],
"route":{"final":"auto"}}`, socks, probe204.String(), proxy1.addr.Port(), pw1, proxy2.addr.Port(), pw2)
	clientPath := filepath.Join(dir, "ss-client.json")
	os.WriteFile(clientPath, []byte(clientCfg), 0o644)
	run("client", clientPath)
	socksAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(socks))
	if !waitTCP(socksAddr, 8*time.Second) {
		t.Fatal("the sing-box client SOCKS never came up")
	}

	time.Sleep(6 * time.Second) // let urltest probe/select
	if _, _, err := dialThroughSOCKS(socksAddr, target, 1<<10, 8*time.Second); err != nil {
		t.Fatalf("baseline SOCKS through the urltest group failed: %v", err)
	}

	blockAt := time.Now()
	proxy1.Block() // blackhole server 1's path (drop, no RST)

	cap := 120 * time.Second
	deadline := time.Now().Add(cap)
	var recovered time.Duration
	for time.Now().Before(deadline) {
		if _, n, err := dialThroughSOCKS(socksAddr, target, 1<<10, 3*time.Second); err == nil && n > 0 {
			recovered = time.Since(blockAt)
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if recovered == 0 {
		t.Logf("urltest group did NOT route new flows to the live server within %v after a blackhole of server 1 — recovery is probe-interval-bound, not per-connection", cap)
	} else {
		t.Logf("urltest group recovered (new flow via server 2) %v after the blackhole of server 1", recovered.Round(100*time.Millisecond))
	}
	t.Logf("RESULT urltest-ip-block-blackhole recovered=%v (0 = not within %v)", recovered, cap)
}

func startProbe204(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return netip.MustParseAddrPort(l.Addr().String())
}

func ssKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := crand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}
