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
	"sort"
	"testing"
	"time"
)

// nftTable is the dedicated nftables table this test creates and tears down. A real IP block is a packet-level
// event, so this test blocks the in-use server at the kernel with nft rather than with an in-process proxy:
//   - blackhole: tcp dport <server> drop          (every datagram silently dropped; established + new both die)
//   - syn-drop:  tcp dport <server> flags syn drop (only new connections dropped; established survive)
//   - rst:       tcp dport <server> reject reset   (the censor answers with a RST — "connection refused")
//
// nft needs CAP_NET_ADMIN; the test skips when it cannot install a rule. This replaces the earlier in-process
// dropProxy, which had a wiring bug (proxy 2 forwarded to 127.0.0.1 while server 2 listened on 127.0.0.2, so
// server 2 was unreachable from the start and every "blackhole" run was really a two-dead-servers run).
const nftTable = "cuven_urltest"

type nftBlocker struct {
	t    *testing.T
	port int
}

// newNFTBlocker verifies nft works (else skips) and returns a blocker for one TCP dport.
func newNFTBlocker(t *testing.T, port int) *nftBlocker {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not present: cannot block at the packet level")
	}
	runNFT(t, false, "add", "table", "inet", nftTable)
	if out, err := exec.Command("nft", "list", "table", "inet", nftTable).CombinedOutput(); err != nil {
		t.Skipf("nft cannot manage tables (no CAP_NET_ADMIN?): %s", out)
	}
	runNFT(t, false, "delete", "table", "inet", nftTable)
	b := &nftBlocker{t: t, port: port}
	t.Cleanup(b.clear)
	return b
}

func runNFT(t *testing.T, fatal bool, args ...string) {
	t.Helper()
	if out, err := exec.Command("nft", args...).CombinedOutput(); err != nil && fatal {
		t.Fatalf("nft %v: %v: %s", args, err, out)
	}
}

// block installs the regime's rule on the server port. regime is "blackhole", "syn-drop" or "rst".
func (b *nftBlocker) block(regime string) {
	b.clear()
	runNFT(b.t, true, "add", "table", "inet", nftTable)
	runNFT(b.t, true, "add", "chain", "inet", nftTable, "out", "{ type filter hook output priority 0; }")
	port := fmt.Sprint(b.port)
	switch regime {
	case "blackhole":
		runNFT(b.t, true, "add", "rule", "inet", nftTable, "out", "tcp", "dport", port, "drop")
	case "syn-drop":
		runNFT(b.t, true, "add", "rule", "inet", nftTable, "out", "tcp", "dport", port, "tcp", "flags", "syn", "drop")
	case "rst":
		runNFT(b.t, true, "add", "rule", "inet", nftTable, "out", "tcp", "dport", port, "reject", "with", "tcp", "reset")
	default:
		b.t.Fatalf("unknown regime %q", regime)
	}
}

func (b *nftBlocker) clear() {
	exec.Command("nft", "flush", "table", "inet", nftTable).Run()
	exec.Command("nft", "delete", "table", "inet", nftTable).Run()
}

// startLatencyShim forwards TCP to upstream after a fixed per-connection delay. It makes server 2 measurably
// slower on the urltest probe so the group deterministically selects server 1 (the fast, direct one); the test
// then always blocks server 1, the in-use server. No drop logic — it never introduces an RST that would flatter
// recovery.
func startLatencyShim(t *testing.T, upstream string, delay time.Duration) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				time.Sleep(delay)
				u, err := net.Dial("tcp4", upstream)
				if err != nil {
					return
				}
				defer u.Close()
				done := make(chan struct{}, 2)
				cp := func(dst, src net.Conn) { io.Copy(dst, src); done <- struct{}{} }
				go cp(u, c)
				go cp(c, u)
				<-done
			}()
		}
	}()
	return netip.MustParseAddrPort(l.Addr().String())
}

// TestRivalUrltestIPBlock (R18 stealth / IP-block area 2, lab only): the realistic best rival — a sing-box urltest
// group over two servers (defaults) — under a mid-transfer IP block of the IN-USE server. Question: is the group's
// recovery bounded by its probe interval (minutes) or driven per-connection (seconds)?
//
//	cd core && FIELDLAB_BIN=~/.cache/cuven-fieldlab/bin go test -tags 'fieldlab advlab' ./internal/fieldlab/probe -run '^TestRivalUrltestIPBlock$' -count=1 -v -timeout 60m
//
// Needs CAP_NET_ADMIN (nft); skips otherwise. Each run restarts the client so the urltest history is clean and
// server 1 (fast, direct) is the fresh selection; server 2 sits behind a 40 ms latency shim so it is never the
// initial pick. The block is on server 1's TCP dport.
func TestRivalUrltestIPBlock(t *testing.T) {
	sb := rivalBin(t, "sing-box")
	target := bulkTarget(t, 8<<10)
	probe204 := startProbe204(t)

	s1 := freeTCPPort(t)
	s2 := freeTCPPort(t)
	pw1 := ssKey(t)
	pw2 := ssKey(t)
	blocker := newNFTBlocker(t, s1) // skips here if nft is unusable

	dir := t.TempDir()
	serverCfg := func(port int, pw string) string {
		cfg := fmt.Sprintf(`{"log":{"level":"warn"},"inbounds":[{"type":"shadowsocks","listen":"127.0.0.1","listen_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q}],"outbounds":[{"type":"direct"}]}`, port, pw)
		p := filepath.Join(dir, fmt.Sprintf("ss-server-%d.json", port))
		os.WriteFile(p, []byte(cfg), 0o644)
		return p
	}
	startProc := func(name, cfg string) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		c := exec.CommandContext(ctx, sb, "run", "-c", cfg)
		logf, _ := os.Create(filepath.Join(dir, name+".log"))
		c.Stdout, c.Stderr = logf, logf
		if err := c.Start(); err != nil {
			t.Fatalf("start %s: %v", name, err)
		}
	}
	startProc("ss1", serverCfg(s1, pw1))
	startProc("ss2", serverCfg(s2, pw2))
	if !waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(s1)), 6*time.Second) ||
		!waitTCP(net.JoinHostPort("127.0.0.1", fmt.Sprint(s2)), 6*time.Second) {
		t.Fatal("a shadowsocks server never came up")
	}
	// Server 2 behind a 40 ms shim so urltest (default 50 ms tolerance) keeps server 1 selected until it is blocked.
	shim2 := startLatencyShim(t, net.JoinHostPort("127.0.0.1", fmt.Sprint(s2)), 40*time.Millisecond)

	// oneRun starts a fresh client, blocks server 1 under the regime, and returns the recovery time (new flow via
	// server 2) or 0 if none within window.
	oneRun := func(regime string, window time.Duration) time.Duration {
		socks := freeTCPPort(t)
		clientCfg := fmt.Sprintf(`{"log":{"level":"warn"},
"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],
"outbounds":[
 {"type":"urltest","tag":"auto","outbounds":["ss1","ss2"],"url":"http://%s/"},
 {"type":"shadowsocks","tag":"ss1","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q},
 {"type":"shadowsocks","tag":"ss2","server":"127.0.0.1","server_port":%d,"method":"2022-blake3-aes-128-gcm","password":%q}
],
"route":{"final":"auto"}}`, socks, probe204.String(), s1, pw1, shim2.Port(), pw2)
		clientPath := filepath.Join(dir, fmt.Sprintf("ss-client-%d.json", socks))
		os.WriteFile(clientPath, []byte(clientCfg), 0o644)
		cctx, ccancel := context.WithCancel(context.Background())
		defer ccancel()
		cc := exec.CommandContext(cctx, sb, "run", "-c", clientPath)
		logf, _ := os.Create(filepath.Join(dir, fmt.Sprintf("client-%d.log", socks)))
		cc.Stdout, cc.Stderr = logf, logf
		if err := cc.Start(); err != nil {
			t.Fatalf("start client: %v", err)
		}
		socksAddr := net.JoinHostPort("127.0.0.1", fmt.Sprint(socks))
		if !waitTCP(socksAddr, 8*time.Second) {
			t.Fatal("the sing-box client SOCKS never came up")
		}
		time.Sleep(6 * time.Second) // let urltest probe/select server 1
		if _, _, err := dialThroughSOCKS(socksAddr, target, 1<<10, 8*time.Second); err != nil {
			t.Fatalf("baseline SOCKS through the urltest group failed: %v", err)
		}

		blockAt := time.Now()
		blocker.block(regime)
		defer blocker.clear()
		deadline := time.Now().Add(window)
		for time.Now().Before(deadline) {
			if _, n, err := dialThroughSOCKS(socksAddr, target, 1<<10, 3*time.Second); err == nil && n > 0 {
				return time.Since(blockAt)
			}
			time.Sleep(500 * time.Millisecond)
		}
		return 0
	}

	report := func(regime string, runs int, window time.Duration) {
		var got []time.Duration
		misses := 0
		for i := 0; i < runs; i++ {
			d := oneRun(regime, window)
			if d == 0 {
				misses++
				t.Logf("  %s run %d/%d: NO recovery within %v", regime, i+1, runs, window)
			} else {
				got = append(got, d)
				t.Logf("  %s run %d/%d: recovered in %v", regime, i+1, runs, d.Round(100*time.Millisecond))
			}
		}
		sort.Slice(got, func(a, b int) bool { return got[a] < got[b] })
		var median, lo, hi time.Duration
		if len(got) > 0 {
			median = got[len(got)/2]
			lo, hi = got[0], got[len(got)-1]
		}
		t.Logf("RESULT urltest-ipblock regime=%s n=%d recovered=%d misses=%d median=%v min=%v max=%v window=%v",
			regime, runs, len(got), misses, median.Round(100*time.Millisecond), lo.Round(100*time.Millisecond), hi.Round(100*time.Millisecond), window)
	}

	// A real IP block is a blackhole; syn-drop is the same for new flows; rst is the easy case (the server answers).
	report("blackhole", 5, 330*time.Second)
	report("syn-drop", 3, 330*time.Second)
	report("rst", 5, 20*time.Second)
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
