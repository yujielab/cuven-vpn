//go:build oldrelay

package wg

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// The release interop smoke (lead, before the final IPA): the owner's servers run the v0.2.0 relay, and devices may
// keep the v0.2.0 client for a while. Both ways, on HTTPS/3, the TCP carrier and raw UDP: connect, a round trip each
// way, a network change, a reconnect. Every newer feature is asked for or offered, and must stay off without failing.
//
//	cd core && go test -tags oldrelay ./wg -run '^TestReleaseInterop' -count=1 -v
const v020Commit = "c98f880419b872ca3c770e6e4e9ac8bde7fec311"

// newFeatures is what the current client asks for: everything an old relay must refuse by not answering.
func newFeatures(cfg *Config) {
	cfg.Negotiate = cuventransport.NegSetOf(cuventransport.NegSpl, cuventransport.NegTrm, cuventransport.NegEV4,
		cuventransport.NegE4C, cuventransport.NegDup, cuventransport.NegFEC)
	cfg.TCPTermination, cfg.Mode = true, ModeStandard
	cfg.FlowDuplication, cfg.EnvelopeV4 = true, true
}

type interopRelay struct {
	env  *itestEnv
	addr string
	der  []byte
}

// startInteropRelay runs bin on a free loopback port in https (HTTP/3 and the TCP carrier) or raw UDP mode, upstream
// to a fresh userspace WireGuard server.
func startInteropRelay(t *testing.T, bin string, https bool, extra ...string) *interopRelay {
	t.Helper()
	clientKey, serverKey := newWireGuardKey(t), newWireGuardKey(t)
	psk := randomSharedKey(t)
	env := &itestEnv{server: startWireGuardServer(t, serverKey, clientKey.PublicKey(), psk), relayKey: randomSharedKey(t)}
	serverTLS, roots, der := newTLSConfig(t, testServerName)
	env.roots = roots
	dir := t.TempDir()
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverTLS.Certificates[0].PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	keys := write("keys", []byte(base64.StdEncoding.EncodeToString(env.relayKey)+"\n"))
	udp, listener := itestListenPair(t)
	addr := listener.Addr().String()
	udp.Close()
	listener.Close()
	args := []string{"-listen", addr, "-upstream", env.server.addr.String(), "-key-file", keys}
	if https {
		args = append(args, "-https3", "-tcp-carrier", "-max-peers-per-ip", "64",
			"-tls-cert", write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			"-tls-key", write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	}
	args = append(args, extra...)
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	var logs strings.Builder
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("relay output:\n%s", logs.String())
		}
	})
	time.Sleep(300 * time.Millisecond)
	if https {
		deadline := time.Now().Add(10 * time.Second)
		for {
			if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
				c.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("relay did not start:\n%s", logs.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	env.cfg = Config{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.StdEncoding.EncodeToString(env.relayKey),
		HTTPS3:        https,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	return &interopRelay{env: env, addr: addr, der: der}
}

var interopPaths = []struct {
	name    string
	https   bool
	carrier Carrier
}{{"HTTPS3", true, CarrierHTTPS3}, {"TCP", true, CarrierTCP}, {"UDP", false, CarrierUDP}}

// TestReleaseInteropOldRelay: the current client, every new feature asked for, against the v0.2.0 relay. Known
// failure (2026-12-07): with EnvelopeV4 the TCP carrier sends the r-form bearer on first contact, which a relay from
// before ENVELOPE-V4 does not know: HTTP 404 (the decoy), so TCP fails while HTTPS/3 and raw UDP pass.
func TestReleaseInteropOldRelay(t *testing.T) {
	bin := buildOldRelay(t, v020Commit)
	for _, path := range interopPaths {
		t.Run(path.name, func(t *testing.T) {
			r := startInteropRelay(t, bin, path.https)
			cfg := r.env.cfg
			cfg.Endpoint, cfg.Carriers = r.addr, []Carrier{path.carrier}
			if path.https {
				newFeatures(&cfg)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			for round := range 2 { // the second is the reconnect
				spaceOpens()
				start := time.Now()
				client, err := open(ctx, cfg, 1280, itestHealth())
				if err != nil {
					t.Fatalf("open %d: %v", round, err)
				}
				opened := time.Since(start)
				eventuallyRoundTrip(t, ctx, client, r.env.server.tun, 1280)
				if g := client.RelayGranted(); g != 0 {
					t.Fatalf("an old relay granted %v", g)
				}
				changeStart := time.Now()
				client.NetworkChanged(netpath.Hint{Available: true, Name: "en1", Network: "interop-2"})
				eventuallyRoundTrip(t, ctx, client, r.env.server.tun, 1280)
				t.Logf("%s round %d: open %v, round trip after a network change %v, carrier %s", path.name, round,
					opened.Round(time.Millisecond), time.Since(changeStart).Round(time.Millisecond), client.Carrier())
				client.Close()
			}
		})
	}
}

// interopDriver is a v0.2.0 client program: it reads its configuration as JSON on stdin, opens the tunnel, and for
// each step (open, network change, reconnect) sends one UDP packet in and expects it echoed back, printing one JSON
// line per step.
const interopDriver = `package main

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/wg"
)

type input struct {
	Cfg     wg.Config
	RootDER []byte
	Carrier string
}

func packet(n byte) []byte {
	p := make([]byte, 1200)
	p[0], p[8], p[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:16], []byte{192, 0, 2, 2})
	copy(p[16:20], []byte{198, 51, 100, 8})
	p[len(p)-1] = n
	return p
}

var lastErr error

func roundTrip(t *wg.Tunnel, n byte) (bool, time.Duration) {
	start := time.Now()
	for attempt := 0; attempt < 20; attempt++ {
		if err := t.WritePacket(packet(n)); err != nil {
			lastErr = err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		for {
			got, err := t.ReadPacket(ctx)
			if err != nil {
				lastErr = err
				break
			}
			if len(got) == 1200 && got[len(got)-1] == n && got[12] == 198 {
				cancel()
				return true, time.Since(start)
			}
		}
		cancel()
	}
	return false, time.Since(start)
}

func main() {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		fmt.Println(` + "`" + `{"step":"config","ok":false}` + "`" + `)
		return
	}
	cert, _ := x509.ParseCertificate(in.RootDER)
	pool := x509.NewCertPool()
	if cert != nil {
		pool.AddCert(cert)
	}
	in.Cfg.RootCAs = pool
	switch in.Carrier {
	case "https3":
		in.Cfg.Carriers = []wg.Carrier{wg.CarrierHTTPS3}
	case "tcp":
		in.Cfg.Carriers = []wg.Carrier{wg.CarrierTCP}
	}
	report := func(step string, ok bool, d time.Duration, t *wg.Tunnel, err error) {
		carrier := ""
		if t != nil {
			carrier = t.Carrier()
		}
		e := ""
		if err != nil {
			e = err.Error()
		}
		b, _ := json.Marshal(map[string]any{"step": step, "ok": ok, "ms": d.Milliseconds(), "carrier": carrier, "err": e})
		fmt.Println(string(b))
	}
	for round, name := range []string{"open", "reconnect"} {
		ctx, cancel := context.WithCancel(context.Background()) // the tunnel lives as long as ctx
		start := time.Now()
		t, err := wg.Open(ctx, in.Cfg, 1280)
		if err != nil {
			cancel()
			report(name, false, time.Since(start), nil, err)
			return
		}
		ok, d := roundTrip(t, byte(10*round+1))
		report(name, ok, time.Since(start)+0*d, t, lastErr)
		t.NetworkChanged(netpath.Hint{Available: true, Name: "en1"})
		ok, d = roundTrip(t, byte(10*round+2))
		report(name+"+network-change", ok, d, t, lastErr)
		t.Close()
		cancel()
		time.Sleep(200 * time.Millisecond)
	}
}
`

// buildInteropDriver builds interopDriver against the v0.2.0 client sources, in a temporary worktree.
func buildInteropDriver(t *testing.T) string {
	t.Helper()
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skip("needs the git repository:", err)
	}
	root := strings.TrimSpace(string(top))
	if exec.Command("git", "-C", root, "cat-file", "-e", v020Commit+"^{commit}").Run() != nil {
		if out, err := exec.Command("git", "-C", root, "fetch", "--no-tags", "origin", v020Commit).CombinedOutput(); err != nil {
			t.Fatalf("fetch: %v\n%s", err, out)
		}
	}
	dir := filepath.Join(t.TempDir(), "client-v020")
	if out, err := exec.Command("git", "-C", root, "worktree", "add", "--detach", dir, v020Commit).CombinedOutput(); err != nil {
		t.Fatalf("worktree: %v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("git", "-C", root, "worktree", "remove", "--force", dir).Run() })
	main := filepath.Join(dir, "core", "cmd", "interopdriver")
	if err := os.MkdirAll(main, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(main, "main.go"), []byte(interopDriver), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "interopdriver")
	build := exec.Command("go", "build", "-mod=vendor", "-o", bin, "./cmd/interopdriver")
	build.Dir = filepath.Join(dir, "core")
	build.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the v0.2.0 driver: %v\n%s", err, out)
	}
	return bin
}

// buildCurrentRelay builds this tree's relay.
func buildCurrentRelay(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "cuven-wg-relay-current")
	build := exec.Command("go", "build", "-o", bin, "../cmd/cuven-wg-relay")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the current relay: %v\n%s", err, out)
	}
	return bin
}

// TestReleaseInteropOldClient: the v0.2.0 client against the current relay with every newer relay feature offered.
func TestReleaseInteropOldClient(t *testing.T) {
	relay, driver := buildCurrentRelay(t), buildInteropDriver(t)
	features := []string{"-split-envelopes", "-tcp-termination", "-flow-duplication", "-envelope-v4", "h3,tcp",
		"-bbr3-experimental"}
	for _, path := range interopPaths {
		t.Run(path.name, func(t *testing.T) {
			var extra []string
			if path.https {
				extra = features
			}
			r := startInteropRelay(t, relay, path.https, extra...)
			go func() { // echo every packet the WireGuard server receives
				for {
					select {
					case p := <-r.env.server.tun.egress:
						down := append([]byte(nil), p...)
						copy(down[12:16], p[16:20])
						copy(down[16:20], p[12:16])
						_ = r.env.server.tun.inject(down)
					case <-t.Context().Done():
						return
					}
				}
			}()
			cfg := r.env.cfg
			old := map[string]any{"Endpoint": r.addr, "PrivateKey": cfg.PrivateKey, "PeerPublicKey": cfg.PeerPublicKey,
				"PresharedKey": cfg.PresharedKey, "TransportKey": cfg.TransportKey, "HTTPS3": cfg.HTTPS3,
				"ServerName": cfg.ServerName}
			input := map[string]any{"Cfg": old, "RootDER": r.der, "Carrier": map[Carrier]string{
				CarrierHTTPS3: "https3", CarrierTCP: "tcp", CarrierUDP: "udp"}[path.carrier]}
			stdin, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), driver)
			cmd.Stdin = strings.NewReader(string(stdin))
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			steps := 0
			scanner := bufio.NewScanner(strings.NewReader(string(out)))
			for scanner.Scan() {
				var step struct {
					Step, Carrier, Err string
					OK                 bool
					MS                 int64
				}
				if json.Unmarshal(scanner.Bytes(), &step) != nil {
					continue
				}
				steps++
				t.Logf("%s %s: ok %v, %d ms, carrier %s %s", path.name, step.Step, step.OK, step.MS, step.Carrier, step.Err)
				if !step.OK {
					t.Errorf("%s: %s failed: %s", path.name, step.Step, step.Err)
				}
			}
			if err != nil || steps != 4 {
				t.Fatalf("driver: %v, %d steps\n%s", err, steps, stderr.String())
			}
		})
	}
}
