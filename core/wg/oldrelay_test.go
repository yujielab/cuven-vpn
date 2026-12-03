//go:build oldrelay

package wg

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The compatibility matrix of ROADMAP16 decision 10 for 握手合并 (DESIGN15 I2b, DESIGN19 REL-1a): the new client,
// coalescing on first contact, against relays built from the commits before negotiation existed. caa0d38 is the
// matrix's base; c18e88d is where relays began reading capsules sent in the request flight (the early probe); the
// released v0.2.0 (c98f880) and v0.1.1 (e6f2f1d) come before both, so they are the relays deployed before
// request-flight capsules existed (v0.1.1 has no TCP carrier: HTTP/3 only). Each
// relay is built from its own vendored sources in a temporary worktree and run as a process, with a userspace
// WireGuard server upstream and a delay proxy in front. On each carrier the test asserts the session and the
// handshake work exactly as with the switch off, and that coalescing adds no round trip (it should save one).
//
//	cd core && go test -tags oldrelay ./wg -run '^TestOldRelayMatrix$' -count=1 -v
//
// It needs git and the repository's history; building each relay takes about a minute.
func TestOldRelayMatrix(t *testing.T) {
	saved := coalesceFirstContact
	coalesceFirstContact = true
	t.Cleanup(func() { coalesceFirstContact = saved; EnableCoalescing(false) })
	both, h3 := []Carrier{CarrierHTTPS3, CarrierTCP}, []Carrier{CarrierHTTPS3}
	for _, relay := range []struct {
		name, commit string // commit in full, so a shallow clone can fetch it
		carriers     []Carrier
	}{
		{"caa0d38", "caa0d38305872bacd2035410f0d8b43b994d6d72", both},
		{"c18e88d", "c18e88d5d06800055a6dde58c484efcc39c2a0ab", both},
		{"v0.2.0", "c98f880419b872ca3c770e6e4e9ac8bde7fec311", both},
		{"v0.1.1", "e6f2f1dfdba47e5bf88b9cfd213e4181e34c5db0", h3},
	} {
		commit := relay.name
		bin := buildOldRelay(t, relay.commit)
		for _, carrier := range relay.carriers {
			t.Run(commit+"/"+carrier.String(), func(t *testing.T) {
				const oneWay = 50 * time.Millisecond
				env, endpoint := startOldRelay(t, bin, len(relay.carriers) > 1)
				proxy := startDelayProxy(t, endpoint, oneWay)
				cfg := env.cfg
				cfg.Endpoint, cfg.Carriers = proxy.addr, []Carrier{carrier}
				openOnce := func(coalesce bool) time.Duration {
					t.Helper()
					EnableCoalescing(coalesce)
					processGrants = &grantMemory{granted: map[string]struct{}{}} // every open is a first contact
					spaceOpens()
					ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
					defer cancel()
					before := coalescedFlights.Load()
					start := time.Now()
					client, err := open(ctx, cfg, 1280, itestHealth())
					took := time.Since(start)
					if err != nil {
						t.Fatalf("coalescing %v: %v", coalesce, err)
					}
					defer client.Close()
					if got := coalescedFlights.Load() - before; (got > 0) != coalesce {
						t.Fatalf("coalescing %v: %d coalesced flights", coalesce, got)
					}
					assertPacketRoundTrip(t, ctx, client, env.server.tun, itestClient, itestServer, 1280)
					return took
				}
				var off, on []time.Duration
				for range 3 {
					off = append(off, openOnce(false))
					on = append(on, openOnce(true))
				}
				slices.Sort(off)
				slices.Sort(on)
				t.Logf("%s %v at %v RTT: switch off median %v, coalesced first contact median %v", commit, carrier,
					2*oneWay, off[1], on[1])
				if on[1] > off[1]+2*oneWay/2 {
					t.Fatalf("coalescing added time: %v against %v", on[1], off[1])
				}
			})
		}
	}
}

// buildOldRelay builds cmd/cuven-wg-relay at commit from its vendored sources in a temporary worktree, removed
// afterwards, and returns the binary's path.
func buildOldRelay(t *testing.T, commit string) string {
	t.Helper()
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Skip("needs the git repository:", err)
	}
	root := strings.TrimSpace(string(top))
	if exec.Command("git", "-C", root, "cat-file", "-e", commit+"^{commit}").Run() != nil {
		// A shallow clone: fetch the commit itself (by full sha), without making a full clone shallow.
		if out, err := exec.Command("git", "-C", root, "fetch", "--no-tags", "origin", commit).CombinedOutput(); err != nil {
			t.Fatalf("fetch %s: %v\n%s", commit, err, out)
		}
	}
	dir := filepath.Join(t.TempDir(), "relay-"+commit)
	if out, err := exec.Command("git", "-C", root, "worktree", "add", "--detach", dir, commit).CombinedOutput(); err != nil {
		t.Fatalf("worktree for %s: %v\n%s", commit, err, out)
	}
	t.Cleanup(func() { _ = exec.Command("git", "-C", root, "worktree", "remove", "--force", dir).Run() })
	bin := filepath.Join(t.TempDir(), "cuven-wg-relay-"+commit)
	build := exec.Command("go", "build", "-mod=vendor", "-o", bin, "./cmd/cuven-wg-relay")
	build.Dir = filepath.Join(dir, "core")
	build.Env = append(os.Environ(), "GOFLAGS=", "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", commit, err, out)
	}
	return bin
}

// startOldRelay runs bin as an HTTPS relay (HTTP/3, and the TCP carrier when tcp) on a free loopback port, upstream to a
// fresh userspace WireGuard server, and returns the env (the client's configuration and the server) and the relay's
// address.
func startOldRelay(t *testing.T, bin string, tcp bool) (*itestEnv, string) {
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
	cert := write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	key := write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	keys := write("keys", []byte(base64.StdEncoding.EncodeToString(env.relayKey)+"\n"))
	udp, listener := itestListenPair(t)
	addr := listener.Addr().String()
	udp.Close()
	listener.Close()
	ctx, cancel := context.WithCancel(context.Background())
	args := []string{"-listen", addr, "-upstream", env.server.addr.String(), "-https3",
		"-tls-cert", cert, "-tls-key", key, "-key-file", keys, "-max-peers-per-ip", "64"}
	if tcp {
		args = append(args, "-tcp-carrier")
	}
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
	deadline := time.Now().Add(10 * time.Second)
	for {
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("old relay did not start:\n%s", logs.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	env.cfg = Config{
		PrivateKey:    base64.StdEncoding.EncodeToString(clientKey.Bytes()),
		PeerPublicKey: base64.StdEncoding.EncodeToString(serverKey.PublicKey().Bytes()),
		PresharedKey:  base64.StdEncoding.EncodeToString(psk),
		TransportKey:  base64.StdEncoding.EncodeToString(env.relayKey),
		HTTPS3:        true,
		ServerName:    testServerName,
		RootCAs:       roots,
	}
	return env, addr
}
