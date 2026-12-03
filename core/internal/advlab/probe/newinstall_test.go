//go:build advlab

package probe

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestNewInstallCertificate (DESIGN19 PROBE-2): the certificate a new install makes (cuven-wg-relay -generate-cert,
// built from source), served by the relay, as the probe suite's TLS probes capture it: no localhost, and the
// parameters the installer means to produce. The installer (scripts/vps/cuven-install.sh, setup_tls) runs
// -generate-cert with -cert-ip and the server's address (-cert-dns for a host name): the first case below, which
// the check of the script's own command line ties to it. The other cases are what an operator may run by hand,
// including bare -generate-cert (an empty subject and no subjectAltName, with a warning). A bare-IP self-signed
// certificate has no real server to match; this pins the parameters and the absence of the one-rule tell.
func TestNewInstallCertificate(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "cuven-wg-relay")
	if out, err := exec.Command("go", "build", "-o", binary, "github.com/yujielab/cuven-vpn/core/cmd/cuven-wg-relay").CombinedOutput(); err != nil {
		t.Fatalf("building cuven-wg-relay: %v\n%s", err, out)
	}
	// The installer's own invocation passes the server's address.
	script, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "scripts", "vps", "cuven-install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `names=(-cert-ip "$HOST")`) ||
		!strings.Contains(string(script), `-generate-cert -tls-cert "$TLS_CERT" -tls-key "$TLS_KEY" "${names[@]}"`) {
		t.Fatal("the installer no longer passes -cert-ip with the server's address to -generate-cert")
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for _, c := range []struct {
		args []string
		cn   string
		san  string
	}{
		{[]string{"-cert-ip", "127.0.0.1"}, "ip", "ip"}, // the installer's invocation
		{[]string{"-cert-dns", "relay.example.com", "-cert-ip", "127.0.0.1"}, "dns", "dns,ip"},
		{nil, "none", ""},
	} {
		args := append([]string{"-generate-cert", "-force", "-tls-cert", certPath, "-tls-key", keyPath}, c.args...)
		if out, err := exec.Command(binary, args...).CombinedOutput(); err != nil {
			t.Fatalf("-generate-cert %v: %v\n%s", c.args, err, out)
		}
		pair, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			t.Fatal(err)
		}
		got := Run(t.Context(), serveRelay(t, pair), []Probe{{"tls.default", helloProbe(hellos[0])}})["tls.default"]
		want := Transcript{
			"leaf.cn": c.cn, "leaf.san": c.san, "leaf.days": "3653", "leaf.key": "ECDSA-P-256", "leaf.ku": "0x1",
			"leaf.eku": "1", "leaf.ca": "true/false", "leaf.serial_bits": got["leaf.serial_bits"], "leaf.self_signed": "true",
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%v: %s = %q, want %q", c.args, k, got[k], v)
			}
		}
		if got["leaf.cn"] == "localhost" {
			t.Errorf("%v: a new install's certificate names localhost", c.args)
		}
		// A random 128-bit serial has leading zero bits now and then: 64 is a floor that never flakes in practice
		// (2⁻⁶⁴) and still catches a short serial; TestGenerateCertificate catches a fixed one.
		if bits, _ := strconv.Atoi(got["leaf.serial_bits"]); bits < 64 || bits > 128 {
			t.Errorf("%v: serial of %d bits", c.args, bits)
		}
	}
}

// serveRelay runs Cuven's HTTPS relay with pair and no decoy site: the default install.
func serveRelay(t *testing.T, pair tls.Certificate) Target {
	udp, tcp := listenPair(t)
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	key := make([]byte, 32)
	rand.Read(key)
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPSRelay(ctx, udp, tcp, cfg, cfg, cuventransport.RelayConfig{
			Key: key, Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort(),
		}, cuventransport.HTTPS3Options{})
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return Target{TCP: tcp.Addr().String(), UDP: udp.LocalAddr().String(), Timeout: 2 * time.Second}
}
