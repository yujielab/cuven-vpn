package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// hopTestKeys writes one P-256 key and its certificate as three layouts TLS accepts: a PKCS#8 key file, an
// "EC PARAMETERS" block followed by the SEC1 key (openssl ecparam -genkey), and one file with the certificate first
// and the key after it. It returns the certificate file, the three key files and the key's PKCS#8 DER.
func hopTestKeys(t *testing.T) (cert string, keys []string, der []byte) {
	t.Helper()
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"relay.test"}}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if der, err = x509.MarshalPKCS8PrivateKey(key); err != nil {
		t.Fatal(err)
	}
	sec1, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	oid := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07} // P-256's OID, public.
	write := func(name string, data ...[]byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, bytes.Join(data, nil), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cert = write("cert.pem", certPEM)
	keys = []string{
		write("pkcs8.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		write("ecparam.pem", pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: oid}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})),
		write("combined.pem", certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})),
	}
	return cert, keys, der
}

func parseHop(t *testing.T, https bool, args ...string) (cuventransport.Negotiation, error) {
	t.Helper()
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.String("tls-cert", "", "")
	fs.String("tls-key", "", "")
	fs.String("acme-domain", "", "")
	fs.String("listen", ":51821", "")
	fs.String("upstream", "127.0.0.1:51820", "")
	fs.Bool("bbr", false, "")
	set := registerExtensionFlags(fs)
	if err := fs.Parse(args); err != nil {
		return cuventransport.Negotiation{}, err
	}
	return set.apply(https)
}

// TestHopSecretIsTheTLSKey: whatever the key file's layout (PKCS#8, EC PARAMETERS first, certificate first), the
// hop secret derives from the private key TLS loads, never from the curve's public OID or the certificate.
func TestHopSecretIsTheTLSKey(t *testing.T) {
	cert, keys, der := hopTestKeys(t)
	now := time.Now()
	for _, key := range keys {
		n, err := parseHop(t, true, "-tls-cert", cert, "-tls-key", key, "-hop-ports", "20000-20999")
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(key), err)
		}
		e := n.Extras(cuventransport.NegSetOf(cuventransport.NegHop))
		// Compared for the day the extras name, so the test holds across UTC midnight.
		want := netpath.HopSecret(der, time.Unix(int64(e.HopEpoch)*86400, 0))
		if !bytes.Equal(e.HopSecret[:], want) {
			t.Fatalf("%s: hop secret not from the TLS private key", filepath.Base(key))
		}
	}
	public := netpath.HopSecret([]byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}, now)
	if bytes.Equal(netpath.HopSecret(der, now), public) {
		t.Fatal("hop secret equals the public OID's")
	}
}

// TestHopExtension: off by default; with a prefix or a port range (and -https3, -tls-cert, -tls-key) the relay
// offers hop and grants it with today's secret, the day, the /64 and the range, and nothing to a session not
// granted hop.
func TestHopExtension(t *testing.T) {
	cert, keys, der := hopTestKeys(t)
	key := keys[0]
	n, err := parseHop(t, true, "-tls-cert", cert, "-tls-key", key)
	if err != nil || n.Offer.Has(cuventransport.NegHop) {
		t.Fatalf("off by default: %v, %v", n.Offer, err)
	}
	n, err = parseHop(t, true, "-tls-cert", cert, "-tls-key", key, "-hop-prefix", "2a01:4f8:1:2::/64", "-hop-ports", "20000-20999")
	if err != nil || !n.Offer.Has(cuventransport.NegHop) || n.Extras == nil {
		t.Fatalf("on: %v, %v", n.Offer, err)
	}
	e := n.Extras(cuventransport.NegSetOf(cuventransport.NegHop))
	day := time.Unix(int64(e.HopEpoch)*86400, 0)
	if !bytes.Equal(e.HopSecret[:], netpath.HopSecret(der, day)) || time.Since(day) < 0 || time.Since(day) > 48*time.Hour ||
		e.V6Prefix != netip.MustParsePrefix("2a01:4f8:1:2::/64") || e.HopPorts != (cuventransport.PortRange{First: 20000, Last: 20999}) {
		t.Fatalf("extras %+v", e)
	}
	if h := e.Header(); !strings.Contains(h, "hs=") || !strings.Contains(h, "v6p=") || !strings.Contains(h, "hr=") {
		t.Fatalf("header %q", h)
	}
	if e := n.Extras(0); e.HopSecret != ([cuventransport.HopSecretSize]byte{}) || e.V6Prefix.IsValid() {
		t.Fatalf("not granted: %+v", e)
	}
	tls := []string{"-tls-cert", cert, "-tls-key", key}
	bad := map[string][]string{
		"no -tls-key":      {"-tls-cert", cert, "-hop-ports", "20000-20999"},
		"no -tls-cert":     {"-tls-key", key, "-hop-ports", "20000-20999"},
		"acme":             {"-acme-domain", "relay.example.com", "-hop-ports", "20000-20999"},
		"v4 prefix":        append(tls, "-hop-prefix", "192.0.2.0/24"),
		"/48":              append(tls, "-hop-prefix", "2a01:4f8::/48"),
		"unmasked":         append(tls, "-hop-prefix", "2a01:4f8:1:2::1/64"),
		"link-local":       append(tls, "-hop-prefix", "fe80::/64"),
		"multicast":        append(tls, "-hop-prefix", "ff02::/64"),
		"unspecified":      append(tls, "-hop-prefix", "::/64"),
		"loopback":         append(tls, "-hop-prefix", "::1/64"),
		"ula":              append(tls, "-hop-prefix", "fd00:1:2:3::/64"),
		"documentation":    append(tls, "-hop-prefix", "2001:db8:1:2::/64"),
		"nat64":            append(tls, "-hop-prefix", "64:ff9b::/64"),
		"discard":          append(tls, "-hop-prefix", "100::/64"),
		"6to4":             append(tls, "-hop-prefix", "2002:c000:204::/64"),
		"documentation 2":  append(tls, "-hop-prefix", "3fff:1:2:3::/64"),
		"local nat64":      append(tls, "-hop-prefix", "64:ff9b:1:2::/64"),
		"teredo":           append(tls, "-hop-prefix", "2001:0:1:2::/64"),
		"benchmarking":     append(tls, "-hop-prefix", "2001:2:0:1::/64"),
		"srv6":             append(tls, "-hop-prefix", "5f00:1:2:3::/64"),
		"reversed ports":   append(tls, "-hop-ports", "21000-20000"),
		"privileged":       append(tls, "-hop-ports", "80-90"),
		"not a range":      append(tls, "-hop-ports", "20000"),
		"wireguard port":   append(tls, "-hop-ports", "50000-60000"),
		"listen port":      append(tls, "-hop-ports", "51821-51830"),
		"own upstream":     append(tls, "-upstream", "127.0.0.1:40000", "-hop-ports", "39000-41000"),
		"unloadable files": {"-tls-cert", key, "-tls-key", cert, "-hop-ports", "20000-20999"},
	}
	for name, args := range bad {
		if _, err := parseHop(t, true, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := parseHop(t, true, "-acme-domain", "relay.example.com", "-tls-cert", cert, "-tls-key", key,
		"-hop-ports", "20000-20999"); err == nil || !strings.Contains(err.Error(), "-acme-domain") {
		t.Fatalf("hop with -acme-domain: %v", err)
	}
	if _, err := parseHop(t, false, append(tls, "-hop-ports", "20000-20999")...); err == nil {
		t.Fatal("hop without -https3 accepted")
	}
}

// TestHopSecretChangesDaily: the advertised secret and epoch follow the UTC day.
func TestHopSecretChangesDaily(t *testing.T) {
	_, _, der := hopTestKeys(t)
	c := &hopConfig{key: der}
	day1 := time.Date(2026, 12, 3, 23, 59, 0, 0, time.UTC)
	var a, b cuventransport.RelayExtras
	c.extras(&a, day1)
	c.extras(&b, day1.Add(2*time.Minute))
	if a.HopSecret == b.HopSecret || b.HopEpoch != a.HopEpoch+1 {
		t.Fatalf("day change: epochs %d %d, same secret %v", a.HopEpoch, b.HopEpoch, a.HopSecret == b.HopSecret)
	}
}
