package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// generateFiles writes a certificate and key into a new directory and
// returns their paths and the printed pin line.
func generateFiles(t *testing.T, args ...string) (string, string, string) {
	t.Helper()
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	return cert, key, generateInto(t, cert, key, args...)
}

// generateInto runs -generate-cert through the flag parser and returns its
// output, failing the test on error.
func generateInto(t *testing.T, cert, key string, args ...string) string {
	t.Helper()
	out, err := runGenerate(cert, key, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func runGenerate(cert, key string, args ...string) (string, error) {
	opts, err := parseFlags(append([]string{"-generate-cert", "-tls-cert", cert, "-tls-key", key}, args...), io.Discard)
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	err = generateCertificate(opts, &out)
	return out.String(), err
}

func readCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("certificate file is not a single PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func TestGenerateCertificate(t *testing.T) {
	before := time.Now()
	cert, key, out := generateFiles(t, "-cert-ip", "203.0.113.10", "-cert-ip", "2001:db8::10", "-cert-dns", "relay.example.com")
	certificate := readCertificate(t, cert)

	pin, ok := strings.CutSuffix(out, "\n")
	digest := sha256.Sum256(certificate.Raw)
	if !ok || pin != hex.EncodeToString(digest[:]) {
		t.Fatalf("printed %q, want the certificate's SHA-256 pin", out)
	}
	public, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		t.Fatalf("certificate key is %T, want ECDSA P-256", certificate.PublicKey)
	}
	if certificate.SerialNumber.Sign() <= 0 || certificate.SerialNumber.BitLen() > 128 {
		t.Fatalf("serial number %v is not a positive 128-bit number", certificate.SerialNumber)
	}
	// A second certificate gets another serial: they are random, not fixed.
	second, _, _ := generateFiles(t, "-cert-ip", "203.0.113.10")
	if readCertificate(t, second).SerialNumber.Cmp(certificate.SerialNumber) == 0 {
		t.Fatal("two certificates share a serial number")
	}
	// The subject CN is the first -cert-dns name (DESIGN19 PROBE-2: never "localhost").
	if certificate.Subject.CommonName != "relay.example.com" || certificate.Issuer.CommonName != "relay.example.com" {
		t.Fatalf("subject %v, issuer %v", certificate.Subject, certificate.Issuer)
	}
	if got := certificate.NotBefore; got.Before(before.Add(-time.Hour-time.Minute)) || got.After(before.Add(-time.Hour+time.Minute)) {
		t.Fatalf("NotBefore %v is not an hour ago", got)
	}
	if got, want := certificate.NotAfter, before.AddDate(10, 0, 0); got.Before(want.Add(-time.Minute)) || got.After(want.Add(time.Minute)) {
		t.Fatalf("NotAfter %v is not ten years ahead", got)
	}
	if !slices.Equal(certificate.DNSNames, []string{"relay.example.com"}) || len(certificate.IPAddresses) != 2 ||
		!certificate.IPAddresses[0].Equal(net.ParseIP("203.0.113.10")) || !certificate.IPAddresses[1].Equal(net.ParseIP("2001:db8::10")) {
		t.Fatalf("names %v %v", certificate.DNSNames, certificate.IPAddresses)
	}
	if certificate.IsCA || !slices.Equal(certificate.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
		t.Fatal("certificate is not a TLS server leaf")
	}
	if err := certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature); err != nil {
		t.Fatalf("certificate is not self-signed: %v", err)
	}
	for path, want := range map[string]os.FileMode{key: 0o600, cert: 0o644} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s has mode %04o, want %04o", filepath.Base(path), info.Mode().Perm(), want)
		}
	}
	// The relay loads the pair, and the key file passes its permission rules.
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}

	// Every run makes a new key and serial number.
	if _, _, again := generateFiles(t); again == out {
		t.Fatal("two runs printed the same pin")
	}
}

func TestGenerateCertificateWithoutNames(t *testing.T) {
	cert, _, _ := generateFiles(t)
	certificate := readCertificate(t, cert)
	if len(certificate.DNSNames) != 0 || len(certificate.IPAddresses) != 0 {
		t.Fatalf("certificate names %v %v without -cert-dns or -cert-ip", certificate.DNSNames, certificate.IPAddresses)
	}
}

func TestGenerateCertificateKeepsExistingFiles(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	first := generateInto(t, cert, key)
	keyBefore, _ := os.ReadFile(key)
	certBefore, _ := os.ReadFile(cert)

	if _, err := runGenerate(cert, key); err == nil || !strings.Contains(err.Error(), "-force") {
		t.Fatalf("replaced existing files without -force: %v", err)
	}
	keyAfter, _ := os.ReadFile(key)
	certAfter, _ := os.ReadFile(cert)
	if !bytes.Equal(keyBefore, keyAfter) || !bytes.Equal(certBefore, certAfter) {
		t.Fatal("a refused run changed the files")
	}

	// A refused run leaves no half of a new pair behind.
	otherKey := filepath.Join(dir, "other-key.pem")
	if _, err := runGenerate(cert, otherKey); err == nil {
		t.Fatal("wrote a key for an existing certificate")
	}
	if _, err := os.Lstat(otherKey); !os.IsNotExist(err) {
		t.Fatal("a refused run left a new key file")
	}

	// A symbolic link is never followed.
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := runGenerate(filepath.Join(dir, "new-cert.pem"), link); err == nil {
		t.Fatal("wrote a key through a symbolic link")
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("the link target was created")
	}

	// -force replaces both files.
	second := generateInto(t, cert, key, "-force")
	if second == first {
		t.Fatal("-force kept the old certificate")
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(key)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("replaced key file: %v %v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tmp") {
			t.Fatalf("temporary file %s left behind", entry.Name())
		}
	}
	// -force replaces a link instead of writing through it.
	generateInto(t, filepath.Join(dir, "new-cert.pem"), link, "-force")
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatal("-force wrote through a symbolic link")
	}
}

func TestGenerateCertificateRejectsInvalidFlags(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for name, args := range map[string][]string{
		"IP with zone":   {"-cert-ip", "fe80::1%eth0"},
		"IP with port":   {"-cert-ip", "203.0.113.10:443"},
		"host name IP":   {"-cert-ip", "relay.example.com"},
		"uppercase name": {"-cert-dns", "Relay.example.com"},
		"name with dot":  {"-cert-dns", "relay.example.com."},
		"IP as name":     {"-cert-dns", "203.0.113.10"},
	} {
		if _, err := runGenerate(cert, key, args...); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := runGenerate(cert, cert); err == nil {
		t.Fatal("accepted the same file for certificate and key")
	}
	if _, err := runGenerate(cert, filepath.Join(dir, ".", "cert.pem")); err == nil {
		t.Fatal("accepted the same file for certificate and key")
	}
	for _, args := range [][]string{{"-generate-cert"}, {"-generate-cert", "-tls-cert", cert}, {"-generate-cert", "-tls-key", key}} {
		opts, err := parseFlags(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if err := generateCertificate(opts, io.Discard); err == nil {
			t.Fatalf("%v: accepted", args)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("invalid runs wrote %d files", len(entries))
	}
}

func TestPrintPin(t *testing.T) {
	cert, key, generated := generateFiles(t)
	opts, err := parseFlags([]string{"-print-pin", "-tls-cert", cert}, io.Discard)
	if err != nil || opts.mode != modePrintPin {
		t.Fatalf("-print-pin not parsed: %v", err)
	}
	var out bytes.Buffer
	if err := printCertificatePin(opts.certificate, &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != generated {
		t.Fatalf("printed %q, -generate-cert printed %q", out.String(), generated)
	}

	// In a chain file the leaf comes first; other blocks before it are skipped.
	leaf, _ := os.ReadFile(cert)
	otherCert, _, _ := generateFiles(t)
	issuer, _ := os.ReadFile(otherCert)
	keyPEM, _ := os.ReadFile(key)
	chain := filepath.Join(t.TempDir(), "chain.pem")
	if err := os.WriteFile(chain, slices.Concat(keyPEM, leaf, issuer), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := printCertificatePin(chain, &out); err != nil || out.String() != generated {
		t.Fatalf("chain file: %q, %v", out.String(), err)
	}

	for name, content := range map[string][]byte{
		"empty":       nil,
		"key only":    keyPEM,
		"not PEM":     []byte("not a certificate\n"),
		"invalid DER": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	} {
		path := filepath.Join(t.TempDir(), "file.pem")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		err := printCertificatePin(path, io.Discard)
		if err == nil {
			t.Fatalf("%s: printed a pin", name)
		}
		if strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), string(keyPEM[40:60])) {
			t.Fatalf("%s: error exposes the file: %v", name, err)
		}
	}
	if err := printCertificatePin(filepath.Join(t.TempDir(), "missing.pem"), io.Discard); err == nil {
		t.Fatal("printed a pin for a missing file")
	}
}

func TestRandomSerial(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		serial, err := randomSerial()
		if err != nil {
			t.Fatal(err)
		}
		if serial.Sign() <= 0 || serial.Cmp(new(big.Int).Lsh(big.NewInt(1), 128)) >= 0 || seen[serial.String()] {
			t.Fatalf("serial %v", serial)
		}
		seen[serial.String()] = true
	}
}

// TestCertificateCommonName: the first -cert-dns name, else the first -cert-ip address, else an empty subject;
// never "localhost".
func TestCertificateCommonName(t *testing.T) {
	for _, c := range []struct {
		ips, names []string
		want       string
	}{
		{[]string{"203.0.113.10"}, []string{"relay.example.com", "b.example.com"}, "relay.example.com"},
		{[]string{"203.0.113.10", "2001:db8::10"}, nil, "203.0.113.10"},
		{nil, nil, ""},
	} {
		template, err := certificateTemplate(c.ips, c.names, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if template.Subject.CommonName != c.want || strings.Contains(template.Subject.String(), "localhost") {
			t.Errorf("%v %v: subject %q, want CN %q", c.ips, c.names, template.Subject.String(), c.want)
		}
	}
}

// TestCertificateWithoutNames: with neither -cert-ip nor -cert-dns the certificate has an empty subject and no
// names, and a TLS client that checks only the pin (as Cuven clients do) still completes a handshake with it.
func TestCertificateWithoutNames(t *testing.T) {
	certPath, keyPath, out := generateFiles(t)
	certificate := readCertificate(t, certPath)
	if certificate.Subject.String() != "" || len(certificate.DNSNames)+len(certificate.IPAddresses) != 0 {
		t.Fatalf("subject %q, names %v %v", certificate.Subject.String(), certificate.DNSNames, certificate.IPAddresses)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(out)
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go tls.Server(server, &tls.Config{Certificates: []tls.Certificate{pair}}).Handshake()
	err = tls.Client(client, &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		digest := sha256.Sum256(s.PeerCertificates[0].Raw)
		if hex.EncodeToString(digest[:]) != pin {
			return errors.New("pin mismatch")
		}
		return nil
	}}).Handshake()
	if err != nil {
		t.Fatalf("pinned handshake: %v", err)
	}
}

// TestGenerateCertificateNoNamesWarns: -generate-cert without names warns on the log; with -cert-ip it is silent.
// An IPv4-mapped -cert-ip names the IPv4 address in both the CN and the SAN.
func TestGenerateCertificateNoNamesWarns(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	generateFiles(t)
	if !strings.Contains(logged.String(), "warning: -generate-cert without -cert-ip or -cert-dns") {
		t.Fatalf("no warning: %q", logged.String())
	}
	logged.Reset()
	cert, _, _ := generateFiles(t, "-cert-ip", "::ffff:203.0.113.5")
	if logged.Len() != 0 {
		t.Fatalf("a warning with -cert-ip: %q", logged.String())
	}
	certificate := readCertificate(t, cert)
	if certificate.Subject.CommonName != "203.0.113.5" || len(certificate.IPAddresses) != 1 ||
		certificate.IPAddresses[0].String() != "203.0.113.5" {
		t.Fatalf("CN %q, SAN %v", certificate.Subject.CommonName, certificate.IPAddresses)
	}
}
