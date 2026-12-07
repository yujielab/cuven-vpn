package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudflareDNS(t *testing.T) {
	const token = "secret-token-value"
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"success":false}`)
			return
		}
		calls = append(calls, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.com":
			io.WriteString(w, `{"success":true,"result":[{"id":"z1"}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			io.WriteString(w, `{"success":true,"result":[]}`) // not a zone of this token
		case r.Method == http.MethodPost && r.URL.Path == "/zones/z1/dns_records":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["type"] != "TXT" || body["name"] != "_acme-challenge.example.com" || body["content"] != "v" {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"success":false}`)
				return
			}
			io.WriteString(w, `{"success":true,"result":{"id":"r1"}}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/zones/z1/dns_records/r1":
			io.WriteString(w, `{"success":true,"result":{}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, `{"success":false}`)
		}
	}))
	defer server.Close()
	c := newCloudflareDNS(token)
	c.api = server.URL
	id, err := c.present(t.Context(), "example.com", "_acme-challenge.example.com", "v")
	if err != nil || id != "z1/r1" {
		t.Fatalf("present: %q %v", id, err)
	}
	if err := c.cleanUp(t.Context(), "example.com", id); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 { // zone, add, delete (the delete carries the zone id)
		t.Fatalf("calls %v", calls)
	}
	// A wildcard domain below the zone apex: the lookup walks up to example.com.
	calls = nil
	if id, err := c.present(t.Context(), "vpn.example.com", "_acme-challenge.example.com", "v"); err != nil || id != "z1/r1" {
		t.Fatalf("present below the apex: %q %v", id, err)
	}
	if len(calls) != 3 || calls[0] != "GET /zones" || calls[1] != "GET /zones" {
		t.Fatalf("calls %v", calls)
	}
	if _, err := c.present(t.Context(), "example.org", "_acme-challenge.example.org", "v"); err == nil {
		t.Fatal("a domain in no zone of the token")
	}
	bad := newCloudflareDNS("wrong-" + token)
	bad.api = server.URL
	if _, err := bad.present(t.Context(), "example.com", "_acme-challenge.example.com", "v"); err == nil ||
		strings.Contains(err.Error(), token) {
		t.Fatalf("a refused token: %v", err)
	}
}

func TestWildcardCoversAndRenewal(t *testing.T) {
	w := &wildcardCertificates{domain: "example.com"}
	for name, want := range map[string]bool{"example.com": true, "k3v9q2.example.com": true, "K3V9Q2.Example.com.": true,
		"a.b.example.com": false, "example.org": false, "badexample.com": false, ".example.com": false} {
		if w.covers(name) != want {
			t.Fatalf("covers(%q) = %v", name, !want)
		}
	}
	now := time.Now()
	if !needsRenewal(nil, now) || needsRenewal(&tls.Certificate{Leaf: &x509.Certificate{NotAfter: now.Add(60 * 24 * time.Hour)}}, now) ||
		!needsRenewal(&tls.Certificate{Leaf: &x509.Certificate{NotAfter: now.Add(10 * 24 * time.Hour)}}, now) {
		t.Fatal("renewal decision")
	}
}

// TestWildcardStoreLoad: a stored wildcard certificate is reloaded from the cache with 0600 files, and one that does
// not cover the domain is refused.
func TestWildcardStoreLoad(t *testing.T) {
	dir := t.TempDir()
	w := &wildcardCertificates{domain: "example.com", cache: dir}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "*.example.com"}, DNSNames: []string{"*.example.com", "example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "*.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.store([][]byte{der}, key); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, wildcardPEM)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v", wildcardPEM, err)
	}
	again := &wildcardCertificates{domain: "example.com", cache: dir}
	if again.load() != nil || again.cert.Load() == nil {
		t.Fatal("the cached certificate was not reloaded")
	}
	if c, err := again.getCertificate(&tls.ClientHelloInfo{ServerName: "abc.example.com"}); err != nil || c == nil {
		t.Fatalf("getCertificate: %v", err)
	}
	if (&wildcardCertificates{domain: "other.org", cache: dir}).load() == nil {
		t.Fatal("a certificate for another domain was loaded")
	}
}

func TestWildcardOptions(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "dns-token")
	if err := os.WriteFile(tokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := relayOptions{https3: true, wildcard: wildcardOptions{domain: "example.com", provider: "cloudflare"}}
	if err := base.wildcard.check(base); err != nil {
		t.Fatal(err)
	}
	bad := []relayOptions{
		{https3: false, wildcard: base.wildcard},
		{https3: true, acmeDomain: "r.example.com", wildcard: base.wildcard},
		{https3: true, wildcard: wildcardOptions{domain: "example.com", provider: "route53"}},
		{https3: true, wildcard: wildcardOptions{domain: "Example.com", provider: "cloudflare"}},
		{https3: true, wildcard: wildcardOptions{provider: "cloudflare"}},
	}
	for i, o := range bad {
		if o.wildcard.check(o) == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	if token, err := (&wildcardOptions{tokenFile: tokenFile}).dnsToken(""); err != nil || token != "tok" {
		t.Fatalf("token file: %q %v", token, err)
	}
	if token, err := (&wildcardOptions{}).dnsToken(dir); err != nil || token != "tok" {
		t.Fatalf("credential: %q %v", token, err)
	}
	if _, err := (&wildcardOptions{}).dnsToken(""); err == nil {
		t.Fatal("no token source accepted")
	}
}

// TestWildcardStoreAtomic: a new pair replaces the cache file whole, the replaced pair stays as the fallback, a
// damaged or missing current file falls back to it, and a pair that does not cover the domain is never written.
func TestWildcardStoreAtomic(t *testing.T) {
	dir := t.TempDir()
	w := &wildcardCertificates{domain: "example.com", cache: dir}
	issue := func(serial int64, names ...string) ([]byte, *ecdsa.PrivateKey) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: names,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}
	serial := func(c *wildcardCertificates) int64 { return c.cert.Load().Leaf.SerialNumber.Int64() }
	for i := int64(1); i <= 2; i++ {
		der, key := issue(i, "*.example.com", "example.com")
		if err := w.store([][]byte{der}, key); err != nil {
			t.Fatal(err)
		}
	}
	der, key := issue(3, "*.other.org")
	if w.store([][]byte{der}, key) == nil || serial(w) != 2 {
		t.Fatal("a certificate for another domain was stored")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("cache holds %d files, want the current and previous pair", len(entries))
	}
	again := &wildcardCertificates{domain: "example.com", cache: dir}
	if again.load() != nil || serial(again) != 2 {
		t.Fatal("the current pair was not loaded")
	}
	// A torn current file (an interrupted write before this layout) and a missing one fall back to the previous pair.
	if err := os.WriteFile(filepath.Join(dir, wildcardPEM), []byte("-----BEGIN EC PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again = &wildcardCertificates{domain: "example.com", cache: dir}
	if again.load() != nil || serial(again) != 1 {
		t.Fatal("no fallback to the previous pair")
	}
	os.Remove(filepath.Join(dir, wildcardPEM))
	again = &wildcardCertificates{domain: "example.com", cache: dir}
	if again.load() != nil || serial(again) != 1 {
		t.Fatal("no fallback without a current pair")
	}
}
