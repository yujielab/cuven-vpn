package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
	"golang.org/x/crypto/acme"
)

// C17/I19 (opt-in): a wildcard certificate for -acme-wildcard DOMAIN (*.DOMAIN and DOMAIN), obtained with ACME DNS-01
// through the operator's DNS provider, so Certificate Transparency logs show only *.DOMAIN and never the random label
// the relay's clients use as their server name. The provider token comes from the systemd credential "dns-token"
// (LoadCredential, so the relay user never reads /etc/cuven/dns-token directly) or from -dns-token-file; it is used
// only to add and remove the _acme-challenge TXT records and is never logged.

const (
	dnsTokenCredential = "dns-token"
	// wildcardRenewBefore: renew when the certificate has less than this left.
	wildcardRenewBefore = 30 * 24 * time.Hour
	wildcardCheckEvery  = 12 * time.Hour
	wildcardRetryAfter  = time.Hour
)

// dnsPropagation is how long issuance waits after adding the TXT records before asking the CA to validate. Tests
// shorten it.
var dnsPropagation = 30 * time.Second

type wildcardOptions struct {
	domain    string
	provider  string
	tokenFile string
}

func (o *wildcardOptions) register(fs *flag.FlagSet) {
	fs.StringVar(&o.domain, "acme-wildcard", "", "with -https3, get a wildcard certificate for *.DOMAIN and DOMAIN with "+
		"ACME DNS-01 (opt-in; clients use a random label under DOMAIN, which CT logs never show); needs -dns-provider")
	fs.StringVar(&o.provider, "dns-provider", "", "with -acme-wildcard, the DNS provider for DNS-01: cloudflare")
	fs.StringVar(&o.tokenFile, "dns-token-file", "", "with -acme-wildcard, a file holding the DNS provider token "+
		"(default: the systemd credential dns-token)")
}

// check validates the wildcard flags against the rest of the options.
func (o *wildcardOptions) check(opts relayOptions) error {
	if o.domain == "" {
		if o.provider != "" || o.tokenFile != "" {
			return errors.New("-dns-provider and -dns-token-file require -acme-wildcard")
		}
		return nil
	}
	switch {
	case !opts.https3:
		return errors.New("-acme-wildcard requires -https3")
	case opts.acmeDomain != "" || opts.certificate != "" || opts.privateKey != "":
		return errors.New("-acme-wildcard cannot be combined with -acme-domain, -tls-cert or -tls-key")
	case !cuvenpayload.ValidServerName(o.domain) || !strings.Contains(o.domain, "."):
		return errors.New("-acme-wildcard must be a lowercase DNS name such as example.com")
	case o.provider != "cloudflare":
		return errors.New("-acme-wildcard requires -dns-provider cloudflare")
	}
	return nil
}

// dnsToken reads the provider token from -dns-token-file or the systemd credential.
func (o *wildcardOptions) dnsToken(credentialsDir string) (string, error) {
	path := o.tokenFile
	if path == "" {
		dir, _, _ := strings.Cut(credentialsDir, ":")
		if dir == "" {
			return "", errors.New("-acme-wildcard needs -dns-token-file or the systemd credential dns-token")
		}
		path = filepath.Join(dir, dnsTokenCredential)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errors.New("cannot read the DNS provider token") // the path may name the token's purpose; no contents
	}
	token := strings.TrimSpace(string(raw))
	clear(raw)
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("the DNS provider token file must hold one token")
	}
	return token, nil
}

// dnsProvider adds and removes the TXT records of DNS-01.
type dnsProvider interface {
	present(ctx context.Context, zone, name, value string) (id string, err error)
	cleanUp(ctx context.Context, zone, id string) error
}

// cloudflareDNS is the Cloudflare API v4 client of DNS-01: a token scoped to the zone with DNS:Edit is enough.
type cloudflareDNS struct {
	token  string
	api    string // https://api.cloudflare.com/client/v4; tests replace it
	client *http.Client
}

func newCloudflareDNS(token string) *cloudflareDNS {
	return &cloudflareDNS{token: token, api: "https://api.cloudflare.com/client/v4",
		client: &http.Client{Timeout: 30 * time.Second}}
}

type cloudflareResult struct {
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result"`
}

func (c *cloudflareDNS) call(ctx context.Context, method, path string, body any) (json.RawMessage, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.api+path, reader)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("Content-Type", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return nil, errors.New("Cloudflare API unreachable")
	}
	defer response.Body.Close()
	var result cloudflareResult
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result); err != nil || !result.Success {
		return nil, fmt.Errorf("Cloudflare API %s %s failed (HTTP %d)", method, strings.SplitN(path, "?", 2)[0],
			response.StatusCode)
	}
	return result.Result, nil
}

// zoneID finds the zone that holds name: name itself or the nearest parent with at least two labels, so the
// wildcard domain need not be the zone apex.
func (c *cloudflareDNS) zoneID(ctx context.Context, name string) (string, error) {
	for zone := name; strings.Count(zone, ".") >= 1; {
		raw, err := c.call(ctx, http.MethodGet, "/zones?name="+url.QueryEscape(zone), nil)
		if err != nil {
			return "", err
		}
		var zones []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &zones) != nil || len(zones) > 1 || (len(zones) == 1 && zones[0].ID == "") {
			return "", fmt.Errorf("Cloudflare answered the zone lookup for %s unexpectedly", zone)
		}
		if len(zones) == 1 {
			return zones[0].ID, nil
		}
		_, zone, _ = strings.Cut(zone, ".")
	}
	return "", fmt.Errorf("no Cloudflare zone holds %s for this token", name)
}

func (c *cloudflareDNS) present(ctx context.Context, zone, name, value string) (string, error) {
	zid, err := c.zoneID(ctx, zone)
	if err != nil {
		return "", err
	}
	raw, err := c.call(ctx, http.MethodPost, "/zones/"+zid+"/dns_records",
		map[string]any{"type": "TXT", "name": name, "content": value, "ttl": 60})
	if err != nil {
		return "", err
	}
	var record struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &record) != nil || record.ID == "" {
		return "", errors.New("Cloudflare returned no record id")
	}
	return zid + "/" + record.ID, nil
}

func (c *cloudflareDNS) cleanUp(ctx context.Context, _ string, id string) error {
	zid, rid, ok := strings.Cut(id, "/")
	if !ok {
		return errors.New("bad record id")
	}
	_, err := c.call(ctx, http.MethodDelete, "/zones/"+zid+"/dns_records/"+rid, nil)
	return err
}

// wildcardCertificates holds the wildcard certificate and renews it.
type wildcardCertificates struct {
	domain string
	cache  string
	client *acme.Client
	dns    dnsProvider
	email  string
	cert   atomic.Pointer[tls.Certificate]
}

func newWildcardCertificates(opts relayOptions, stateDir, credentialsDir string) (*wildcardCertificates, error) {
	cache, err := acmeCacheDir(opts, stateDir)
	if err != nil {
		return nil, err
	}
	token, err := opts.wildcard.dnsToken(credentialsDir)
	if err != nil {
		return nil, err
	}
	w := &wildcardCertificates{domain: opts.wildcard.domain, cache: filepath.Join(cache, "wildcard"),
		client: &acme.Client{DirectoryURL: opts.acmeDirectory}, dns: newCloudflareDNS(token), email: opts.acmeEmail}
	if err := os.MkdirAll(w.cache, 0o700); err != nil {
		return nil, err
	}
	_ = w.load()
	return w, nil
}

// getCertificate serves the wildcard certificate to DOMAIN and to one label under it only.
func (w *wildcardCertificates) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !w.covers(hello.ServerName) {
		return nil, errors.New("server name not served")
	}
	if c := w.cert.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("wildcard certificate not ready")
}

func (w *wildcardCertificates) covers(name string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == w.domain {
		return true
	}
	label, ok := strings.CutSuffix(name, "."+w.domain)
	return ok && label != "" && !strings.Contains(label, ".")
}

// needsRenewal reports whether c is missing or expires within wildcardRenewBefore of now.
func needsRenewal(c *tls.Certificate, now time.Time) bool {
	if c == nil || c.Leaf == nil {
		return true
	}
	return now.Add(wildcardRenewBefore).After(c.Leaf.NotAfter)
}

// run obtains the certificate if needed and renews it before it expires. Only the domain and errors that carry no
// secret are logged.
func (w *wildcardCertificates) run(ctx context.Context) {
	for {
		wait := wildcardCheckEvery
		if needsRenewal(w.cert.Load(), time.Now()) {
			if err := w.issue(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("ACME wildcard certificate for *.%s: %v", w.domain, err)
				wait = wildcardRetryAfter
			} else {
				log.Printf("ACME wildcard certificate for *.%s is ready", w.domain)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// issue runs one ACME order for *.DOMAIN and DOMAIN with DNS-01, saves the result and installs it.
func (w *wildcardCertificates) issue(ctx context.Context) error {
	key, err := w.accountKey()
	if err != nil {
		return err
	}
	w.client.Key = key
	account := &acme.Account{}
	if w.email != "" {
		account.Contact = []string{"mailto:" + w.email}
	}
	if _, err := w.client.Register(ctx, account, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return fmt.Errorf("account: %w", err)
	}
	order, err := w.client.AuthorizeOrder(ctx, acme.DomainIDs("*."+w.domain, w.domain))
	if err != nil {
		return fmt.Errorf("order: %w", err)
	}
	var records []string
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		for _, id := range records {
			_ = w.dns.cleanUp(cleanup, w.domain, id)
		}
	}()
	var challenges []*acme.Challenge
	for _, u := range order.AuthzURLs {
		authz, err := w.client.GetAuthorization(ctx, u)
		if err != nil {
			return fmt.Errorf("authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "dns-01" {
				chal = c
			}
		}
		if chal == nil {
			return errors.New("the CA offered no dns-01 challenge")
		}
		value, err := w.client.DNS01ChallengeRecord(chal.Token)
		if err != nil {
			return err
		}
		id, err := w.dns.present(ctx, w.domain, "_acme-challenge."+w.domain, value)
		if err != nil {
			return err
		}
		records = append(records, id)
		challenges = append(challenges, chal)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(dnsPropagation):
	}
	for _, chal := range challenges {
		if _, err := w.client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("challenge: %w", err)
		}
	}
	for _, u := range order.AuthzURLs {
		if _, err := w.client.WaitAuthorization(ctx, u); err != nil {
			return fmt.Errorf("validation: %w", err)
		}
	}
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		DNSNames: []string{"*." + w.domain, w.domain}}, certKey)
	if err != nil {
		return err
	}
	if order, err = w.client.WaitOrder(ctx, order.URI); err != nil {
		return fmt.Errorf("order: %w", err)
	}
	chain, _, err := w.client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return fmt.Errorf("finalize: %w", err)
	}
	return w.store(chain, certKey)
}

func (w *wildcardCertificates) accountKey() (crypto.Signer, error) {
	path := filepath.Join(w.cache, "account.key")
	if raw, err := os.ReadFile(path); err == nil {
		if block, _ := pem.Decode(raw); block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return key, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
}

// The cache keeps the key and chain in one PEM file, replaced by rename, so a failed or interrupted write never
// leaves a mismatched pair; the pair it replaced stays as the fallback.
const (
	wildcardPEM     = "wildcard.pem"
	wildcardPrevPEM = "wildcard.prev.pem"
)

// store checks the chain and key, writes them to the cache (0600) and installs them.
func (w *wildcardCertificates) store(chain [][]byte, key *ecdsa.PrivateKey) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	for _, der := range chain {
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	pair, err := w.parse(data)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(w.cache, ".wildcard-*.pem") // 0600
	if err != nil {
		return err
	}
	_, err = temporary.Write(data)
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(temporary.Name())
		return err
	}
	current := filepath.Join(w.cache, wildcardPEM)
	if _, err := os.Stat(current); err == nil {
		if err := os.Rename(current, filepath.Join(w.cache, wildcardPrevPEM)); err != nil {
			os.Remove(temporary.Name())
			return err
		}
	}
	if err := os.Rename(temporary.Name(), current); err != nil {
		os.Remove(temporary.Name())
		return err
	}
	w.cert.Store(pair)
	return nil
}

// load installs the cached certificate, or the previous one when the current file is missing or unusable.
func (w *wildcardCertificates) load() error {
	var first error
	for _, name := range []string{wildcardPEM, wildcardPrevPEM} {
		data, err := os.ReadFile(filepath.Join(w.cache, name))
		var pair *tls.Certificate
		if err == nil {
			pair, err = w.parse(data)
		}
		if err == nil {
			w.cert.Store(pair)
			return nil
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// parse reads a key and chain PEM and checks that it covers the wildcard domain.
func (w *wildcardCertificates) parse(data []byte) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair(data, data)
	if err != nil {
		return nil, err
	}
	if pair.Leaf == nil || pair.Leaf.VerifyHostname("x."+w.domain) != nil || pair.Leaf.VerifyHostname(w.domain) != nil {
		return nil, errors.New("cached certificate does not cover the wildcard domain")
	}
	return &pair, nil
}

// acmeCacheDir is -acme-cache, or $STATE_DIRECTORY/acme.
func acmeCacheDir(opts relayOptions, stateDir string) (string, error) {
	if opts.acmeCache != "" {
		return opts.acmeCache, nil
	}
	first, _, _ := strings.Cut(stateDir, ":")
	if first == "" {
		return "", errors.New("ACME needs -acme-cache when $STATE_DIRECTORY is not set")
	}
	return filepath.Join(first, "acme"), nil
}

// tlsConfigs are the HTTP/3 and TCP decoy configurations serving the wildcard certificate.
func (w *wildcardCertificates) tlsConfigs() (quicTLS, tcpTLS *tls.Config) {
	quicTLS = &tls.Config{GetCertificate: w.getCertificate, MinVersion: tls.VersionTLS13}
	tcpTLS = &tls.Config{GetCertificate: w.getCertificate, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	return quicTLS, tcpTLS
}
