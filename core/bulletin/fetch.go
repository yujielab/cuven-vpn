package bulletin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Where bulletins live. The URL derives from the module source (ROADMAP16 decision 27): <module source>bulletins/.
// A git-hosted source gets none, because a repository keeps every past address in its history; with owner
// decision 5 the default source is GitHub, so the default is no bulletin at all until the source moves to R2.

// BaseURL returns the bulletin directory for a module source URL, or "" when that source must not host them.
func BaseURL(moduleSource string) string {
	u, err := url.Parse(moduleSource)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	for _, git := range []string{"github.com", "raw.githubusercontent.com", "githubusercontent.com", "gitlab.com"} {
		if host == git || strings.HasSuffix(host, "."+git) {
			return ""
		}
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String() + "bulletins/"
}

// Resolver resolves the store's host name. The client passes the built-in DoH preset (core/doh); nothing here
// ever falls back to the system resolver, since 高安全模式 forbids plaintext lookups before connecting.
type Resolver interface {
	LookupHost(ctx context.Context, host string) ([]netip.Addr, error)
}

// ErrNoResolver means the store's host is a name and no resolver was given.
var ErrNoResolver = errors.New("bulletin: no resolver for the bulletin host")

// testRoots replaces the system roots in tests.
var testRoots *x509.CertPool

// fetchTimeout bounds one fetch.
const fetchTimeout = 15 * time.Second

// Fetch downloads the object of relayKey from base (from BaseURL) over HTTPS with WebPKI certificates.
func Fetch(ctx context.Context, base string, relayKey []byte, resolver Resolver) ([]byte, error) {
	if base == "" {
		return nil, errors.New("bulletin: no bulletin source")
	}
	u, err := url.Parse(base + Name(relayKey))
	if err != nil {
		return nil, err
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		addrs := []netip.Addr{}
		if addr, err := netip.ParseAddr(host); err == nil {
			addrs = append(addrs, addr)
		} else if resolver == nil {
			return nil, ErrNoResolver
		} else if addrs, err = resolver.LookupHost(ctx, host); err != nil {
			return nil, err
		}
		var dialer net.Dialer
		var last error = ErrNoResolver
		for _, addr := range addrs {
			conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(addr.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, RootCAs: testRoots},
			ForceAttemptHTTP2: true, DisableKeepAlives: true, Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("bulletin: the store has no bulletin for this device")
	}
	object, err := io.ReadAll(io.LimitReader(resp.Body, int64(ObjectSize)+1))
	if err != nil || len(object) != ObjectSize {
		return nil, ErrInvalid
	}
	return object, nil
}

// Watcher decides when to fetch: only while enabled (失联时获取新地址), only after every endpoint has failed for
// FailedFor, and at most once per Interval. Every rule is checked before any network call (TestWatcherNoFetchWhileOff).
type Watcher struct {
	Enabled   bool
	FailedFor time.Duration
	Interval  time.Duration
	Base      string
	Resolver  Resolver
	Verifier  *Verifier
	// fetch replaces Fetch in tests.
	fetch func(ctx context.Context, base string, relayKey []byte, resolver Resolver) ([]byte, error)

	mu   sync.Mutex
	last time.Time
}

// Endpoints returns a verified bulletin's endpoints when the rules allow a fetch at now for a relay that has
// been unreachable since failedSince (zero: reachable), else nil.
func (w *Watcher) Endpoints(ctx context.Context, relayKey []byte, failedSince, now time.Time) ([]netip.AddrPort, error) {
	if w == nil || !w.Enabled || w.Base == "" || w.Verifier == nil || failedSince.IsZero() ||
		now.Sub(failedSince) < w.FailedFor {
		return nil, nil
	}
	w.mu.Lock()
	if !w.last.IsZero() && now.Sub(w.last) < w.Interval {
		w.mu.Unlock()
		return nil, nil
	}
	w.last = now
	w.mu.Unlock()
	fetch := w.fetch
	if fetch == nil {
		fetch = Fetch
	}
	object, err := fetch(ctx, w.Base, relayKey, w.Resolver)
	if err != nil {
		return nil, err
	}
	b, err := w.Verifier.Open(object)
	if err != nil {
		return nil, err
	}
	return b.Endpoints, nil
}
