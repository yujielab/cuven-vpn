package cuventransport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const (
	// acmeTLSProtocol is the ALPN protocol of ACME TLS-ALPN-01 challenges
	// (RFC 8737).
	acmeTLSProtocol        = "acme-tls/1"
	decoyBodyLimit         = 1 << 20
	decoyMaxConnections    = 512
	decoyMaxConnectionsIP  = 32
	decoyReadHeaderTimeout = 10 * time.Second
	// cuvenHeaderPrefix starts the names of the feature headers.
	cuvenHeaderPrefix = "Cuven-"
)

// The TCP decoy's timeouts; HTTP/3 decoy requests get the same read and write
// deadlines. Tests shorten them. An authorized carrier stream clears its own.
var (
	decoyReadTimeout  = 30 * time.Second
	decoyWriteTimeout = 60 * time.Second
	decoyIdleTimeout  = 60 * time.Second
)

// discardLog keeps net/http from logging client addresses, for example on
// failed TLS handshakes.
var discardLog = log.New(io.Discard, "", 0)

// newDecoyHandler returns the handler for every request that is not an
// authorized CONNECT-UDP request: a reverse proxy to opts.DecoyURL, static
// files from opts.DecoyDir, or an empty 404 response. The returned function
// releases the static file root.
func newDecoyHandler(opts HTTPS3Options) (http.Handler, func(), error) {
	var handler http.Handler
	release := func() {}
	switch {
	case opts.DecoyURL != "" && opts.DecoyDir != "":
		return nil, nil, errors.New("decoy URL and decoy directory are mutually exclusive")
	case opts.DecoyURL != "":
		proxy, err := newDecoyProxy(opts.DecoyURL)
		if err != nil {
			return nil, nil, err
		}
		handler = http.MaxBytesHandler(proxy, decoyBodyLimit)
	case opts.DecoyDir != "":
		root, err := os.OpenRoot(opts.DecoyDir)
		if err != nil {
			return nil, nil, fmt.Errorf("decoy directory: %w", err)
		}
		release = func() { root.Close() }
		files := http.FileServerFS(decoyFS{root.FS()})
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			files.ServeHTTP(w, r)
		})
	default:
		handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		handler.ServeHTTP(w, r)
	}), release, nil
}

func newDecoyProxy(raw string) (http.Handler, error) {
	target, err := url.Parse(raw)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Host == "" ||
		target.User != nil || target.Fragment != "" {
		return nil, errors.New("decoy URL must be an absolute http or https URL without credentials")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	return &httputil.ReverseProxy{
		// Rewrite drops inbound X-Forwarded-* headers and, because
		// SetXForwarded is not called, never reveals client addresses.
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target) // Also replaces the Host header with the target host.
			stripCarrierHeaders(r.Out.Header)
		},
		Transport: &http.Transport{
			DialContext:            dialer.DialContext,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    5 * time.Second,
			ResponseHeaderTimeout:  15 * time.Second,
			ExpectContinueTimeout:  time.Second,
			IdleConnTimeout:        60 * time.Second,
			MaxIdleConns:           32,
			MaxIdleConnsPerHost:    16,
			MaxConnsPerHost:        64,
			MaxResponseHeaderBytes: 64 << 10,
		},
		ModifyResponse: func(response *http.Response) error {
			// The relay announces its own HTTP/3 endpoint.
			response.Header.Del("Alt-Svc")
			return nil
		},
		ErrorLog: discardLog,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			w.WriteHeader(http.StatusBadGateway)
		},
	}, nil
}

// stripCarrierHeaders deletes the headers of carrier requests, so they never
// reach the decoy's origin: every Cuven-* header, Authorization and
// Capsule-Protocol.
func stripCarrierHeaders(header http.Header) {
	for name := range header {
		if len(name) >= len(cuvenHeaderPrefix) && strings.EqualFold(name[:len(cuvenHeaderPrefix)], cuvenHeaderPrefix) {
			delete(header, name)
		}
	}
	header.Del("Authorization")
	header.Del(http3.CapsuleProtocolHeader)
}

// decoyFS hides dot files and directories without an index.html, so the
// file server never lists a directory. os.Root keeps symlinks inside the root.
type decoyFS struct {
	fsys fs.FS
}

func (d decoyFS) Open(name string) (fs.File, error) {
	for part := range strings.SplitSeq(name, "/") {
		if part != "." && strings.HasPrefix(part, ".") {
			return nil, fs.ErrNotExist
		}
	}
	// Every failure looks like a missing file, including symlinks that
	// os.Root refuses to follow out of the directory.
	file, err := d.fsys.Open(name)
	if err != nil {
		return nil, fs.ErrNotExist
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fs.ErrNotExist
	}
	switch {
	case info.IsDir():
		index, err := d.fsys.Open(path.Join(name, "index.html"))
		if err != nil {
			file.Close()
			return nil, fs.ErrNotExist
		}
		index.Close()
	case !info.Mode().IsRegular():
		file.Close()
		return nil, fs.ErrNotExist
	}
	return file, nil
}

// ServeHTTPSDecoy owns ln and serves the decoy over TLS on TCP, the way a
// website that also offers HTTP/3 does. Every response advertises the HTTP/3
// endpoint on h3Port with an Alt-Svc header. The decoy offers HTTP/2 and
// HTTP/1.1, plus "acme-tls/1" when tlsConfig.NextProtos lists it, so that
// tlsConfig.GetCertificate can answer ACME TLS-ALPN-01 challenges.
func ServeHTTPSDecoy(ctx context.Context, ln net.Listener, tlsConfig *tls.Config, opts HTTPS3Options, h3Port int) error {
	if ln == nil {
		return errors.New("HTTPS decoy requires a TCP listener")
	}
	defer ln.Close()
	if !hasCertificate(tlsConfig) {
		return errors.New("HTTPS decoy requires a TLS certificate")
	}
	if h3Port < 1 || h3Port > 65535 {
		return errors.New("HTTPS decoy requires a valid HTTP/3 port")
	}
	decoy, release, err := newDecoyHandler(opts)
	if err != nil {
		return err
	}
	defer release()
	return serveTCP(ctx, ln, tlsConfig, nil, opts.Routes, decoy, h3Port)
}

// serveTCP serves the relay's TCP port: the TCP carrier when hub is not nil,
// then routes (when not nil) for TLS 1.3 connections, then the decoy, which
// advertises HTTP/3 on h3Port.
func serveTCP(ctx context.Context, ln net.Listener, tlsConfig *tls.Config, hub *relayHub, routes RouteHandler,
	decoy http.Handler, h3Port int) error {
	altSvc := fmt.Sprintf(`h3=":%d"; ma=86400`, h3Port)
	config := tlsConfig.Clone()
	config.MinVersion = max(config.MinVersion, tls.VersionTLS12)
	config.NextProtos = []string{"h2", "http/1.1"}
	if slices.Contains(tlsConfig.NextProtos, acmeTLSProtocol) {
		config.NextProtos = append(config.NextProtos, acmeTLSProtocol)
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hub != nil && hub.serveStream(w, r) {
				return
			}
			if isCarrierShaped(r) {
				// Never proxied, so the origin sees no carrier headers.
				w.Header().Set("Alt-Svc", altSvc)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if routes != nil && r.TLS != nil && r.TLS.Version == tls.VersionTLS13 && routes.ServeRoute(w, r) {
				return
			}
			w.Header().Set("Alt-Svc", altSvc)
			decoy.ServeHTTP(w, r)
		}),
		TLSConfig:         config,
		ReadHeaderTimeout: decoyReadHeaderTimeout,
		ReadTimeout:       decoyReadTimeout,
		WriteTimeout:      decoyWriteTimeout,
		IdleTimeout:       decoyIdleTimeout,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          discardLog,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			return context.WithValue(ctx, h2ConnKey{}, &h2ConnState{conn: conn})
		},
	}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	limited := &limitListener{
		Listener: ln, total: decoyMaxConnections, perIP: decoyMaxConnectionsIP, active: make(map[netip.Addr]int),
	}
	err := server.ServeTLS(limited, "", "")
	if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
		return nil
	}
	return err
}

func hasCertificate(config *tls.Config) bool {
	return config != nil && (len(config.Certificates) > 0 || config.GetCertificate != nil || config.GetConfigForClient != nil)
}

// limitListener closes connections beyond a total and a per-IP limit.
type limitListener struct {
	net.Listener
	total  int
	perIP  int
	mu     sync.Mutex
	count  int
	active map[netip.Addr]int
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		bucket := addrBucket(conn.RemoteAddr())
		l.mu.Lock()
		if l.count >= l.total || l.active[bucket] >= l.perIP {
			l.mu.Unlock()
			conn.Close()
			continue
		}
		l.count++
		l.active[bucket]++
		l.mu.Unlock()
		setNotSentLowat(conn)
		return &limitConn{Conn: conn, release: sync.OnceFunc(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.count--
			if l.active[bucket]--; l.active[bucket] <= 0 {
				delete(l.active, bucket)
			}
		})}, nil
	}
}

type limitConn struct {
	net.Conn
	release func()
}

func (c *limitConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// addrBucket returns the per-IP limit bucket of a UDP or TCP address.
func addrBucket(addr net.Addr) netip.Addr {
	var ap netip.AddrPort
	switch a := addr.(type) {
	case *net.UDPAddr:
		ap = a.AddrPort()
	case *net.TCPAddr:
		ap = a.AddrPort()
	default:
		ap, _ = netip.ParseAddrPort(addr.String())
	}
	return ipBucket(ap.Addr())
}
