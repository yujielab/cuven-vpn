package cuvenenroll

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// The time limits of an enrollment POST (§5.5, §6.6). Tests shorten some.
const (
	// holdDuration is how long HoldConnection keeps an enrollment POST's
	// connection from eviction.
	holdDuration = 8 * time.Second
	// requestReadTimeout bounds reading the request body, which happens
	// before the connection is held.
	requestReadTimeout = 3 * time.Second
	// maxHeldPerCode bounds the POSTs of one code that hold their
	// connections at once, so that the holders of one code cannot take all
	// of a transport's holds.
	maxHeldPerCode = 2
	// helperCallTimeout bounds the helper call.
	helperCallTimeout = 3 * time.Second
)

var (
	// helperWait is how long a POST waits for the helper call in flight.
	helperWait = time.Second
)

// The Retry-After values of 503 busy, in seconds.
const (
	retryBusy   = 2 // Hold refused, helper call in flight, reload failed.
	retryHelper = 5 // Helper unreachable or slow.
)

// Helper registers devices on behalf of the relay.
type Helper interface {
	Enroll(ctx context.Context, req HelperRequest) (HelperResponse, error)
}

// RouterOptions configures a Router.
type RouterOptions struct {
	Helper Helper
	// Reload re-reads the relay's key files and swaps them in. It is called after every
	// successful registration, before the answer is written (§7.3).
	Reload func() error
	Now    func() time.Time // nil: time.Now
}

// Router serves the enrollment routes of the codes a relay holds. It is the
// relay's cuventransport.RouteHandler.
type Router struct {
	opts    RouterOptions
	limiter *limiter
	// helper admits one helper call at a time.
	helper chan struct{}

	mu     sync.Mutex
	codes  []*route          // Current codes.
	routes map[string]*route // Path to current or retired route.
	// retired are the routes of removed codes, oldest first, at most
	// MaxCodes. They answer 410 revoked until the process ends.
	retired []*route
	// held counts the POSTs per code that hold their connections.
	held map[[8]byte]int
}

// route is the route of one code: its path and code relay key.
type route struct {
	path    string
	key     []byte // Cleared once the route is dropped.
	kid     [8]byte
	retired bool
}

var _ cuventransport.RouteHandler = (*Router)(nil)

// NewRouter returns a router for at most MaxCodes distinct code relay keys.
func NewRouter(codeRelayKeys [][]byte, opts RouterOptions) (*Router, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	r := &Router{
		opts:    opts,
		limiter: newLimiter(opts.Now),
		helper:  make(chan struct{}, 1),
		routes:  make(map[string]*route),
		held:    make(map[[8]byte]int),
	}
	if err := r.Replace(codeRelayKeys); err != nil {
		return nil, err
	}
	return r, nil
}

// Replace swaps the codes. Removed codes are kept as retired routes (path and key only, at most
// MaxCodes, oldest dropped) until the process ends, and answer 410 revoked (§5.2).
func (r *Router) Replace(codeRelayKeys [][]byte) error {
	keys, err := copyCodeKeys(codeRelayKeys)
	if err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	codes := make([]*route, 0, len(keys))
	kids := make([][8]byte, 0, len(keys))
	for _, key := range keys {
		path := Path(key)
		current := r.routes[path]
		if current == nil || !bytes.Equal(current.key, key) {
			current = &route{path: path, key: key, kid: KID(key)}
		} else {
			clear(key)
		}
		current.retired = false
		codes = append(codes, current)
		kids = append(kids, current.kid)
	}
	for _, old := range r.codes {
		if !slices.Contains(codes, old) {
			old.retired = true
			r.retired = append(r.retired, old)
		}
	}
	// A code that came back is current again, not retired.
	r.retired = slices.DeleteFunc(r.retired, func(old *route) bool { return slices.Contains(codes, old) })
	if excess := len(r.retired) - MaxCodes; excess > 0 {
		for _, dropped := range r.retired[:excess] {
			clear(dropped.key)
		}
		r.retired = slices.Delete(r.retired, 0, excess)
	}
	r.codes = codes
	clear(r.routes)
	for _, retired := range r.retired {
		r.routes[retired.path] = retired
	}
	for _, code := range codes {
		r.routes[code.path] = code
	}
	r.limiter.retain(kids)
	return nil
}

// Len returns the number of current codes.
func (r *Router) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.codes)
}

// lookup returns a copy of the code relay key of the route at path, its key
// ID and whether it is retired.
func (r *Router) lookup(path string) (key []byte, kid [8]byte, retired bool, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	route := r.routes[path]
	if route == nil {
		return nil, kid, false, false
	}
	return bytes.Clone(route.key), route.kid, route.retired, true
}

// ServeRoute serves a request to an enrollment route and reports whether it
// did; false leaves the request to the decoy. It decides from the request
// line and headers alone: a TLS 1.3 GET or POST without a query to the path
// of a current or retired code, with the bearer of this TLS session.
func (r *Router) ServeRoute(w http.ResponseWriter, req *http.Request) bool {
	if req.TLS == nil || req.TLS.Version != tls.VersionTLS13 || req.URL.RawQuery != "" || req.URL.ForceQuery ||
		(req.Method != http.MethodGet && req.Method != http.MethodPost) {
		return false
	}
	key, kid, retired, ok := r.lookup(req.URL.EscapedPath())
	if !ok {
		return false
	}
	defer clear(key)
	session := cuventransport.TLSSessionFromState(*req.TLS)
	authorization, err := Authorization(key, session)
	if err != nil || !hmac.Equal([]byte(authorization), []byte(req.Header.Get("Authorization"))) {
		return false
	}
	if req.Method == http.MethodGet {
		hello, err := Hello(key, session)
		if err != nil {
			return false
		}
		body, err := EncodeHello(HelloAnswer{Hello: hello, Revoked: retired})
		if err != nil {
			return false
		}
		status := http.StatusOK
		if retired {
			status = StatusFor(ErrRevoked)
		}
		writeBody(w, status, body, 0)
		return true
	}
	if retired {
		writeError(w, ErrRevoked, 0)
		return true
	}
	r.serveEnroll(w, req, session, kid)
	return true
}

// serveEnroll answers an enrollment POST whose bearer is valid (§6.6). The
// POST takes a rate token, then its body is read and checked; only then is
// its connection held, so that a hold covers the helper wait, the helper call
// and the reload, and a client that sends its body slowly holds nothing.
func (r *Router) serveEnroll(w http.ResponseWriter, req *http.Request, session cuventransport.TLSSession, kid [8]byte) {
	if mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, ErrBadRequest, 0)
		return
	}
	if retryAfter, ok := r.limiter.allow(clientAddr(req), kid); !ok {
		writeError(w, ErrRateLimited, int(retryAfter/time.Second))
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(r.opts.Now().Add(requestReadTimeout))
	request, err := DecodeRequest(http.MaxBytesReader(w, req.Body, maxRequestBody))
	defer clear(request.DK)
	if err != nil {
		writeError(w, ErrBadRequest, 0)
		return
	}
	if !r.holdCode(kid) {
		writeError(w, ErrBusy, retryBusy)
		return
	}
	defer r.releaseCode(kid)
	release, ok := cuventransport.HoldConnection(req, holdDuration)
	if !ok {
		writeError(w, ErrBusy, retryBusy)
		return
	}
	defer release()
	wait := time.NewTimer(helperWait)
	defer wait.Stop()
	select {
	case r.helper <- struct{}{}:
		defer func() { <-r.helper }()
	case <-wait.C:
		writeError(w, ErrBusy, retryBusy)
		return
	case <-req.Context().Done():
		return
	}
	x, err := ProofExporter(session)
	defer clear(x)
	if err != nil || r.opts.Helper == nil {
		writeError(w, ErrBusy, retryHelper)
		return
	}
	// The helper's transaction and the reload finish even if the client
	// goes away, so the registration it made is served at once.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), helperCallTimeout)
	defer cancel()
	resp, err := r.opts.Helper.Enroll(ctx, HelperRequest{KID: kid, X: x, DK: request.DK, Model: request.Model, Proof: request.Proof})
	if err != nil {
		writeError(w, ErrBusy, retryHelper)
		return
	}
	if !resp.OK {
		if !slices.Contains(helperCodes, resp.Error) {
			writeError(w, ErrBusy, retryHelper)
			return
		}
		retryAfter := 0
		if resp.Error == ErrBusy {
			retryAfter = retryBusy
		}
		writeError(w, resp.Error, retryAfter)
		return
	}
	body, err := EncodeSuccess(Success{New: resp.New, Sealed: resp.Sealed})
	if err != nil {
		writeError(w, ErrBusy, retryHelper)
		return
	}
	if r.opts.Reload != nil {
		if err := r.opts.Reload(); err != nil {
			writeError(w, ErrBusy, retryBusy)
			return
		}
	}
	status := http.StatusOK
	if resp.New {
		status = http.StatusCreated
	}
	writeBody(w, status, body, 0)
}

// holdCode counts a POST of the code kid that is about to hold its
// connection; it fails when the code has maxHeldPerCode already.
func (r *Router) holdCode(kid [8]byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held[kid] >= maxHeldPerCode {
		return false
	}
	r.held[kid]++
	return true
}

// releaseCode ends what holdCode counted.
func (r *Router) releaseCode(kid [8]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.held[kid]--; r.held[kid] <= 0 {
		delete(r.held, kid)
	}
}

// writeError writes the error answer of a wire code, with Retry-After when
// retryAfter > 0.
func writeError(w http.ResponseWriter, code ErrorCode, retryAfter int) {
	body, err := EncodeError(code)
	if err != nil {
		// Every wire code encodes; this is not reached.
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeBody(w, StatusFor(code), body, retryAfter)
}

// writeBody writes a JSON answer that no cache keeps.
func writeBody(w http.ResponseWriter, status int, body []byte, retryAfter int) {
	header := w.Header()
	header.Set("Content-Type", "application/json")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	if retryAfter > 0 {
		header.Set("Retry-After", strconv.Itoa(retryAfter))
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// clientAddr returns the client's IP address, or the zero address.
func clientAddr(req *http.Request) netip.Addr {
	addrPort, err := netip.ParseAddrPort(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return addrPort.Addr()
}

// copyCodeKeys validates and copies code relay keys.
func copyCodeKeys(keys [][]byte) ([][]byte, error) {
	if len(keys) > MaxCodes {
		return nil, errors.New("device enrollment: at most 64 codes")
	}
	codes := make([][]byte, 0, len(keys))
	for _, key := range keys {
		if len(key) != keySize || bytes.Equal(key, make([]byte, keySize)) {
			for _, code := range codes {
				clear(code)
			}
			return nil, errKey
		}
		for _, existing := range codes {
			if bytes.Equal(existing, key) {
				for _, code := range codes {
					clear(code)
				}
				return nil, errors.New("device enrollment: a code is listed twice")
			}
		}
		codes = append(codes, bytes.Clone(key))
	}
	return codes, nil
}
