// Package enrollclient registers a device with a multi-device code at the
// relay (§5.6): an authenticated hello and an enroll request on each
// connection, over HTTP/3 or, as a fallback, over HTTP/2 on TCP with a
// Chrome-like TLS handshake. The app reaches it through package
// mobileenroll; the relay binary does not import it.
package enrollclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuvenenroll"
	"github.com/yujielab/cuven-vpn/core/cuvenpayload"
)

// Transport selects the connections Enroll tries.
type Transport int

const (
	TransportAuto Transport = iota // QUIC, then TCP (§5.1)
	TransportQUIC
	TransportTCP
)

// Params are the inputs of one registration. They hold no private key: the
// device key stays with the app, which derives ProofKey and SealKey itself.
type Params struct {
	Host            netip.Addr
	Port            uint16
	ServerName      string // "" when only Pin authenticates
	Pin             []byte // SHA-256 of the leaf DER, or nil; ServerName or Pin is required
	CodeRelayKey    []byte // 32
	DevicePublicKey []byte // 32, canonical
	ProofKey        []byte // 32
	SealKey         []byte // 32
	Model           string // "" or one of cuvenenroll.Models
	Transport       Transport
}

// Result is a completed registration.
type Result struct {
	New          bool
	Registration cuvenenroll.Registration
}

// The retry rules of §5.6.
const (
	// maxBusyRetries bounds the retries after 429 and 503.
	maxBusyRetries = 2
	// maxRetryAfter is the longest Retry-After that is waited for.
	maxRetryAfter = 10 * time.Second
	// defaultRetryAfter is waited for when 429 or 503 carry no Retry-After.
	defaultRetryAfter = 2 * time.Second
)

// Enroll runs §5.6. Every error is a *cuvenenroll.Error.
func Enroll(ctx context.Context, p Params) (Result, error) {
	if !validParams(p) {
		return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, overallTimeout)
	defer cancel()
	t := newTarget(p)
	busyRetries := 0
	retriedNetwork := false
	for {
		result, helloVerified, err := attempt(ctx, t, p)
		if err == nil {
			return result, nil
		}
		if parent.Err() != nil {
			return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrCancelled}
		}
		if ctx.Err() != nil {
			return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrTimeout}
		}
		enrollErr := err.(*cuvenenroll.Error)
		switch enrollErr.Code {
		case cuvenenroll.ErrRateLimited, cuvenenroll.ErrBusy:
			wait := enrollErr.RetryAfter
			if wait == 0 {
				wait = defaultRetryAfter
			}
			if busyRetries >= maxBusyRetries || wait > maxRetryAfter {
				return Result{}, enrollErr
			}
			busyRetries++
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				if parent.Err() != nil {
					return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrCancelled}
				}
				return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrTimeout}
			}
		case cuvenenroll.ErrNetwork, cuvenenroll.ErrTimeout:
			// The connection may have been evicted while the server
			// registered the device; a retry is idempotent (C A7).
			if !helloVerified || retriedNetwork {
				return Result{}, enrollErr
			}
			retriedNetwork = true
		default:
			return Result{}, enrollErr
		}
	}
}

// validParams checks the parameters as mobileenroll does.
func validParams(p Params) bool {
	if !p.Host.IsValid() || p.Host.Zone() != "" || p.Port == 0 || (p.ServerName == "" && len(p.Pin) == 0) {
		return false
	}
	if p.ServerName != "" && !cuvenpayload.ValidServerName(p.ServerName) {
		return false
	}
	if len(p.Pin) != 0 && len(p.Pin) != sha256.Size {
		return false
	}
	for _, key := range [][]byte{p.CodeRelayKey, p.ProofKey, p.SealKey} {
		if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
			return false
		}
	}
	if !cuvenenroll.CanonicalPublicKey(p.DevicePublicKey) || bytes.Equal(p.DevicePublicKey, make([]byte, 32)) {
		return false
	}
	return p.Model == "" || slices.Contains(cuvenenroll.Models, p.Model)
}

// attempt runs one connection: dial, hello, enroll and close. It reports
// whether the relay's hello was verified before the error.
func attempt(ctx context.Context, t target, p Params) (result Result, helloVerified bool, err error) {
	c, err := dial(ctx, t, p.Transport)
	if err != nil {
		return Result{}, false, err
	}
	defer c.close()
	session := c.session()
	path := cuvenenroll.Path(p.CodeRelayKey)
	authorization, err := cuvenenroll.Authorization(p.CodeRelayKey, session)
	if err != nil {
		return Result{}, false, &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	}
	hello, err := cuvenenroll.Hello(p.CodeRelayKey, session)
	if err != nil {
		return Result{}, false, &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	}
	if err := sayHello(ctx, c, t, path, authorization, hello); err != nil {
		return Result{}, false, err
	}
	x, err := cuvenenroll.ProofExporter(session)
	if err != nil {
		return Result{}, true, &cuvenenroll.Error{Code: cuvenenroll.ErrTLS}
	}
	defer clear(x)
	result, err = enroll(ctx, c, t, path, authorization, x, p)
	return result, true, err
}

// sayHello sends the hello and accepts only an answer that proves the relay
// knows the code (§5.2).
func sayHello(ctx context.Context, c conn, t target, path, authorization, want string) error {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	response, body, err := roundTrip(ctx, c, newRequest(ctx, http.MethodGet, t, path, authorization, nil))
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusGone {
		return &cuvenenroll.Error{Code: cuvenenroll.ErrNotFound}
	}
	answer, err := cuvenenroll.DecodeHello(bytes.NewReader(body))
	if err != nil || !hmac.Equal([]byte(answer.Hello), []byte(want)) ||
		answer.Revoked != (response.StatusCode == http.StatusGone) {
		return &cuvenenroll.Error{Code: cuvenenroll.ErrNotFound}
	}
	if answer.Revoked {
		return &cuvenenroll.Error{Code: cuvenenroll.ErrRevoked}
	}
	return nil
}

// enroll sends the device's public key and proof and opens the answer
// (§5.3).
func enroll(ctx context.Context, c conn, t target, path, authorization string, x []byte, p Params) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, enrollTimeout)
	defer cancel()
	kid := cuvenenroll.KID(p.CodeRelayKey)
	proof := cuvenenroll.Proof(p.ProofKey, kid, x, p.DevicePublicKey, p.Model)
	body, err := cuvenenroll.EncodeRequest(cuvenenroll.Request{DK: p.DevicePublicKey, Model: p.Model, Proof: proof})
	if err != nil {
		return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
	}
	response, answer, err := roundTrip(ctx, c, newRequest(ctx, http.MethodPost, t, path, authorization, body))
	if err != nil {
		return Result{}, err
	}
	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated:
		success, err := cuvenenroll.DecodeSuccess(bytes.NewReader(answer))
		if err != nil {
			return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
		}
		if success.New != (response.StatusCode == http.StatusCreated) {
			return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
		}
		registration, err := cuvenenroll.Open(p.SealKey, kid, x, p.DevicePublicKey, success.Sealed)
		if err != nil {
			return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
		}
		return Result{New: success.New, Registration: registration}, nil
	}
	code, err := cuvenenroll.DecodeError(bytes.NewReader(answer))
	if err != nil {
		return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
	}
	if cuvenenroll.StatusFor(code) != response.StatusCode {
		return Result{}, &cuvenenroll.Error{Code: cuvenenroll.ErrProtocol}
	}
	enrollErr := &cuvenenroll.Error{Code: code}
	if code == cuvenenroll.ErrRateLimited || code == cuvenenroll.ErrBusy {
		enrollErr.RetryAfter = retryAfter(response.Header.Get("Retry-After"))
	}
	return Result{}, enrollErr
}

// newRequest returns a request to the relay with the authorization header,
// without a User-Agent and without other headers.
func newRequest(ctx context.Context, method string, t target, path, authorization string, body []byte) *http.Request {
	req := &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: t.authority, Path: path},
		Header: http.Header{"Authorization": {authorization}, "User-Agent": {""}},
		Host:   t.authority,
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	}
	return req.WithContext(ctx)
}

// maxAnswer bounds the answer bodies read; the decoders apply the exact
// limits.
const maxAnswer = 2048

// roundTrip sends req and reads at most maxAnswer+1 bytes of the answer.
func roundTrip(ctx context.Context, c conn, req *http.Request) (*http.Response, []byte, error) {
	response, err := c.roundTrip(req)
	if err != nil {
		return nil, nil, requestError(ctx, err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, requestError(ctx, err)
	}
	return response, body, nil
}

// requestError maps the failure of a request: its own deadline is a
// timeout, anything else a network error.
func requestError(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return &cuvenenroll.Error{Code: cuvenenroll.ErrTimeout}
	}
	return &cuvenenroll.Error{Code: cuvenenroll.ErrNetwork}
}

// retryAfter parses a Retry-After of whole seconds, or returns 0.
func retryAfter(value string) time.Duration {
	seconds, err := strconv.Atoi(value)
	if err != nil || seconds < 0 || seconds > 86400 {
		return 0
	}
	return time.Duration(seconds) * time.Second
}
