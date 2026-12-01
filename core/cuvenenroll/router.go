package cuvenenroll

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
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
	opts RouterOptions

	mu    sync.Mutex
	codes [][]byte // Code relay keys.
}

var _ cuventransport.RouteHandler = (*Router)(nil)

// NewRouter returns a router for at most MaxCodes distinct code relay keys.
func NewRouter(codeRelayKeys [][]byte, opts RouterOptions) (*Router, error) {
	codes, err := copyCodeKeys(codeRelayKeys)
	if err != nil {
		return nil, err
	}
	return &Router{opts: opts, codes: codes}, nil
}

// Replace swaps the codes. Removed codes are kept as retired routes (path and key only, at most
// MaxCodes, oldest dropped) until the process ends, and answer 410 revoked (§5.2).
func (r *Router) Replace(codeRelayKeys [][]byte) error {
	codes, err := copyCodeKeys(codeRelayKeys)
	if err != nil {
		return err
	}
	r.mu.Lock()
	old := r.codes
	r.codes = codes
	r.mu.Unlock()
	for _, key := range old {
		clear(key)
	}
	return nil
}

// Len returns the number of current codes.
func (r *Router) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.codes)
}

// ServeRoute serves a request to an enrollment route and reports whether it
// did; false leaves the request to the decoy.
func (r *Router) ServeRoute(w http.ResponseWriter, req *http.Request) bool {
	return false
}

// copyCodeKeys validates and copies code relay keys.
func copyCodeKeys(keys [][]byte) ([][]byte, error) {
	if len(keys) > MaxCodes {
		return nil, errors.New("device enrollment: at most 64 codes")
	}
	codes := make([][]byte, 0, len(keys))
	for _, key := range keys {
		if len(key) != keySize || bytes.Equal(key, make([]byte, keySize)) {
			return nil, errKey
		}
		for _, existing := range codes {
			if bytes.Equal(existing, key) {
				return nil, errors.New("device enrollment: a code is listed twice")
			}
		}
		codes = append(codes, bytes.Clone(key))
	}
	return codes, nil
}
