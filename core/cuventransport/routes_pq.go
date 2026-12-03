package cuventransport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN15 I12b on the relay (WP-PQ, 实验性): the post-quantum pre-shared key rotation route. Since DESIGN19 PRIV-1
// (NEG pqi) a client sends it on its carrier connection with request and answer padded to pqpsk.PaddedSize; the
// separate connection of pqr still works unpadded. A client that holds
// a relay key POSTs a pqpsk request to PQPathForKey(key) on an HTTPS carrier connection, with that carrier's
// bearer authorization (as the speed test routes take it). The relay adds the connection's exporter
// pqpsk.ExporterLabel and passes both to the root helper, which checks the device's proof and sets the peer's
// new pre-shared key; the answer carries the ML-KEM ciphertext. Any other request, and every request when no
// helper is configured, goes on to next (the enrollment routes, then the decoy), so a relay without rotation
// looks exactly as before.

// PQPathForKey returns the rotation path of one relay key. Like the other paths it names neither Cuven nor the
// key.
func PQPathForKey(key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("cuven/pq-path"))
	return "/" + hex.EncodeToString(mac.Sum(nil)[:12])
}

// pqHelperTimeout bounds one helper exchange; the hold of the connection lasts as long.
const pqHelperTimeout = 10 * time.Second

// The relay's own bound on rotation requests, before any reaches the root helper (which bounds each device in
// its event log): per relay key, and all keys together. A key that is shared by several devices shares its
// allowance; the helper's per-device bound is the tighter one for a single device.
var (
	pqKeyLimit    = sourceLimit{rate: 12.0 / 60, burst: 12}
	pqGlobalLimit = sourceLimit{rate: 2, burst: 30}
)

// pqLimiterKeys bounds the per-key table: past it, buckets that have refilled are dropped.
const pqLimiterKeys = 2 * MaxHTTPS3RelayKeys

// PQRoutes serves the rotation route of every key of ring through helper, and offers every other request to
// next (nil: none, the decoy answers).
type PQRoutes struct {
	ring   *KeyRing
	helper pqpsk.Helper
	next   RouteHandler
	now    func() time.Time

	mu     sync.Mutex
	keys   map[uint64]*tokenBucket // By keyEntry.id.
	global tokenBucket
}

// NewPQRoutes returns the routes, or next itself when helper is nil.
func NewPQRoutes(ring *KeyRing, helper pqpsk.Helper, next RouteHandler) RouteHandler {
	if ring == nil || helper == nil {
		return next
	}
	return &PQRoutes{ring: ring, helper: helper, next: next, now: time.Now, keys: map[uint64]*tokenBucket{}}
}

// allow takes a token for one request with the key of entry, if both its key's and the global bucket hold one.
func (p *PQRoutes) allow(entry *keyEntry) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	b := p.keys[entry.id]
	if b == nil {
		if len(p.keys) >= pqLimiterKeys {
			for id, old := range p.keys {
				if old.fill(now, pqKeyLimit) >= pqKeyLimit.burst {
					delete(p.keys, id)
				}
			}
		}
		b = &tokenBucket{}
		p.keys[entry.id] = b
	}
	if b.fill(now, pqKeyLimit) < 1 || p.global.fill(now, pqGlobalLimit) < 1 {
		return false
	}
	b.tokens--
	p.global.tokens--
	return true
}

// ServeRoute implements RouteHandler.
func (p *PQRoutes) ServeRoute(w http.ResponseWriter, r *http.Request) bool {
	entry := p.ring.lookupPQ(r.URL.Path)
	if entry == nil || r.Method != http.MethodPost || r.TLS == nil || r.URL.RawQuery != "" ||
		!speedAuthorized(entry, r) {
		return p.next != nil && p.next.ServeRoute(w, r)
	}
	// A request on the carrier connection (NEG pqi, DESIGN19 PRIV-1) is padded to pqpsk.PaddedSize, and so is
	// every answer to it, refusals included, so a refusal is not a size distinguisher; the separate connection's
	// (pqr) is not padded. Before the body is read, the announced length says which it is.
	padded := r.ContentLength == pqpsk.PaddedSize
	answer := func(status int, body []byte) bool {
		if padded {
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(status)
			_, _ = w.Write(pqpsk.PadAnswer(body))
			return true
		}
		if body != nil {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return true
	}
	if !p.allow(entry) {
		return answer(http.StatusTooManyRequests, nil)
	}
	release, ok := HoldConnection(r, pqHelperTimeout)
	if !ok {
		return answer(http.StatusServiceUnavailable, nil)
	}
	defer release()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pqpsk.PaddedSize))
	if err != nil {
		return answer(http.StatusBadRequest, nil)
	}
	padded = len(raw) == pqpsk.PaddedSize
	body, _, err := pqpsk.UnpadRequest(raw)
	if err != nil || (len(body) != pqpsk.RotateSize && len(body) != pqpsk.RevertSize) {
		return answer(http.StatusBadRequest, nil)
	}
	ekm, err := r.TLS.ExportKeyingMaterial(pqpsk.ExporterLabel, nil, pqpsk.EKMSize)
	if err != nil {
		return answer(http.StatusServiceUnavailable, nil)
	}
	defer clear(ekm)
	ctx, cancel := context.WithTimeout(r.Context(), pqHelperTimeout)
	defer cancel()
	ct, err := p.helper.PQ(ctx, body, ekm)
	var refusal pqpsk.Refusal
	switch {
	case err == nil:
		if ct == nil {
			ct = []byte{} // a revert's answer: empty, with the content type as a rotation's
		}
		return answer(http.StatusOK, ct)
	case errors.As(err, &refusal) && refusal == "rate":
		return answer(http.StatusTooManyRequests, nil)
	case errors.As(err, &refusal) && (refusal == "proof" || refusal == "unknown"):
		return answer(http.StatusForbidden, nil)
	case errors.As(err, &refusal) && refusal == "format":
		return answer(http.StatusBadRequest, nil)
	default:
		return answer(http.StatusServiceUnavailable, nil)
	}
}
