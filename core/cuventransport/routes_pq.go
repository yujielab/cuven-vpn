package cuventransport

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// DESIGN15 I12b on the relay (WP-PQ, 实验性): the post-quantum pre-shared key rotation route. A client that holds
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

// PQRoutes serves the rotation route of every key of ring through helper, and offers every other request to
// next (nil: none, the decoy answers).
type PQRoutes struct {
	ring   *KeyRing
	helper pqpsk.Helper
	next   RouteHandler
}

// NewPQRoutes returns the routes, or next itself when helper is nil.
func NewPQRoutes(ring *KeyRing, helper pqpsk.Helper, next RouteHandler) RouteHandler {
	if ring == nil || helper == nil {
		return next
	}
	return &PQRoutes{ring: ring, helper: helper, next: next}
}

// ServeRoute implements RouteHandler.
func (p *PQRoutes) ServeRoute(w http.ResponseWriter, r *http.Request) bool {
	entry := p.ring.lookupPQ(r.URL.Path)
	if entry == nil || r.Method != http.MethodPost || r.TLS == nil || r.URL.RawQuery != "" ||
		!speedAuthorized(entry, r) {
		return p.next != nil && p.next.ServeRoute(w, r)
	}
	release, ok := HoldConnection(r, pqHelperTimeout)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	defer release()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, pqpsk.RotateSize))
	if err != nil || (len(body) != pqpsk.RotateSize && len(body) != pqpsk.RevertSize) {
		w.WriteHeader(http.StatusBadRequest)
		return true
	}
	ekm, err := r.TLS.ExportKeyingMaterial(pqpsk.ExporterLabel, nil, pqpsk.EKMSize)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	}
	defer clear(ekm)
	ctx, cancel := context.WithTimeout(r.Context(), pqHelperTimeout)
	defer cancel()
	ct, err := p.helper.PQ(ctx, body, ekm)
	var refusal pqpsk.Refusal
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ct)
	case errors.As(err, &refusal) && refusal == "rate":
		w.WriteHeader(http.StatusTooManyRequests)
	case errors.As(err, &refusal) && (refusal == "proof" || refusal == "unknown"):
		w.WriteHeader(http.StatusForbidden)
	case errors.As(err, &refusal) && refusal == "format":
		w.WriteHeader(http.StatusBadRequest)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	return true
}
