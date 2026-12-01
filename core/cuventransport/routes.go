package cuventransport

import (
	"net/http"
	"time"
)

// RouteHandler serves the relay's own endpoints other than the carriers, such
// as device enrollment. ServeRoute decides from the request line and headers
// alone, before reading the body, and returns false to leave the request to
// the decoy.
type RouteHandler interface {
	ServeRoute(w http.ResponseWriter, r *http.Request) bool
}

// HoldConnection marks the connection carrying r as busy with a relay
// endpoint: until release is called or max (at most 10 s) passes, the
// pre-auth rules neither close nor evict it. ok is false when this
// connection's IP bucket already holds one, or the relay holds 8; the caller
// then answers 503. On TCP connections it does nothing and returns ok.
func HoldConnection(r *http.Request, max time.Duration) (release func(), ok bool) {
	slot, _ := r.Context().Value(https3SlotKey{}).(*https3Slot)
	if slot == nil {
		return func() {}, true
	}
	return slot.hold(time.Now(), max)
}
