package cuventransport

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

type pqTestHelper struct {
	calls atomic.Int32
	err   error
}

func (h *pqTestHelper) PQ(_ context.Context, body, ekm []byte) ([]byte, error) {
	h.calls.Add(1)
	if len(ekm) != pqpsk.EKMSize || (len(body) != pqpsk.RotateSize && len(body) != pqpsk.RevertSize) {
		return nil, pqpsk.Refusal("format")
	}
	if h.err != nil {
		return nil, h.err
	}
	return bytes.Repeat([]byte{5}, pqpsk.CTSize), nil
}

// TestPQRoutes: only an authorized POST of a well-formed body on a key's rotation path reaches the helper; every
// other request gets what a relay without rotation gives (the decoy's 404).
func TestPQRoutes(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	ring, err := NewKeyRing([][]byte{key})
	if err != nil {
		t.Fatal(err)
	}
	helper := &pqTestHelper{}
	f := tcpStartRelay(t, RelayConfig{KeyRing: ring}, HTTPS3Options{Routes: NewPQRoutes(ring, helper, nil)})
	revert := append([]byte{pqpsk.OpRevert}, make([]byte, pqpsk.RevertSize-1)...)
	var lastAnswer int
	send := func(path string, authorized bool, body []byte) int {
		client := f.dialTCP(t)
		header := http.Header{}
		if authorized {
			// The carrier's bearer, without the carrier's capsule header.
			header.Set("Authorization", client.carrierHeader(t, key, "").Get("Authorization"))
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://relay.test"+path,
			bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header = header
		response, err := client.http.RoundTrip(request)
		if err != nil {
			t.Fatal(err)
		}
		answer, _ := io.ReadAll(response.Body)
		lastAnswer = len(answer)
		response.Body.Close()
		return response.StatusCode
	}
	path := PQPathForKey(key)
	if code := send(path, true, revert); code != http.StatusOK || helper.calls.Load() != 1 {
		t.Fatalf("authorized revert: HTTP %d, %d calls", code, helper.calls.Load())
	}
	for name, c := range map[string]struct {
		path       string
		authorized bool
	}{"no bearer": {path, false}, "other path": {PQPathForKey(bytes.Repeat([]byte{8}, KeySize)), true}} {
		if code := send(c.path, c.authorized, revert); code != http.StatusNotFound {
			t.Fatalf("%s: HTTP %d", name, code)
		}
	}
	if code := send(path, true, revert[:10]); code != http.StatusBadRequest {
		t.Fatalf("short body: HTTP %d", code)
	}
	if helper.calls.Load() != 1 {
		t.Fatalf("%d helper calls", helper.calls.Load())
	}
	// PRIV-1: a padded request (on the carrier connection) reaches the helper unpadded and gets a padded answer;
	// an unpadded one keeps its plain answer; padding that is not zero is refused.
	rotate := append([]byte{pqpsk.OpRotate}, make([]byte, pqpsk.RotateSize-1)...)
	if code := send(path, true, pqpsk.PadRequest(rotate)); code != http.StatusOK || lastAnswer != pqpsk.PaddedSize {
		t.Fatalf("padded rotation: HTTP %d, %d bytes", code, lastAnswer)
	}
	if code := send(path, true, pqpsk.PadRequest(revert)); code != http.StatusOK || lastAnswer != pqpsk.PaddedSize {
		t.Fatalf("padded revert: HTTP %d, %d bytes", code, lastAnswer)
	}
	if code := send(path, true, rotate); code != http.StatusOK || lastAnswer != pqpsk.CTSize {
		t.Fatalf("unpadded rotation: HTTP %d, %d bytes", code, lastAnswer)
	}
	bad := pqpsk.PadRequest(revert)
	bad[pqpsk.PaddedSize-1] = 1
	if code := send(path, true, bad); code != http.StatusBadRequest || lastAnswer != pqpsk.PaddedSize {
		t.Fatalf("non-zero padding: HTTP %d with %d bytes", code, lastAnswer)
	}
	// The three valid requests reached the helper; the one with non-zero padding did not.
	if helper.calls.Load() != 4 {
		t.Fatalf("%d helper calls, want 4", helper.calls.Load())
	}
	for err, want := range map[error]int{pqpsk.Refusal("rate"): http.StatusTooManyRequests,
		pqpsk.Refusal("proof"): http.StatusForbidden, pqpsk.ErrUnavailable: http.StatusServiceUnavailable} {
		helper.err = err
		if code := send(path, true, revert); code != want || lastAnswer != 0 {
			t.Fatalf("%v: HTTP %d with %d bytes, want %d and none", err, code, lastAnswer, want)
		}
		// PRIV-1: a refusal of a padded request is padded too, so it is not a size distinguisher.
		if code := send(path, true, pqpsk.PadRequest(revert)); code != want || lastAnswer != pqpsk.PaddedSize {
			t.Fatalf("%v, padded: HTTP %d with %d bytes, want %d and %d", err, code, lastAnswer, want, pqpsk.PaddedSize)
		}
	}
	// R1: a refusal sent before the body is read (the key's limiter) is padded too, by the announced length. Exhaust
	// the limiter with padded requests: the 429 carries PaddedSize bytes.
	helper.err = nil
	limited := false
	for range int(pqKeyLimit.burst) + 5 {
		code := send(path, true, pqpsk.PadRequest(revert))
		if code == http.StatusTooManyRequests {
			if lastAnswer != pqpsk.PaddedSize {
				t.Fatalf("pre-body 429 to a padded request: %d bytes, want %d", lastAnswer, pqpsk.PaddedSize)
			}
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("the limiter never refused")
	}
	if code := send(path, true, revert); code != http.StatusTooManyRequests || lastAnswer != 0 {
		t.Fatalf("pre-body 429 to an unpadded request: HTTP %d with %d bytes, want 429 and none", code, lastAnswer)
	}
}

// TestPQRoutesLimit: each relay key has its own allowance, refilled over time, within a global one.
func TestPQRoutesLimit(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	p := &PQRoutes{now: func() time.Time { return now }, keys: map[uint64]*tokenBucket{}}
	a, b := &keyEntry{id: 1}, &keyEntry{id: 2}
	for i := range int(pqKeyLimit.burst) {
		if !p.allow(a) {
			t.Fatalf("request %d within the burst refused", i)
		}
	}
	if p.allow(a) {
		t.Fatal("request past the key's burst allowed")
	}
	if !p.allow(b) {
		t.Fatal("another key shares the first key's allowance")
	}
	now = now.Add(10 * time.Second)
	if !p.allow(a) {
		t.Fatal("no token after refill")
	}
	// The global bucket bounds all keys together.
	for id := uint64(3); ; id++ {
		if !p.allow(&keyEntry{id: id}) {
			break
		}
		if id > 1000 {
			t.Fatal("no global bound")
		}
	}
	if len(p.keys) > pqLimiterKeys {
		t.Fatalf("%d buckets kept", len(p.keys))
	}
}
