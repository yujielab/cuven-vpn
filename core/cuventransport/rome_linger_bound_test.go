package cuventransport

import (
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// Review item 4: finished flows that wait for a last ROME_FLOW_ACK that never comes (each holds at least one pooled
// buffer) are bounded per session like open ones, by the user's flow limit: beyond it a finished flow is released at
// once, so a client that finishes flows faster than they linger cannot grow the relay's memory without bound.
func TestRomeLingeringFlowsBounded(t *testing.T) {
	const limit = 3
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second, finishLinger: time.Minute},
		u.line("flows="+strconv.Itoa(limit)))
	c := f.dialQ(t)
	_, _, auth, _, _ := openSessionQ(t, c, u)
	source := helloSource(t)
	for i := range 3 * limit {
		req := flowRequest(source, auth)
		req.Header.Set(rome.HeaderFlow, strconv.Itoa(2*i+1))
		flow, rsp := c.request(t, req)
		if rsp.StatusCode != http.StatusOK {
			t.Fatalf("flow %d: %d (%s)", i, rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
		}
		if got, err := io.ReadAll(flow); err != nil || string(got) != "hello" {
			t.Fatalf("flow %d: %q %v", i, got, err)
		}
		_ = flow.Close() // finished both ways; no acknowledgement follows
		deadline := time.Now().Add(2 * time.Second)
		for {
			n := resumableFlows(f.server)
			if n <= limit && n >= min(i+1, limit) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("after %d finished flows the session keeps %d, want at most %d", i+1, n, limit)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if n := resumableFlows(f.server); n != limit {
		t.Fatalf("the session keeps %d finished flows, want %d", n, limit)
	}
}
