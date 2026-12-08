package wg

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// dropFirstResponses loses the first n handshake responses the client receives, as a lossy path loses the
// DATAGRAM that carries one between the relay and the client.
func dropFirstResponses(t *testing.T, n int) {
	var mu sync.Mutex
	testDropReceived = func(payload []byte) bool {
		if !isWireGuardResponse(payload) {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		if n == 0 {
			return false
		}
		n--
		return true
	}
	t.Cleanup(func() { testDropReceived = nil })
}

// coldConnectLosingResponse opens a client whose first handshake response is lost on the way to it and returns the
// time from the start of Open to the first inner packet at the server.
func coldConnectLosingResponse(t *testing.T, replay bool) time.Duration {
	was := cuventransport.HandshakeReplay.Load()
	cuventransport.HandshakeReplay.Store(replay)
	t.Cleanup(func() { cuventransport.HandshakeReplay.Store(was) })
	env := newTestEnv(t, true, 0)
	dropFirstResponses(t, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	start := time.Now()
	client, err := Open(ctx, env.cfg, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	return reconnectSpeedFirstData(t, ctx, client, env, start)
}

// The cold connect of 5.4 s at 3 % loss (one in 30, latency track): the server's handshake response is lost, the
// client's resent initiation is byte-identical and the server drops it as a replay, so the client waits for
// WireGuard's 5 s retransmission. With the relay's -handshake-replay the relay answers the resent initiation with the
// response it kept, one resend wait (≥ 250 ms) later.
func TestHandshakeReplayAfterLostResponse(t *testing.T) {
	before := cuventransport.HandshakeReplays.Load()
	took := coldConnectLosingResponse(t, true)
	t.Logf("replay on: first data %v after the start, replays %d", took, cuventransport.HandshakeReplays.Load()-before)
	if took > 2*time.Second {
		t.Fatalf("first data %v after a lost handshake response, want well under WireGuard's 5 s", took)
	}
	if cuventransport.HandshakeReplays.Load() == before {
		t.Fatal("the relay replayed no response")
	}
}

// Without the switch the lost response costs WireGuard's 5 s (bug #4 reproduced in-process).
func TestHandshakeReplayOffWaitsForRekey(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for WireGuard's 5 s retransmission")
	}
	took := coldConnectLosingResponse(t, false)
	t.Logf("replay off: first data %v after the start", took)
	if took < 4*time.Second {
		t.Fatalf("first data %v: the lost response did not cost WireGuard's retransmission (is the test dropping it?)", took)
	}
}
