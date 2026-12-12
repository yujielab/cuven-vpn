package wg

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// A network change that cuts the old path while WireGuard's keys need a handshake (the initiation goes out on the
// dead path) used to wait for WireGuard's 5 s retransmission before any data flowed (TestReconnectSpeedLab
// netchange-rekey: 5003 ms in 10 of 10 runs). The guard resends the initiation on the migrated path.
func TestInitiationResendAfterNetworkChange(t *testing.T) {
	for run := range 3 {
		if took := reconnectSpeedCase(t, "netchange-rekey", false); took > 2*time.Second {
			t.Fatalf("run %d: first data %v after the network change, want well under WireGuard's 5 s retransmission", run+1, took)
		}
	}
}

// A reconnect whose initiation went out with no carrier (the opening scheduler holds it for the new carrier) must not
// get a second copy beside it: two identical initiations reaching wireguard-go together can both be accepted, which
// left client and server on different keypairs for 15 s (9 of 80 wake-rekey and restart-rekey runs before the fix).
// Any resend must also not leave a 5 s tail.
func TestInitiationResendNoDoubleHandshake(t *testing.T) {
	for _, c := range []string{"wake-rekey", "restart-rekey"} {
		for run := range 10 {
			if took := reconnectSpeedCase(t, c, true); took > 2*time.Second {
				t.Fatalf("%s run %d: first data after %v", c, run+1, took)
			}
		}
	}
}

// On a clean path the response comes back before any wait ends: the guard sends no copy.
func TestInitiationResendQuietOnCleanPath(t *testing.T) {
	env := newTestEnv(t, true, 0)
	client := failoverOpen(t, t.Context(), env.cfg)
	for range 5 {
		assertPacketRoundTrip(t, t.Context(), client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	}
	time.Sleep(2 * initiationResendFloor)
	if n := client.mgr.initGuard.resent.Load(); n != 0 {
		t.Fatalf("%d initiations resent on a clean path", n)
	}
}

// With the switch off the tunnel behaves as before: the guard sends nothing.
func TestInitiationResendOff(t *testing.T) {
	was := initiationResend.Load()
	EnableInitiationResend(false)
	t.Cleanup(func() { EnableInitiationResend(was) })
	env := newTestEnv(t, true, 0)
	client := failoverOpen(t, t.Context(), env.cfg)
	assertPacketRoundTrip(t, t.Context(), client, env.server.tun, "192.0.2.2", "198.51.100.8", 1280)
	if n := client.mgr.initGuard.resent.Load(); n != 0 {
		t.Fatalf("%d initiations resent with the switch off", n)
	}
}

func TestIsWireGuardResponse(t *testing.T) {
	msg := make([]byte, wgResponseSize)
	msg[0] = 2
	if !isWireGuardResponse(msg) || isWireGuardResponse(msg[:91]) {
		t.Fatal("response detection")
	}
	msg[0] = 1
	if isWireGuardResponse(msg) {
		t.Fatal("an initiation type read as a response")
	}
}

// Only the response to the pending initiation ends the watch: an answer to an older copy does not.
func TestInitiationGuardMatchesResponse(t *testing.T) {
	m := &carrierManager{closing: make(chan struct{})}
	t.Cleanup(m.stopInitiationGuard)
	initiation := make([]byte, wgInitiationSize)
	initiation[0], initiation[4] = 1, 0xaa
	m.sendInitiation(initiation, sendq.Tag{})
	stale := make([]byte, wgResponseSize)
	stale[0], stale[8] = 2, 0xbb
	m.noteResponse(stale)
	if len(m.initGuard.msg) == 0 {
		t.Fatal("a response to another initiation ended the watch")
	}
	match := make([]byte, wgResponseSize)
	match[0], match[8] = 2, 0xaa
	m.noteResponse(match)
	if len(m.initGuard.msg) != 0 {
		t.Fatal("the matching response did not end the watch")
	}
}
