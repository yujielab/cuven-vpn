package wg

import (
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cover"
)

// idleEndCovers drives a 平衡 tunnel past its connect episode into a long
// silence, applies event, and returns the covers sent in the 20 s after it.
func idleEndCovers(t *testing.T, event func(o *clientObfuscation)) int {
	t.Helper()
	o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 7)
	o.receivedData(200, coverTransportMessage(1, 200))
	coverDrive(o, clock, clock.Now().Add(3*time.Minute))
	link.mu.Lock()
	before := len(link.covers)
	link.mu.Unlock()
	event(o)
	coverDrive(o, clock, clock.Now().Add(20*time.Second))
	link.mu.Lock()
	defer link.mu.Unlock()
	return len(link.covers) - before
}

func TestRekeyRaisesNoIdleEnd(t *testing.T) {
	initiation := make([]byte, wgInitiationSize)
	initiation[0] = 1
	response := make([]byte, 92)
	response[0] = 2
	none := idleEndCovers(t, func(*clientObfuscation) {})
	rekey := idleEndCovers(t, func(o *clientObfuscation) {
		o.sentData(len(initiation)+coverOverhead, initiation)
		o.receivedData(len(response)+coverOverhead, response)
		o.sentData(32+coverOverhead, coverKeepaliveMessage())
	})
	data := idleEndCovers(t, func(o *clientObfuscation) {
		o.receivedData(200, coverTransportMessage(2, 200))
	})
	t.Logf("covers in the 20 s after: nothing %d, rekey %d, inner data %d", none, rekey, data)
	if rekey > none+2 {
		t.Fatalf("a rekey during idle started an episode: %d covers, %d without it", rekey, none)
	}
	if data < none+10 {
		t.Fatalf("inner data after idle started no episode: %d covers, %d without it", data, none)
	}
}

// The silence that ends at real data is measured from the last real data, not
// from a rekey in between.
func TestRekeyKeepsSilence(t *testing.T) {
	o, _, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 7)
	o.receivedData(200, coverTransportMessage(1, 200))
	last := o.lastReal.Load()
	clock.mu.Lock()
	clock.now = clock.now.Add(2 * time.Minute)
	clock.mu.Unlock()
	initiation := make([]byte, wgInitiationSize)
	initiation[0] = 1
	o.sentData(len(initiation)+coverOverhead, initiation)
	if got := o.lastReal.Load(); got != last {
		t.Fatalf("a handshake moved the last real data from %d to %d", last, got)
	}
}
