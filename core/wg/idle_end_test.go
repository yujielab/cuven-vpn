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
	received := idleEndCovers(t, func(o *clientObfuscation) {
		o.receivedData(200, coverTransportMessage(2, 200))
	})
	sent := idleEndCovers(t, func(o *clientObfuscation) {
		msg := coverTransportMessage(3, 200)
		o.sentData(len(msg)+coverOverhead, msg)
	})
	t.Logf("covers in the 20 s after: nothing %d, rekey %d, inner data received %d, sent %d", none, rekey, received, sent)
	if rekey > none+2 {
		t.Fatalf("a rekey during idle started an episode: %d covers, %d without it", rekey, none)
	}
	if received < none+10 || sent < none+10 {
		t.Fatalf("inner data after idle started no episode: received %d, sent %d covers, %d without it", received, sent, none)
	}
}

// The first real data after the connect episode is not an idle end: the silence starts at the first carrier, not
// at the tunnel's creation, so a slow dial and handshake do not stack a second episode on the connect one (review).
func TestFirstDataAfterSlowConnect(t *testing.T) {
	covers := func(data bool) int {
		o, link, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 7)
		clock.mu.Lock()
		clock.now = clock.now.Add(20 * time.Second) // Dial and handshake.
		clock.mu.Unlock()
		o.carrierUp(false)
		coverDrive(o, clock, clock.Now().Add(time.Second))
		if data {
			o.receivedData(200, coverTransportMessage(1, 200))
		}
		coverDrive(o, clock, clock.Now().Add(20*time.Second))
		link.mu.Lock()
		defer link.mu.Unlock()
		return len(link.covers)
	}
	none, data := covers(false), covers(true)
	t.Logf("covers in the first 21 s: no data %d, data at 1 s %d", none, data)
	// An after-idle episode here replaces the connect episode's schedule, so it shows as a different count.
	if data > none+2 || data < none-2 {
		t.Fatalf("the first data after a slow connect started an after-idle episode: %d covers, %d without it", data, none)
	}
}

// The silence that ends at real data is measured from the last real data, not
// from a rekey in between.
func TestRekeyKeepsSilence(t *testing.T) {
	o, _, clock := coverSetup(t, cover.Balanced, nil, CarrierHTTPS3, cover.Balanced, 7)
	clock.mu.Lock()
	clock.now = clock.now.Add(time.Minute)
	clock.mu.Unlock()
	o.receivedData(200, coverTransportMessage(1, 200))
	last := o.lastReal.Load()
	if last == 1 {
		t.Fatal("inner data did not move the last real data")
	}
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
