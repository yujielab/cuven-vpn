package cuventransport

import (
	"bytes"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// TestSendConnectUDPCapsule: an envelope that fits a datagram still goes as a capsule the parser reads back; a
// blocked stream drops it without an error.
func TestSendConnectUDPCapsule(t *testing.T) {
	envelope := bytes.Repeat([]byte{0x39}, 900)
	stream := &sizedDatagramWriter{limit: 1200}
	if path, err := SendConnectUDPCapsule(stream, envelope); path != SentCapsule || err != nil {
		t.Fatalf("path %v, err %v", path, err)
	}
	if len(stream.datagram) != 0 {
		t.Fatal("a datagram was sent")
	}
	got, err := ReadConnectUDPCapsule(http3.NewCapsuleParser(bytes.NewReader(stream.Bytes())), make([]byte, MaxDatagramSize))
	if err != nil || !bytes.Equal(got, envelope) {
		t.Fatalf("capsule payload lost: %v", err)
	}
	blocked := &sizedDatagramWriter{limit: 1200, blocked: true}
	if path, err := SendConnectUDPCapsule(blocked, envelope); path != DroppedCapsule || err != nil {
		t.Fatalf("blocked: path %v, err %v", path, err)
	}
	if _, err := SendConnectUDPCapsule(stream, nil); err == nil {
		t.Fatal("an empty envelope was sent")
	}
}

// TestLossyMeter: off by default (nil meter); on, it turns reliable once the measured loss passes the threshold
// and back only below half of it, sampling at most once per interval and only with enough packets.
func TestLossyMeter(t *testing.T) {
	old := lossyCapsuleThreshold
	t.Cleanup(func() { lossyCapsuleThreshold = old })
	SetLossyCapsule(0)
	var off *LossyMeter = NewLossyMeter()
	if off != nil || off.Reliable(time.Now(), nil) {
		t.Fatal("the switch is off but the meter is not")
	}
	if parseLossyCapsule("3") != 0.03 || parseLossyCapsule("") != 0 || parseLossyCapsule("60") != 0 || parseLossyCapsule("-1") != 0 {
		t.Fatal("parseLossyCapsule")
	}
	SetLossyCapsule(0.03)
	m := NewLossyMeter()
	var sent, lost uint64
	stats := func() (uint64, uint64) { return sent, lost }
	now := time.Unix(1000, 0)
	step := func(dsent, dlost uint64) bool {
		sent, lost = sent+dsent, lost+dlost
		now = now.Add(lossyMeterInterval)
		return m.Reliable(now, stats)
	}
	if !step(0, 0) { // the first read only primes the counts; a new meter starts reliable
		t.Fatal("not reliable before a sample")
	}
	if step(100, 1) {
		t.Fatal("a first sample of 1 % loss kept it on")
	}
	reliable := false
	for range 20 {
		reliable = step(100, 10)
	}
	if !reliable {
		t.Fatal("10 % loss did not turn it on")
	}
	if !m.Reliable(now.Add(time.Millisecond), func() (uint64, uint64) { panic("read within the interval") }) {
		t.Fatal("state changed within the interval")
	}
	if !step(5, 0) { // too few packets: no sample, the state holds
		t.Fatal("a short window changed the state")
	}
	for range 3 {
		if !step(100, 2) { // 2 %: between half the threshold and the threshold, it stays on
			t.Fatal("turned off above half the threshold")
		}
	}
	SetLossyCapsuleMin(1200)
	t.Cleanup(func() { SetLossyCapsuleMin(0) })
	scoped := NewLossyMeter()
	if scoped.ReliableFor(1000, now, stats) || !scoped.ReliableFor(1300, now, stats) {
		t.Fatal("the size scope: a 1000 B envelope must stay a datagram, a 1300 B one go reliable (a new meter)")
	}
	for range 30 {
		reliable = step(100, 0)
	}
	if reliable {
		t.Fatal("a clean path did not turn it off")
	}
}
