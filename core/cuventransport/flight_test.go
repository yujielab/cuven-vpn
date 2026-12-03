package cuventransport

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func TestCoalescedInitiation(t *testing.T) {
	msg := bytes.Repeat([]byte{9}, wgInitiationLen)
	binary.LittleEndian.PutUint32(msg, 1)
	if !IsCoalescedInitiation(msg) {
		t.Fatal("initiation not recognised")
	}
	binary.LittleEndian.PutUint32(msg, 4)
	if IsCoalescedInitiation(msg) || IsCoalescedInitiation(msg[:100]) {
		t.Fatal("other message taken for an initiation")
	}
}

func TestHoldFlightIsBounded(t *testing.T) {
	if HoldFlight(context.Background(), nil) {
		t.Fatal("nil ready held")
	}
	ready := make(chan struct{})
	start := time.Now()
	if HoldFlight(context.Background(), ready) {
		t.Fatal("not ready reported ready")
	}
	if waited := time.Since(start); waited < FlightHoldMax || waited > FlightHoldMax+50*time.Millisecond {
		t.Fatalf("held %v", waited)
	}
	close(ready)
	if !HoldFlight(context.Background(), ready) {
		t.Fatal("ready not seen")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if HoldFlight(ctx, make(chan struct{})) {
		t.Fatal("cancelled hold reported ready")
	}
}
