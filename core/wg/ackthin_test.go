package wg

import (
	"encoding/binary"
	"sync"
	"testing"
	"time"
)

func ack4(ack uint32) []byte {
	p := tcp4(0x10, 0)
	binary.BigEndian.PutUint32(p[28:32], ack)
	return p
}

func TestACKThinning(t *testing.T) {
	var a ackThin
	var mu sync.Mutex
	var late [][]byte
	inject := func(p []byte) error { mu.Lock(); late = append(late, p); mu.Unlock(); return nil }
	if out := a.filter(ack4(100), inject); len(out) != 0 {
		t.Fatal("first ACK not held")
	}
	if out := a.filter(ack4(200), inject); len(out) != 1 {
		t.Fatal("second ACK not sent")
	}
	if out := a.filter(ack4(200), inject); len(out) != 1 {
		t.Fatal("duplicate ACK held")
	}
	if out := a.filter(ack4(300), inject); len(out) != 0 {
		t.Fatal("third ACK not held")
	}
	time.Sleep(4 * ackThinHold)
	mu.Lock()
	defer mu.Unlock()
	if len(late) != 1 || binary.BigEndian.Uint32(late[0][28:32]) != 300 {
		t.Fatalf("held ACK not flushed: %d", len(late))
	}
}
