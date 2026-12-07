package wg

import (
	"encoding/binary"
	"testing"
)

func tcp4(flags byte, payload int) []byte {
	p := make([]byte, 40+payload)
	p[0], p[9] = 0x45, 6
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	copy(p[12:20], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	binary.BigEndian.PutUint16(p[20:22], 40000)
	binary.BigEndian.PutUint16(p[22:24], 443)
	p[32], p[33] = 5<<4, flags
	return p
}

func TestFlowStartPads(t *testing.T) {
	var f flowStart
	if got := f.pad(tcp4(0x02, 0), 1280); len(got) != 40 {
		t.Fatalf("SYN padded to %d", len(got))
	}
	for i := range flowStartPackets {
		if got := f.pad(tcp4(0x18, 300), 1280); len(got) != 1280 {
			t.Fatalf("data packet %d not padded (%d)", i, len(got))
		}
	}
	if got := f.pad(tcp4(0x18, 300), 1280); len(got) != 340 {
		t.Fatalf("packet after the first %d padded", flowStartPackets)
	}
	if got := f.pad(tcp4(0x10, 0), 1280); len(got) != 40 {
		t.Fatal("pure ACK padded")
	}
}
