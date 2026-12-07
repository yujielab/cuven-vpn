package mobile

import (
	"bytes"
	"testing"
)

// One 快速恢复连接 relay in wg's export format: version 1, kind 3, key "r", no ticket, no state.
var earlyOnly = []byte{1, 3, 0, 1, 'r', 0, 0, 0, 0}

// TestSessionTicketsAreBoundToTheirProfile: an export comes back only into the profile it came from, is used once,
// and never in 高安全模式.
func TestSessionTicketsAreBoundToTheirProfile(t *testing.T) {
	a := cachesFor("test/tickets", []byte("relay-a"), secretDigest("key-a"))
	b := cachesFor("test/tickets", []byte("relay-a"), secretDigest("key-b")) // the relay key changed

	var e Engine
	if e.SessionTickets() != nil {
		t.Fatal("no start: nothing to export")
	}
	e.SetSessionTickets(append(append([]byte{}, a.key[:]...), earlyOnly...))
	e.useTicketCaches(b, false)
	if e.SessionTickets() != nil {
		t.Fatal("another profile's export was imported")
	}
	e.useTicketCaches(a, false)
	if e.SessionTickets() != nil {
		t.Fatal("the pending export is used once, at the start after it was set")
	}

	var f Engine
	export := append(append([]byte{}, a.key[:]...), earlyOnly...)
	f.SetSessionTickets(export)
	f.useTicketCaches(a, false)
	got := f.SessionTickets()
	if !bytes.Equal(got, export) {
		t.Fatalf("round trip: %x, want %x", got, export)
	}

	var high Engine
	high.SetSessionTickets(export)
	high.useTicketCaches(a, true)
	if high.SessionTickets() != nil {
		t.Fatal("高安全模式 exports nothing")
	}
}
