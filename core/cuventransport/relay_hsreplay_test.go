package cuventransport

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func testInitiation(sender uint32, stamp byte) []byte {
	m := make([]byte, wgInitiationSize)
	binary.LittleEndian.PutUint32(m, wgMessageInitiation)
	binary.LittleEndian.PutUint32(m[4:], sender)
	m[20] = stamp
	return m
}

func testResponse(sender, receiver uint32) []byte {
	m := make([]byte, wgResponseSize)
	binary.LittleEndian.PutUint32(m, wgMessageResponse)
	binary.LittleEndian.PutUint32(m[4:], sender)
	binary.LittleEndian.PutUint32(m[8:], receiver)
	return m
}

func TestHandshakeReplayRules(t *testing.T) {
	now := time.Unix(1000, 0)
	r := &handshakeReplay{now: func() time.Time { return now }}
	init1 := testInitiation(7, 1)
	if r.upstream(init1) != nil {
		t.Fatal("a first initiation was answered from memory")
	}
	// A resend before any response: forwarded.
	if r.upstream(init1) != nil {
		t.Fatal("a resend before the response was answered from memory")
	}
	// A response to another initiation is not kept.
	r.downstream(testResponse(9, 8))
	if r.upstream(init1) != nil {
		t.Fatal("a response to another initiation was replayed")
	}
	resp := testResponse(9, 7)
	r.downstream(resp)
	if got := r.upstream(init1); !bytes.Equal(got, resp) {
		t.Fatalf("resend after the response: got %x, want the response", got)
	}
	// A different initiation (WireGuard's fresh one) replaces the memory and is forwarded.
	init2 := testInitiation(7, 2)
	if r.upstream(init2) != nil {
		t.Fatal("a fresh initiation was answered with the old response")
	}
	if r.upstream(init2) != nil {
		t.Fatal("the old response survived a fresh initiation")
	}
	// The window: a resend after it is forwarded.
	r.downstream(testResponse(10, 7))
	now = now.Add(HandshakeReplayWindow)
	if r.upstream(init2) != nil {
		t.Fatal("a resend after the window was answered from memory")
	}
	// Transport data and sizes other than WireGuard's are ignored.
	if r.upstream(make([]byte, 32)) != nil {
		t.Fatal("non-initiation answered")
	}
}

func TestHandshakeReplayOffByDefault(t *testing.T) {
	if HandshakeReplay.Load() {
		t.Fatal("-handshake-replay on by default")
	}
	var r *handshakeReplay = newHandshakeReplay()
	if r != nil {
		t.Fatal("a session kept handshake memory with the switch off")
	}
	r.downstream(testResponse(1, 2)) // nil-safe
	if r.upstream(testInitiation(2, 0)) != nil {
		t.Fatal("nil memory answered")
	}
}

// The memory is one session's (a local of runSession, which only an authorized carrier session reaches): another
// session, even of the same key and with the same initiation bytes, is never answered from it, and it holds one
// initiation and one response at most.
func TestHandshakeReplayPerSession(t *testing.T) {
	HandshakeReplay.Store(true)
	t.Cleanup(func() { HandshakeReplay.Store(false) })
	a, b := newHandshakeReplay(), newHandshakeReplay()
	init1 := testInitiation(3, 1)
	a.upstream(init1)
	a.downstream(testResponse(4, 3))
	if b.upstream(init1) != nil {
		t.Fatal("a session was answered from another session's memory")
	}
	if a.upstream(init1) == nil {
		t.Fatal("the session's own resend was not answered")
	}
	// A second initiation replaces the first: never more than one of each.
	a.upstream(testInitiation(3, 2))
	if a.response != nil || !a.held {
		t.Fatal("memory beyond one initiation and its response")
	}
}
