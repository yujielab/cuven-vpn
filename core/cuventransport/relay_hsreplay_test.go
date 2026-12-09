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


func testMemory(replay bool, now *time.Time) *handshakeReplay {
	return &handshakeReplay{now: func() time.Time { return *now }, replay: replay}
}

// The duplicate rule (on by default): an unanswered byte-identical copy within the window is dropped; after the
// window, or once answered, it is not.
func TestDuplicateInitiationRules(t *testing.T) {
	now := time.Unix(1000, 0)
	r := testMemory(false, &now)
	init1 := testInitiation(7, 1)
	if resp, drop := r.upstream(init1); resp != nil || drop {
		t.Fatal("a first initiation was not forwarded")
	}
	before := DuplicateInitiationsDropped.Load()
	now = now.Add(time.Millisecond)
	if _, drop := r.upstream(init1); !drop {
		t.Fatal("an unanswered copy 1 ms later was forwarded")
	}
	if DuplicateInitiationsDropped.Load() != before+1 {
		t.Fatal("the drop was not counted")
	}
	// Another initiation (WireGuard's fresh one) is forwarded at once.
	if _, drop := r.upstream(testInitiation(7, 2)); drop {
		t.Fatal("a fresh initiation was dropped")
	}
	// A copy after the window, still unanswered, is forwarded (the first may never have reached the server).
	now = now.Add(DuplicateInitiationWindow)
	if _, drop := r.upstream(testInitiation(7, 2)); drop {
		t.Fatal("an unanswered copy after the window was dropped")
	}
	// Answered: the copy is forwarded (the server drops it as a replay); without -handshake-replay nothing is replayed.
	r.downstream(testResponse(9, 7))
	now = now.Add(time.Millisecond)
	if resp, drop := r.upstream(testInitiation(7, 2)); resp != nil || drop {
		t.Fatalf("answered copy without replay: response %v drop %v", resp != nil, drop)
	}
	// Transport data and other sizes are never touched.
	if resp, drop := r.upstream(make([]byte, 32)); resp != nil || drop {
		t.Fatal("non-initiation touched")
	}
}

// -handshake-replay: a resend of the answered initiation is answered from memory, within its window only; a
// response to another initiation is never kept.
func TestHandshakeReplayRules(t *testing.T) {
	now := time.Unix(1000, 0)
	r := testMemory(true, &now)
	init1 := testInitiation(7, 1)
	r.upstream(init1)
	r.downstream(testResponse(9, 8)) // another initiation's
	now = now.Add(DuplicateInitiationWindow)
	if resp, _ := r.upstream(init1); resp != nil {
		t.Fatal("a response to another initiation was replayed")
	}
	resp := testResponse(9, 7)
	r.downstream(resp)
	if got, drop := r.upstream(init1); !bytes.Equal(got, resp) || drop {
		t.Fatalf("resend after the response: got %x drop %v, want the response", got, drop)
	}
	init2 := testInitiation(7, 2)
	if got, _ := r.upstream(init2); got != nil {
		t.Fatal("a fresh initiation was answered with the old response")
	}
	r.downstream(testResponse(10, 7))
	now = now.Add(HandshakeReplayWindow)
	if got, _ := r.upstream(init2); got != nil {
		t.Fatal("a resend after the window was answered from memory")
	}
}

// The memory is per session (a local of runSession): another session's identical initiation is neither dropped
// nor answered from it, and it holds one initiation and one response at most.
func TestHandshakeReplayPerSession(t *testing.T) {
	now := time.Unix(1000, 0)
	a, b := testMemory(true, &now), testMemory(true, &now)
	init1 := testInitiation(3, 1)
	a.upstream(init1)
	a.downstream(testResponse(4, 3))
	if resp, drop := b.upstream(init1); resp != nil || drop {
		t.Fatal("a session was answered or filtered from another session's memory")
	}
	if resp, _ := a.upstream(init1); resp == nil {
		t.Fatal("the session's own resend was not answered")
	}
	a.upstream(testInitiation(3, 2))
	if a.response != nil || !a.held {
		t.Fatal("memory beyond one initiation and its response")
	}
}

func TestHandshakeMemoryDefaults(t *testing.T) {
	if HandshakeReplay.Load() {
		t.Fatal("-handshake-replay on by default")
	}
	if r := newHandshakeReplay(); r == nil || r.replay {
		t.Fatal("a session has no duplicate filter, or replays with the switch off")
	}
	var r *handshakeReplay
	r.downstream(testResponse(1, 2)) // nil-safe
	if resp, drop := r.upstream(testInitiation(2, 0)); resp != nil || drop {
		t.Fatal("nil memory acted")
	}
}
