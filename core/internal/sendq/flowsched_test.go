package sendq

import (
	"testing"
	"time"
)

// TestFairNewFlowNotBehindBulk: a new flow's item and a flow start leave before a bulk flow's backlog.
func TestFairNewFlowNotBehindBulk(t *testing.T) {
	q := New(256, 8)
	now := time.Unix(0, 0)
	q.SetClock(func() time.Time { return now })
	q.SetFair(true)
	for range 100 {
		q.PushDataTagged(make([]byte, 1400), false, Tag{Flow: 1})
	}
	q.PushDataTagged([]byte("request"), false, Tag{Flow: 2})
	q.PushDataTagged([]byte("syn"), false, Tag{Flow: 3, Start: true})
	done := make(chan struct{})
	first, _, _ := q.Pop(done)
	if string(first) != "syn" {
		t.Fatalf("first = %q, want the flow start", first)
	}
	for i := range 3 {
		data, _, _ := q.Pop(done)
		if string(data) == "request" {
			return
		}
		_ = i
	}
	t.Fatal("the new flow's item waited behind the bulk flow")
}

// TestStartNeverCoDelDropped: in FIFO mode a flow start survives a standing queue and is admitted past a full one.
func TestStartNeverCoDelDropped(t *testing.T) {
	q := New(4, 1)
	now := time.Unix(0, 0)
	q.SetClock(func() time.Time { return now })
	for range 4 {
		q.PushData(make([]byte, 100))
	}
	if q.PushData([]byte("x")) {
		t.Fatal("a full queue admitted a bulk item")
	}
	if !q.PushDataTagged([]byte("syn"), false, Tag{Start: true}) {
		t.Fatal("a full queue refused a flow start")
	}
	now = now.Add(5 * time.Second)
	done := make(chan struct{})
	got := false
	for q.DataQueued() > 0 {
		data, _, _ := q.Pop(done)
		got = got || string(data) == "syn"
	}
	if !got {
		t.Fatal("CoDel dropped the flow start")
	}
}
