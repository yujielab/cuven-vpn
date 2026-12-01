package wg

import (
	"bytes"
	"testing"
	"time"
)

// pop returns data before cover, each in order; full queues drop the new
// item; waiting reports data from push until written.
func TestSendQueuePop(t *testing.T) {
	q := newSendQueue(2, 1)
	if !q.pushCover([]byte{0xc0}) || q.pushCover([]byte{0xc1}) {
		t.Fatal("cover queue limit not kept")
	}
	if !q.pushData([]byte{1}) || !q.pushData([]byte{2}) || q.pushData([]byte{3}) {
		t.Fatal("data queue limit not kept")
	}
	done := make(chan struct{})
	var order []byte
	for _, wantCover := range []bool{false, false, true} {
		item, cover, ok := q.pop(done)
		if !ok || cover != wantCover {
			t.Fatalf("pop: %x cover %v ok %v, want cover %v", item, cover, ok, wantCover)
		}
		if !cover && !q.waiting() {
			t.Fatal("data being written is not reported")
		}
		order = append(order, item...)
		q.written()
	}
	if want := []byte{1, 2, 0xc0}; !bytes.Equal(order, want) {
		t.Fatalf("popped %x, want %x", order, want)
	}
	if q.waiting() {
		t.Fatal("waiting reported after everything was written")
	}
	// An empty queue waits for the next item, or for done.
	go func() {
		time.Sleep(10 * time.Millisecond)
		q.pushData([]byte{4})
	}()
	if item, cover, ok := q.pop(done); !ok || cover || !bytes.Equal(item, []byte{4}) {
		t.Fatalf("pop after waiting: %x cover %v ok %v", item, cover, ok)
	}
	close(done)
	if _, _, ok := q.pop(done); ok {
		t.Fatal("pop returned after done closed")
	}
}
