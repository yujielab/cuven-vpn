package sendq

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestPopSomeSharesOneQueue: several writers on one queue take every item exactly once, each batch in queue order,
// and a writer that leaves items behind wakes another (no item waits for the next push).
func TestPopSomeSharesOneQueue(t *testing.T) {
	q := New(4096, 4)
	q.SetClock(func() time.Time { return time.Unix(0, 0) }) // no CoDel drops
	done := make(chan struct{})
	const n = 3000
	var mu sync.Mutex
	seen := make([]int, n)
	order := make([]int, 0, n)
	var writers sync.WaitGroup
	for range 4 {
		writers.Go(func() {
			for {
				var batch []int
				if !q.PopSome(done, nil, func(data []byte, cover bool) bool {
					if cover {
						t.Error("cover taken while data waited")
					}
					v := int(data[0])<<8 | int(data[1])
					// take runs under the queue's lock: this is the queue's order across writers.
					order = append(order, v)
					batch = append(batch, v)
					return len(batch) < 3
				}) {
					return
				}
				mu.Lock()
				for _, v := range batch {
					seen[v]++
				}
				mu.Unlock()
				q.Written()
			}
		})
	}
	for i := range n {
		for !q.PushData([]byte{byte(i >> 8), byte(i)}) {
			time.Sleep(time.Millisecond)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for q.Waiting() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	// Nothing more is pushed: what is left must still drain (the wake-up was passed on).
	time.Sleep(20 * time.Millisecond)
	close(done)
	writers.Wait()
	for i, c := range seen {
		if c != 1 {
			t.Fatalf("item %d taken %d times", i, c)
		}
	}
	for i, v := range order {
		if v != i {
			t.Fatalf("position %d left the queue as %d", i, v)
		}
	}
}

// TestPopSomeCoverAfterData: cover leaves only when no data waits, and done ends the wait.
func TestPopSomeCoverAfterData(t *testing.T) {
	q := New(8, 4)
	q.SetClock(func() time.Time { return time.Unix(0, 0) })
	q.PushCover([]byte("c"))
	q.PushData([]byte("d1"))
	q.PushData([]byte("d2"))
	var got []string
	take := func(data []byte, cover bool) bool {
		got = append(got, map[bool]string{false: "data:", true: "cover:"}[cover]+string(data))
		return true
	}
	if !q.PopSome(nil, nil, take) || len(got) != 3 || got[0] != "data:d1" || got[1] != "data:d2" || got[2] != "cover:c" {
		t.Fatalf("took %v", got)
	}
	done := make(chan struct{})
	result := make(chan bool, 1)
	go func() { result <- q.PopSome(done, nil, take) }()
	select {
	case <-result:
		t.Fatal("PopSome returned on an empty queue")
	case <-time.After(20 * time.Millisecond):
	}
	close(done)
	if <-result {
		t.Fatal("PopSome reported items after done")
	}
}

// TestPopSomePending: a writer waiting on an empty queue returns for other work when Wake announces it.
func TestPopSomePending(t *testing.T) {
	q := New(8, 4)
	done := make(chan struct{})
	defer close(done)
	var work atomic.Bool
	result := make(chan bool, 1)
	go func() {
		result <- q.PopSome(done, work.Load, func([]byte, bool) bool { t.Error("took an item"); return false })
	}()
	select {
	case <-result:
		t.Fatal("PopSome returned without work")
	case <-time.After(20 * time.Millisecond):
	}
	work.Store(true)
	q.Wake()
	select {
	case ok := <-result:
		if !ok {
			t.Fatal("PopSome reported done")
		}
	case <-time.After(time.Second):
		t.Fatal("Wake did not wake the writer")
	}
}
