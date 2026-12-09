package quic

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

func newHookStream(t *testing.T) *ReceiveStream {
	t.Helper()
	cfc := newConnectionFlowController(1<<20, 1<<20, nil, utils.NewRTTStats(), utils.DefaultLogger)
	fc := newStreamFlowController(4, cfc, 1<<20, 1<<20, 1<<20, utils.NewRTTStats(), utils.DefaultLogger)
	return newReceiveStream(4, &deferSender{}, fc)
}

func pushFrame(t *testing.T, s *ReceiveStream, off int, data []byte, fin bool) {
	t.Helper()
	f := &wire.StreamFrame{StreamID: 4, Offset: protocol.ByteCount(off), Data: data, Fin: fin}
	if err := s.handleStreamFrame(f, monotime.Now()); err != nil {
		t.Fatal(err)
	}
}

func signalled(s *ReceiveStream) bool {
	select {
	case <-s.readChan:
		return true
	default:
		return false
	}
}

// Cuven: patch 51. A hook that takes the stream's bytes with TryRead leaves the reader unwoken; TryRead never
// waits, returns the bytes in order and then the stream's end.
func TestCuvenDataHookTakes(t *testing.T) {
	s := newHookStream(t)
	var got []byte
	calls := 0
	s.SetDataHook(func() bool {
		calls++
		buf := make([]byte, 7)
		for {
			n, err := s.TryRead(buf)
			got = append(got, buf[:n]...)
			if err != nil || n == 0 {
				return err == nil
			}
		}
	})
	signalled(s) // SetDataHook may announce what was queued before it
	want := bytes.Repeat([]byte("0123456789"), 10)
	pushFrame(t, s, 0, want[:30], false)
	pushFrame(t, s, 50, want[50:], false) // out of order: nothing readable yet past 30
	pushFrame(t, s, 30, want[30:50], false)
	if calls != 3 {
		t.Fatalf("hook ran %d times, want 3", calls)
	}
	if signalled(s) {
		t.Fatal("the reader was woken although the hook took the bytes")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("hook got %q, want %q", got, want)
	}
	if n, err := s.TryRead(make([]byte, 10)); n != 0 || err != nil {
		t.Fatalf("TryRead on an empty stream: %d, %v", n, err)
	}
	// The end: a hook that sees it hands it to the reader.
	s.SetDataHook(func() bool { return false })
	pushFrame(t, s, 100, nil, true)
	if !signalled(s) {
		t.Fatal("a hook returning false did not wake the reader")
	}
	s.WaitReadable() // returns at once: the end is next
	if n, err := s.TryRead(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("TryRead at the end: %d, %v; want io.EOF", n, err)
	}
}

// Cuven: patch 51. TryRead returns nothing while a Read is in progress, and WaitReadable consumes nothing and
// returns once data is queued.
func TestCuvenDataHookExclusion(t *testing.T) {
	s := newHookStream(t)
	read := make(chan []byte)
	go func() {
		b := make([]byte, 10)
		n, _ := s.Read(b)
		read <- b[:n]
	}()
	time.Sleep(20 * time.Millisecond) // the Read is waiting
	if n, err := s.TryRead(make([]byte, 10)); n != 0 || err != nil {
		t.Fatalf("TryRead during a Read: %d, %v", n, err)
	}
	pushFrame(t, s, 0, []byte("abc"), false)
	if got := <-read; string(got) != "abc" {
		t.Fatalf("Read got %q", got)
	}

	waited := make(chan struct{})
	go func() { s.WaitReadable(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("WaitReadable returned on an empty stream")
	case <-time.After(20 * time.Millisecond):
	}
	pushFrame(t, s, 3, []byte("de"), false)
	<-waited
	s.WaitReadable() // data queued: at once
	if n, err := s.TryRead(make([]byte, 10)); n != 2 || err != nil {
		t.Fatalf("after WaitReadable: %d, %v; want the 2 bytes it did not consume", n, err)
	}
}

type testDeferrer struct{ due []*ReceiveStream }

func (d *testDeferrer) deferDataHook(s *ReceiveStream) {
	if !s.hookQueued {
		s.hookQueued = true
		d.due = append(d.due, s)
	}
}

// Cuven: patch 51. Deferred, the hook runs once for the frames of a batch; removed meanwhile, the reader is woken.
func TestCuvenDataHookDeferred(t *testing.T) {
	s := newHookStream(t)
	d := &testDeferrer{}
	s.hookDeferrer = d
	calls := 0
	s.SetDataHook(func() bool { calls++; return true })
	signalled(s)
	pushFrame(t, s, 0, []byte("ab"), false)
	pushFrame(t, s, 2, []byte("cd"), false)
	if calls != 0 || len(d.due) != 1 {
		t.Fatalf("before the batch ends: %d calls, %d queued; want 0 and 1", calls, len(d.due))
	}
	(&Conn{dueDataHooks: d.due}).runDataHooks()
	if woken := signalled(s); calls != 1 || woken {
		t.Fatalf("after the batch: %d calls, woken %v; want 1 call and no wakeup", calls, woken)
	}
	d.due = nil
	pushFrame(t, s, 4, []byte("ef"), false)
	s.SetDataHook(nil)
	signalled(s)
	(&Conn{dueDataHooks: d.due}).runDataHooks()
	if !signalled(s) {
		t.Fatal("a hook removed before the batch ended: the reader was not woken")
	}
	if calls != 1 {
		t.Fatalf("the removed hook ran")
	}
}
