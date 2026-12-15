package romeclient

import (
	"bytes"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

func testBuffer(budget *atomic.Int64, perFlow, total int64) *keepBuffer {
	return &keepBuffer{budget: budget, perFlow: perFlow, total: total}
}

func fill(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }

// Offsets, resends from any unacknowledged offset, trimming on acks, and the budget back to zero.
func TestResumeBufferBasics(t *testing.T) {
	var budget atomic.Int64
	k := testBuffer(&budget, 1<<20, 4<<20)
	if o := k.Sent([]byte("hello ")); o != 0 {
		t.Fatalf("first offset %d", o)
	}
	if o := k.Sent([]byte("world")); o != 6 {
		t.Fatalf("second offset %d", o)
	}
	if got, ok := k.From(3); !ok || string(got) != "lo world" {
		t.Fatalf("From(3) = %q, %v", got, ok)
	}
	k.Acked(6)
	if budget.Load() != 5 {
		t.Fatalf("budget %d after acking 6 of 11", budget.Load())
	}
	if _, ok := k.From(3); ok {
		t.Fatal("From below the acknowledged offset succeeded")
	}
	if got, ok := k.From(6); !ok || string(got) != "world" {
		t.Fatalf("From(6) = %q, %v", got, ok)
	}
	if got, ok := k.From(11); !ok || len(got) != 0 {
		t.Fatalf("From(end) = %q, %v", got, ok)
	}
	if _, ok := k.From(12); ok {
		t.Fatal("From past the end succeeded")
	}
	k.Acked(3)   // stale
	k.Acked(100) // past the end: clamped
	if budget.Load() != 0 || !k.Resumable() {
		t.Fatalf("budget %d, resumable %v after acking everything", budget.Load(), k.Resumable())
	}
	got, _ := k.From(6)
	got = append(got, 'x') // the copy is the caller's
	if again, _ := k.From(11); len(again) != 0 {
		t.Fatal("From's result aliases the buffer")
	}
	k.Release()
	k.Release() // idempotent (flow.go's finish and fail paths may both release)
	if k.Resumable() || budget.Load() != 0 {
		t.Fatalf("after Release: resumable %v, budget %d", k.Resumable(), budget.Load())
	}
	if o := k.Sent([]byte("late")); o != 11 || budget.Load() != 0 {
		t.Fatalf("Sent after Release: offset %d, budget %d", o, budget.Load())
	}
}

// Over the per-flow cap the flow stops keeping and is not resumable, offsets stay right, and it becomes
// resumable again once the peer acknowledges past the gap.
func TestResumeBufferPerFlowCap(t *testing.T) {
	var budget atomic.Int64
	k := testBuffer(&budget, 1000, 1<<20)
	k.Sent(fill(600, 1))
	if o := k.Sent(fill(600, 2)); o != 600 {
		t.Fatalf("offset %d", o)
	}
	if k.Resumable() || budget.Load() != 0 {
		t.Fatalf("over the cap: resumable %v, budget %d", k.Resumable(), budget.Load())
	}
	if _, ok := k.From(600); ok {
		t.Fatal("From succeeded over the cap")
	}
	k.Sent(fill(10, 3)) // still inside the gap: not kept
	k.Acked(1200)
	if k.Resumable() {
		t.Fatal("resumable before the gap is acknowledged")
	}
	k.Acked(1210)
	if !k.Resumable() {
		t.Fatal("not resumable after the gap was acknowledged")
	}
	k.Sent(fill(5, 4))
	if got, ok := k.From(1210); !ok || !bytes.Equal(got, fill(5, 4)) || budget.Load() != 5 {
		t.Fatalf("after the gap: %v %v, budget %d", got, ok, budget.Load())
	}
}

// The session budget is shared: flows past it lose resumability, the total never exceeds it, and released
// flows give their share back to the others.
func TestResumeBufferSessionBudget(t *testing.T) {
	var budget atomic.Int64
	const perFlow, total = 256 << 10, 4 << 20
	var flows []*keepBuffer
	resumable := 0
	for range 20 {
		k := testBuffer(&budget, perFlow, total)
		k.Sent(fill(perFlow, 7))
		flows = append(flows, k)
		if k.Resumable() {
			resumable++
		}
		if budget.Load() > total {
			t.Fatalf("budget %d over %d", budget.Load(), total)
		}
	}
	if resumable != 16 || budget.Load() != total {
		t.Fatalf("%d of 20 resumable, budget %d", resumable, budget.Load())
	}
	for _, k := range flows[:4] {
		k.Release()
	}
	late := testBuffer(&budget, perFlow, total)
	late.Sent(fill(perFlow, 8))
	if !late.Resumable() {
		t.Fatal("released budget not available to a new flow")
	}
	for _, k := range append(flows, late) {
		k.Release()
	}
	if budget.Load() != 0 {
		t.Fatalf("budget %d after releasing every flow", budget.Load())
	}
}

// A random schedule against a model that keeps everything: whenever the buffer says resumable, From returns
// exactly the model's bytes, and the budget equals what is kept.
func TestResumeBufferModel(t *testing.T) {
	for seed := range uint64(50) {
		r := rand.New(rand.NewPCG(seed, 1))
		var budget atomic.Int64
		k := testBuffer(&budget, 4096, 1<<20)
		var all []byte
		var acked uint64
		for step := range 2000 {
			switch r.IntN(4) {
			case 0, 1:
				b := make([]byte, r.IntN(900))
				for i := range b {
					b[i] = byte(r.Uint32())
				}
				if o := k.Sent(b); o != uint64(len(all)) {
					t.Fatalf("seed %d step %d: offset %d, want %d", seed, step, o, len(all))
				}
				all = append(all, b...)
			case 2:
				acked = min(acked+uint64(r.IntN(1500)), uint64(len(all)))
				k.Acked(acked)
			case 3:
				off := acked + uint64(r.IntN(int(uint64(len(all))-acked)+1))
				got, ok := k.From(off)
				if ok && !bytes.Equal(got, all[off:]) {
					t.Fatalf("seed %d step %d: From(%d) differs from what was sent", seed, step, off)
				}
				if k.Resumable() && !ok {
					t.Fatalf("seed %d step %d: resumable but From(%d) failed", seed, step, off)
				}
			}
			k.mu.Lock()
			if budget.Load() != k.kept() {
				t.Fatalf("seed %d step %d: budget %d, kept %d", seed, step, budget.Load(), k.kept())
			}
			k.mu.Unlock()
		}
		k.Release()
		if budget.Load() != 0 {
			t.Fatalf("seed %d: budget %d after Release", seed, budget.Load())
		}
	}
}

// Many flows writing and acknowledging at once never take the session over its budget, and give it all back.
func TestResumeBufferConcurrent(t *testing.T) {
	var budget atomic.Int64
	const total = 64 << 10
	var wg sync.WaitGroup
	var over atomic.Bool
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k := testBuffer(&budget, 16<<10, total)
			var sent uint64
			for i := range 500 {
				sent = k.Sent(fill(1000, byte(i))) + 1000
				if budget.Load() > total {
					over.Store(true)
				}
				if i%3 == 0 {
					k.Acked(sent)
				}
			}
			k.Release()
		}()
	}
	wg.Wait()
	if over.Load() || budget.Load() != 0 {
		t.Fatalf("over the total %v, budget %d at the end", over.Load(), budget.Load())
	}
}

// newResumeBuffer is installed and draws on the session's own budget.
func TestResumeBufferInstalled(t *testing.T) {
	s := &Session{}
	b := newResumeBuffer(s)
	b.Sent(fill(100, 1))
	if !b.Resumable() || s.resumeBytes.Load() != 100 {
		t.Fatalf("resumable %v, session bytes %d", b.Resumable(), s.resumeBytes.Load())
	}
	b.Release()
	if s.resumeBytes.Load() != 0 {
		t.Fatalf("session bytes %d after Release", s.resumeBytes.Load())
	}
}

// The receive window: ¾ of RESUME_BUFFER, at most 2 MiB; the full 2 MiB when SETTINGS carry no RESUME_BUFFER (nothing
// is resumable then); no growth before SETTINGS. An attachment's limit follows the SETTINGS it received.
func TestStreamWindowLimit(t *testing.T) {
	withExp(t, "rwin=off") // the built-in rwin raises the 2 MiB cap (TestReceiveWindowSwitch)
	for _, c := range []struct{ buffer, want uint64 }{
		{0, maxReceiveWindow}, {1 << 20, 768 << 10}, {2 << 20, 3 << 19}, {8 << 20, maxReceiveWindow},
	} {
		set := rome.Settings{}
		if c.buffer > 0 {
			set[rome.SettingResumeBuffer] = c.buffer
		}
		if got := streamWindowLimit(set); got != c.want {
			t.Errorf("RESUME_BUFFER %d: limit %d, want %d", c.buffer, got, c.want)
		}
	}
	a := new(attachment)
	cfg := &Config{streamWindow: a.streamWindow}
	if windowAllowed(cfg, 600<<10) {
		t.Fatal("a window grew before SETTINGS")
	}
	a.windowLimit.Store(streamWindowLimit(rome.Settings{rome.SettingResumeBuffer: 1 << 20}))
	if windowAllowed(cfg, 700<<10) {
		t.Fatal("a window grew before the SETTINGS flag")
	}
	a.settingsSeen.Store(true)
	if !windowAllowed(cfg, 700<<10) || windowAllowed(cfg, 800<<10) {
		t.Fatal("the attachment's limit is not applied")
	}
	a.windowLimit.Store(streamWindowLimit(rome.Settings{})) // SETTINGS without RESUME_BUFFER
	if !windowAllowed(cfg, maxReceiveWindow) || windowAllowed(cfg, maxReceiveWindow+1) {
		t.Fatal("no RESUME_BUFFER does not give the full window")
	}
	if !windowAllowed(&Config{}, 1<<30) {
		t.Fatal("a carrier outside a session is limited")
	}
}
