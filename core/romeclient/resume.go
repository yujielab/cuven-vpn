package romeclient

import (
	"sync"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// S1 (ROME-CLIENT §5): the resume buffer of one TCP flow's uplink. It keeps the bytes sent and not yet
// acknowledged (ROME_FLOW_ACK), so a flow can be resent from the peer's received offset on a new connection
// (spec §6.5).
//
// Memory is bounded twice:
//   - maxSendBufferPerFlow per flow;
//   - maxSendBufferTotal across the session's flows (Session.resumeBytes).
//
// A write that would exceed either is not kept, and nothing after it is kept until the peer acknowledges past it.
// Until then the flow is not resumable, but it keeps its speed. Once every byte up to the gap is acknowledged, the
// buffer keeps again and the flow is resumable again (spec §6.5: a sender may keep less).

func init() {
	newResumeBuffer = func(s *Session) resumeBuffer {
		return &keepBuffer{budget: &s.resumeBytes, perFlow: maxSendBufferPerFlow, total: maxSendBufferTotal}
	}
}

type keepBuffer struct {
	budget         *atomic.Int64 // the session's kept bytes, across flows
	perFlow, total int64

	mu       sync.Mutex
	data     []byte // kept bytes, data[head:] from offset base
	head     int
	base     uint64 // offset of data[head]
	next     uint64 // the next byte's offset (everything sent)
	acked    uint64 // the peer's received offset
	gapEnd   uint64 // bytes below it were not all kept; resumable only once acked ≥ gapEnd
	released bool
}

// kept returns the bytes held (lock held).
func (k *keepBuffer) kept() int64 { return int64(len(k.data) - k.head) }

// reserve takes n bytes from the session budget, false when it would exceed the total.
func (k *keepBuffer) reserve(n int64) bool {
	for {
		cur := k.budget.Load()
		if cur+n > k.total {
			return false
		}
		if k.budget.CompareAndSwap(cur, cur+n) {
			return true
		}
	}
}

func (k *keepBuffer) Sent(b []byte) uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	off := k.next
	k.next += uint64(len(b))
	if k.released || len(b) == 0 {
		return off
	}
	n := int64(len(b))
	if k.acked < k.gapEnd || k.kept()+n > k.perFlow || !k.reserve(n) {
		// Not kept: drop what is held (it can no longer complete a resume) and wait for the peer to pass the gap.
		k.dropLocked()
		k.gapEnd = k.next
		k.base = k.next
		return off
	}
	if k.kept() == 0 {
		k.base = off
	}
	k.data = append(k.data, b...)
	return off
}

func (k *keepBuffer) Acked(received uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if received > k.next {
		received = k.next // never past what was sent
	}
	if received <= k.acked {
		return
	}
	k.acked = received
	if received <= k.base {
		return
	}
	drop := min(int64(received-k.base), k.kept())
	k.head += int(drop)
	k.base += uint64(drop)
	k.budget.Add(-drop)
	if k.head == len(k.data) {
		if cap(k.data) > keepSmallArray {
			k.data = nil // give back a large array once nothing is kept (review M: it is not charged to the budget)
		} else {
			k.data = k.data[:0]
		}
		k.head = 0
		k.base = k.next
	} else if k.head > len(k.data)/2 {
		k.data = append(k.data[:0], k.data[k.head:]...)
		k.head = 0
	}
	if cap(k.data) > int(k.perFlow) && k.kept() < k.perFlow/4 {
		k.data = append([]byte(nil), k.data[k.head:]...) // give back a large backing array
		k.head = 0
	}
}

func (k *keepBuffer) From(offset uint64) ([]byte, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.released || k.acked < k.gapEnd || offset > k.next {
		return nil, false
	}
	if k.kept() == 0 {
		return nil, offset == k.next
	}
	if offset < k.base {
		return nil, false
	}
	return append([]byte(nil), k.data[k.head+int(offset-k.base):]...), true
}

// keepSmallArray is the backing array a fully acknowledged buffer may keep for its next writes.
const keepSmallArray = 16 << 10

func (k *keepBuffer) Unacked() uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.next - k.acked
}

func (k *keepBuffer) Resumable() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return !k.released && k.acked >= k.gapEnd
}

func (k *keepBuffer) Release() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.released {
		return
	}
	k.released = true
	k.dropLocked()
}

// dropLocked forgets the kept bytes and returns their budget.
func (k *keepBuffer) dropLocked() {
	k.budget.Add(-k.kept())
	k.data, k.head = nil, 0
}

// streamWindowLimit is the receive window a resumable flow may grow to under the server's settings: three quarters
// of its RESUME_BUFFER (spec §6.5: the server can then keep every byte in flight to us) and at most
// maxReceiveWindow (ROME-CLIENT §5). A server that announces no RESUME_BUFFER (or 0) resumes nothing, so its flows
// get the full maxReceiveWindow: a smaller window would cost speed and protect nothing.
func streamWindowLimit(set rome.Settings) uint64 {
	rb := set[rome.SettingResumeBuffer]
	if rb == 0 {
		return receiveWindowCap()
	}
	return min(rb/4*3, receiveWindowCap())
}

// streamWindow is Config.streamWindow: the session's limit, and whether the server's SETTINGS gave it yet.
func (s *Session) streamWindow() (uint64, bool) {
	return s.windowLimit.Load(), s.settingsSeen.Load()
}

// windowAllowed is the carriers' check before a stream's receive window grows to size: within the session's
// limit, and not at all before the server's SETTINGS (the initial window stays). A carrier dialled outside a session
// (no limit function) keeps the transport's own bound.
//
// The initial stream window (quic-go's 512 KiB) is deliberately not lowered to fit ¾ of RESUME_BUFFER before
// SETTINGS arrive: the spec puts speed first. A window above ¾ RESUME_BUFFER costs only resumability, never data
// (the server can then not keep every byte in flight, so such a flow is not resumed), and only on servers set below
// about 683 KiB (-rome-resume-buffer-kb; default 8192, range 64 KiB–64 MiB). Lowering it for everyone would slow every
// flow's start on the default servers to protect resumption on unusual ones (hs, 2026-12-07).
func windowAllowed(cfg *Config, size uint64) bool {
	if cfg.streamWindow == nil {
		return true
	}
	limit, known := cfg.streamWindow()
	return known && size <= limit
}
