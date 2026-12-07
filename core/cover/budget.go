package cover

import (
	"sync/atomic"
	"time"
)

// The client's cover budget lives in State, so it is shared by every tunnel
// of a profile for the life of the process. Credit starts at C0 the first time
// it is used, grows by Alpha for every real Data envelope byte sent or
// received, is capped at Cmax, and pays for every dummy and every requested
// downstream envelope. Keepers are exempt. Hence over any run, cover sent or
// requested is at most Alpha × real + C0.

func (s *State) init(p ClientParams) {
	if !s.started {
		s.started = true
		s.credit = float64(p.C0)
	}
}

// Earn credits Alpha × wire for wire bytes of real Data envelopes.
func (s *State) Earn(p ClientParams, wire uint64) {
	if s == nil || p.Level == Off {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init(p)
	if s.credit < float64(p.Cmax) {
		s.credit = min(s.credit+p.Alpha*float64(wire), float64(p.Cmax))
	}
}

// Take charges bytes when the credit covers them and reports whether it did.
// Callers charge an upper bound before sending and Refund the difference.
func (s *State) Take(p ClientParams, bytes int) bool {
	if s == nil || p.Level == Off || bytes < 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init(p)
	if s.credit < float64(bytes) {
		return false
	}
	s.credit -= float64(bytes)
	return true
}

// TakeRequest charges RequestCost for each of up to want requested envelopes
// and returns how many the credit covered (0: none, nothing charged).
func (s *State) TakeRequest(p ClientParams, want int) int {
	if s == nil || p.Level == Off || want <= 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init(p)
	count := min(want, int(s.credit/RequestCost))
	if count <= 0 {
		return 0
	}
	s.credit -= float64(count * RequestCost)
	return count
}

// Refund returns bytes charged for cover that was not sent, within Cmax.
func (s *State) Refund(p ClientParams, bytes int) {
	if s == nil || p.Level == Off || bytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init(p)
	s.credit = min(s.credit+float64(bytes), max(float64(p.Cmax), s.credit))
}

// Credit returns the current credit in bytes.
func (s *State) Credit(p ClientParams) float64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init(p)
	return s.credit
}

// ConnectEpisode reports whether a connect episode may start at now, at most
// one per ConnectEpisodeInterval per profile, and records it when it may.
func (s *State) ConnectEpisode(now time.Time) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connected && now.Sub(s.lastConnect) < ConnectEpisodeInterval {
		return false
	}
	s.connected, s.lastConnect = true, now
	return true
}

// Bucket is a token bucket: Rate tokens per second, at most Burst stored. The
// zero value admits nothing. It is not safe for concurrent use.
type Bucket struct {
	Rate, Burst float64
	tokens      float64
	last        time.Time
	started     bool
}

// NewBucket returns a full bucket of rate per second holding one second's
// worth.
func NewBucket(rate float64) Bucket {
	return Bucket{Rate: rate, Burst: rate}
}

// Allow takes n tokens at now when the bucket holds them.
func (b *Bucket) Allow(now time.Time, n float64) bool {
	if !b.started {
		b.started, b.tokens, b.last = true, b.Burst, now
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(b.Burst, b.tokens+elapsed.Seconds()*b.Rate)
		b.last = now
	}
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

// Source tags the non-payload bytes of the tunnel by what produced them: the
// one per-direction data report of ROADMAP16 decision 33. The 混淆强度 hint
// shows its total.
type Source uint8

const (
	// SourceKeeper: the keepers' cover envelopes (budget-exempt).
	SourceKeeper Source = iota
	// SourceCMR: cover scheduled by the built-in machines v1.
	SourceCMR
	// SourceMachines: cover scheduled by module machines beyond v1 (EXP).
	SourceMachines
	// SourceSize: size-policy padding inside Data envelopes (today's buckets,
	// DESIGN12-U1's channel).
	SourceSize
	// SourceU5 and SourceU6: DESIGN12 packet and timing shaping, relay
	// downstream shaping.
	SourceU5
	SourceU6
	// SourceMorph: DESIGN15-I2a first-flight morphing.
	SourceMorph
	// SourceP5 and SourceP8: DESIGN14 wire padding and first flights, and its
	// periodogram machine.
	SourceP5
	SourceP8
	// SourceFEC: DESIGN19 LOSSY-1's repair envelopes and bounded retransmissions (NEG fec). Outside the 混淆 caps:
	// charged to the outer congestion window, shown on its own (REGISTRY §11.3).
	SourceFEC
	// NumSources is the number of sources.
	NumSources
)

// Direction is upstream (client to relay) or downstream.
type Direction uint8

const (
	Upstream   Direction = 0
	Downstream Direction = 1
)

// CapOverToday is the most non-payload bytes the sources added after stage 11
// may add, as a fraction of payload bytes, at level (decision 33): 关闭 0,
// 平衡 4 %, 强 12 %. Today's sources (keepers, v1 machines, size policy) are
// the baseline the cap is measured over.
func CapOverToday(level Level) float64 {
	switch level {
	case Balanced:
		return 0.04
	case Strong:
		return 0.12
	}
	return 0
}

// newSince11 reports whether src was added after stage 11, so it counts
// against CapOverToday.
func (s Source) newSince11() bool {
	switch s {
	case SourceKeeper, SourceCMR, SourceSize, SourceFEC:
		return false
	}
	return true
}

// Ledger counts non-payload bytes per direction and source, and payload
// bytes per direction. Every method is safe for concurrent use and never
// blocks; the zero value is ready. It holds counters only: no sizes, times or
// addresses of individual packets.
type Ledger struct {
	bytes   [2][NumSources]atomic.Uint64
	payload [2]atomic.Uint64
}

// Add counts n non-payload bytes of src in dir. A nil ledger counts nothing.
func (l *Ledger) Add(dir Direction, src Source, n int) {
	if l == nil || n <= 0 || dir > Downstream || src >= NumSources {
		return
	}
	l.bytes[dir][src].Add(uint64(n))
}

// AddPayload counts n payload bytes in dir.
func (l *Ledger) AddPayload(dir Direction, n int) {
	if l == nil || n <= 0 || dir > Downstream {
		return
	}
	l.payload[dir].Add(uint64(n))
}

// Bytes returns the non-payload bytes of src in dir.
func (l *Ledger) Bytes(dir Direction, src Source) uint64 {
	if l == nil || dir > Downstream || src >= NumSources {
		return 0
	}
	return l.bytes[dir][src].Load()
}

// Payload returns the payload bytes in dir.
func (l *Ledger) Payload(dir Direction) uint64 {
	if l == nil || dir > Downstream {
		return 0
	}
	return l.payload[dir].Load()
}

// Total returns every non-payload byte in dir.
func (l *Ledger) Total(dir Direction) uint64 {
	var n uint64
	for src := range NumSources {
		n += l.Bytes(dir, src)
	}
	return n
}

// OverToday returns the bytes of the sources added after stage 11 in dir as
// a fraction of its payload (0 before any payload).
func (l *Ledger) OverToday(dir Direction) float64 {
	payload := l.Payload(dir)
	if payload == 0 {
		return 0
	}
	var n uint64
	for src := range NumSources {
		if src.newSince11() {
			n += l.Bytes(dir, src)
		}
	}
	return float64(n) / float64(payload)
}

// WithinCap reports whether the sources added after stage 11 stay within
// CapOverToday(level) in both directions.
func (l *Ledger) WithinCap(level Level) bool {
	limit := CapOverToday(level)
	return l.OverToday(Upstream) <= limit && l.OverToday(Downstream) <= limit
}
