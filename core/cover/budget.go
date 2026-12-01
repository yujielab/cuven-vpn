package cover

import "time"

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
