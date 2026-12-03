package shield

import "sync/atomic"

// C7 未列名追踪信号 (DESIGN13 §3.7): collectors not yet on the list.
//
//   - (a) a name scorer: the tracker.cvnn model (DESIGN12 U2, tlab/shape tracks) behind NameScorer, so the shield
//     never imports a model it does not own; it returns a logit in 1/65536 units.
//   - (b) the beacon shape, the rule baseline on the per-flow counts: for 10 s after the verdict a flow whose server
//     sent ≤ 2 KiB of payload after its first flight, whose client sent at least as much, in ≤ 3 exchanges, is a
//     beacon; anything longer is a pooled connection.
//
// Counts (Stats.Suspect) need (a) past the pre-threshold and (b). The block (实验性, opt-in, D-01 accepted: model
// **and** traffic signal, never in 高安全模式) needs (a) past the block threshold and (b): it applies from the next
// connection to that name, through a set of ≤ 256 keyed name hashes kept ≤ 10 minutes (I8); one beacon per name
// gets through, as the copy says. Never a never-block or catalogue-allowed name.

// NameScorer scores a normalized name; higher means more tracker-like. It must not block, allocate or keep the name.
type NameScorer func(name []byte) int32

// Suspect bounds.
const (
	suspectFlows    = 64
	suspectMillis   = 10_000
	beaconServerMax = 2 << 10
	beaconExchanges = 3
	suspectNames    = 256
	suspectNameAge  = 10 * 60 * 1000
)

type suspectFlow struct {
	used       bool
	flow, name uint64
	block      bool // (a) passed the block threshold
	at         uint32
	// up and down are payload bytes after the server's first flight (its certificates): from the client's first
	// payload after that flight on.
	up, down  uint64
	lastUp    bool
	exchanges int
}

type suspectState struct {
	scorer      NameScorer
	pre, thresh int32
	blocking    bool // the EXP block is on
	n           atomic.Int32
	flows       [suspectFlows]suspectFlow
	names       [suspectNames]struct {
		hash uint64
		at   uint32
	}
	next  int
	count atomic.Uint64 // beacons seen past the pre-threshold
}

// SetNameScorer installs the C7 scorer with its pre-threshold (counts) and block threshold (precision ≥ 0.995 on the
// Lab's held-out flows), and whether the experimental block is on. nil removes it. Ignored in 高安全模式 for the block.
func (s *Shield) SetNameScorer(scorer NameScorer, pre, block int32, blocking bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := &s.suspect
	st.scorer, st.pre, st.thresh = scorer, pre, block
	st.blocking = blocking && !s.config.Strict && scorer != nil
	st.flows = [suspectFlows]suspectFlow{}
	st.n.Store(0)
	if !st.blocking {
		st.names = [suspectNames]struct {
			hash uint64
			at   uint32
		}{}
	}
}

// suspectDecided reports whether name was decided a beacon collector this session. Called with s.mu held.
func (s *Shield) suspectDecided(name []byte) bool {
	st := &s.suspect
	if !st.blocking {
		return false
	}
	h, now := hashName(s.seed, name), s.now()
	found := false
	for i := range st.names {
		e := &st.names[i]
		if e.at != 0 && now-e.at >= suspectNameAge {
			e.hash, e.at = 0, 0 // aged: zeroed, not only ignored (I8)
			continue
		}
		if e.hash == h && e.at != 0 {
			found = true
		}
	}
	return found
}

// sweepSuspect zeroes decided names past 10 minutes. Called with s.mu held.
func (s *Shield) sweepSuspect() {
	now := s.now()
	for i := range s.suspect.names {
		if e := &s.suspect.names[i]; e.at != 0 && now-e.at >= suspectNameAge {
			e.hash, e.at = 0, 0
		}
	}
}

// suspectVerdict starts following a passed flow whose name scores past the pre-threshold. Called with s.mu held.
func (s *Shield) suspectVerdict(p *pkt, name []byte, d Decision) {
	st := &s.suspect
	if st.scorer == nil || d != Passed || name == nil {
		return
	}
	score := st.scorer(name)
	if score < st.pre {
		return
	}
	now := s.now()
	var slot *suspectFlow
	for i := range st.flows {
		f := &st.flows[i]
		if !f.used || now-f.at > suspectMillis {
			if f.used {
				s.suspectEnd(f)
			}
			slot = f
			break
		}
	}
	if slot == nil {
		return
	}
	*slot = suspectFlow{used: true, flow: s.flowHash(p), name: hashName(s.seed, name), block: score >= st.thresh, at: now, lastUp: true}
	st.n.Add(1)
}

// suspectEnd judges a followed flow at the end of its window and frees it.
func (s *Shield) suspectEnd(f *suspectFlow) {
	st := &s.suspect
	beacon := f.exchanges > 0 && f.down <= beaconServerMax && f.up >= f.down && f.exchanges <= beaconExchanges
	if beacon {
		st.count.Add(1)
		if f.block && st.blocking {
			st.names[st.next].hash, st.names[st.next].at = f.name, max(s.now(), 1)
			st.next = (st.next + 1) % suspectNames
		}
	}
	*f = suspectFlow{}
	st.n.Add(-1)
}

// suspectCount adds a packet to its followed flow. Called with s.mu held.
func (s *Shield) suspectCount(p *pkt, flow uint64, up bool) {
	st := &s.suspect
	now := s.now()
	for i := range st.flows {
		f := &st.flows[i]
		if !f.used {
			continue
		}
		if now-f.at > suspectMillis {
			s.suspectEnd(f)
			continue
		}
		if f.flow != flow {
			continue
		}
		n := uint64(p.end - p.data)
		if n > 0 {
			if up {
				if !f.lastUp {
					f.exchanges++ // the client speaks after the server: a turn
				}
				if f.exchanges > 0 {
					f.up += n
				}
			} else if f.exchanges > 0 {
				f.down += n
			}
			f.lastUp = up
		}
		if p.proto == protoTCP && p.flags&(tcpRST|tcpFIN) != 0 {
			s.suspectEnd(f)
		}
		return
	}
}
