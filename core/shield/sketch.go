package shield

import "sync/atomic"

// The per-flow sketch (ROADMAP16 decision 24): one, in the extension, owned here. When an observer is set, every
// gate verdict hands it a FlowVerdict, and each decided flow that passed is followed in a 256-entry table until it
// ends, then handed over as a FlowClose. Only integers: session-keyed hashes, counts and times.
const (
	sketchFlows    = 256
	sketchIdleMs   = 30_000
	echSlots       = 64
	echAgeMillis   = 10 * 60 * 1000
	maxExchanges   = 1<<16 - 1
	sketchSweepPkt = 1024
)

type sketchFlow struct {
	used     bool
	finUp    bool
	finDown  bool
	lastUp   bool
	sawDown  bool
	firstUp  bool // the first upward flight is still growing
	firstDn  bool
	at       uint32 // verdict time
	last     uint32 // last packet
	c        FlowClose
	verdicts uint8
}

// Featurizer fills features with the hashed feature indices of a normalized name and returns their count; core/mobile
// sets the net-free one (core/internal/namefeat, DESIGN12 N6) once it lands.
type Featurizer func(name []byte, features *[MaxNameFeatures]uint16) uint8

type sketch struct {
	on        atomic.Bool // an observer is set: the per-packet counting runs only then
	observer  FlowObserver
	featurize Featurizer
	faulted   atomic.Bool
	flows     [sketchFlows]sketchFlow
	packets   int
	verdict   FlowVerdict
	closing   FlowClose

	ech [echSlots]struct {
		hash uint64
		at   uint32
	}
	echNext int
}

func (k *sketch) clear() {
	for i := range k.flows {
		if k.flows[i].used {
			k.end(&k.flows[i], EndSession)
		}
	}
	k.flows = [sketchFlows]sketchFlow{}
	k.ech = [echSlots]struct {
		hash uint64
		at   uint32
	}{}
}

func (k *sketch) echSeen(h uint64, now uint32) bool {
	for i := range k.ech {
		if e := &k.ech[i]; e.hash == h && e.at != 0 && now-e.at < echAgeMillis {
			return true
		}
	}
	return false
}

func (k *sketch) noteECH(h uint64, now uint32) {
	k.ech[k.echNext].hash, k.ech[k.echNext].at = h, max(now, 1)
	k.echNext = (k.echNext + 1) % echSlots
}

// SetFlowObserver sets the observer of the sketch (FlowSource); nil removes it.
func (s *Shield) SetFlowObserver(o FlowObserver) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sketch.clear()
	s.sketch.observer = o
	s.sketch.faulted.Store(false)
	s.sketch.on.Store(o != nil)
}

// SetFeaturizer sets the name featurizer of FlowVerdict.Features.
func (s *Shield) SetFeaturizer(f Featurizer) {
	s.mu.Lock()
	s.sketch.featurize = f
	s.mu.Unlock()
}

// observe calls the observer, disabling it for the session on a panic (DESIGN12 U9b isolation): it never faults
// the shield.
func (k *sketch) observe(fn func()) {
	defer func() {
		if recover() != nil {
			k.faulted.Store(true)
			k.on.Store(false)
			k.observer = nil
		}
	}()
	fn()
}

// sketchVerdict hands the observer a verdict and starts following the flow. Called with s.mu held.
func (s *Shield) sketchVerdict(gate Gate, p *pkt, name []byte, d Decision, service uint16, size int) {
	k := &s.sketch
	if !k.on.Load() || k.observer == nil {
		return
	}
	now := s.now()
	v := &k.verdict
	*v = FlowVerdict{Flow: s.flowHash(p), Decision: d, Service: service, HelloBytes: uint32(size), AtMillis: now}
	switch gate {
	case GateTLS:
		v.Proto = ProtoTLS
	case GateQUIC:
		v.Proto = ProtoQUIC
	case GateHTTP:
		v.Proto = ProtoHTTP1
	}
	observer, featurize := k.observer, k.featurize
	if name != nil {
		v.Name = hashName(s.seed, name)
	}
	flow, proto := v.Flow, v.Proto
	// The featurizer runs inside the observer's isolation: a panic in either disables the sketch, never the shield.
	k.observe(func() {
		if name != nil && featurize != nil {
			v.FeatureCount = min(featurize(name, &v.Features), MaxNameFeatures)
		}
		observer.FlowVerdict(v)
	})
	*v = FlowVerdict{}
	if !k.on.Load() {
		return
	}
	var slot *sketchFlow
	oldest := 0
	for i := range k.flows {
		f := &k.flows[i]
		if !f.used {
			slot = f
			break
		}
		if f.last < k.flows[oldest].last {
			oldest = i
		}
	}
	if slot == nil {
		slot = &k.flows[oldest]
		k.end(slot, EndAged)
	}
	*slot = sketchFlow{used: true, at: now, last: now, firstUp: true}
	// The packet that carried the verdict is the first one followed (its payload completes the first flight).
	first := uint64(p.end - p.data)
	slot.c = FlowClose{Flow: flow, Name: hashName(s.seed, name), Proto: proto, Decision: d,
		UpBytes: first, UpPackets: 1, FirstUpBytes: uint32(first)}
	slot.lastUp = true
	if name == nil {
		slot.c.Name = 0
	}
	if d == Blocked {
		k.end(slot, EndReset)
	}
}

// end hands the observer a FlowClose and frees the entry.
func (k *sketch) end(f *sketchFlow, how End) {
	if !f.used {
		return
	}
	f.c.End = how
	f.c.DurationMillis = f.last - f.at
	k.closing = f.c
	if o := k.observer; o != nil && k.on.Load() {
		k.observe(func() { o.FlowClosed(&k.closing) })
	}
	k.closing = FlowClose{}
	*f = sketchFlow{}
}

// sketchCount adds a packet to its flow's sketch.
func (s *Shield) sketchCount(p *pkt, up bool) {
	defer s.guard()
	flow := s.flowHash(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.suspect.n.Load() > 0 {
		s.suspectCount(p, flow, up)
	}
	k := &s.sketch
	if !k.on.Load() {
		return
	}
	now := s.now()
	k.packets++
	if k.packets%sketchSweepPkt == 0 {
		for i := range k.flows {
			if f := &k.flows[i]; f.used && now-f.last > sketchIdleMs {
				k.end(f, EndAged)
			}
		}
	}
	var f *sketchFlow
	for i := range k.flows {
		if k.flows[i].used && k.flows[i].c.Flow == flow {
			f = &k.flows[i]
			break
		}
	}
	if f == nil {
		return
	}
	f.last = now
	n := uint64(p.end - p.data)
	if n > 0 {
		if up {
			f.c.UpBytes += n
			f.c.UpPackets++
			if f.firstUp {
				f.c.FirstUpBytes += uint32(n)
			}
			if f.sawDown && !f.lastUp && f.c.Exchanges < maxExchanges {
				f.c.Exchanges++
			}
			f.firstDn = f.firstDn && !f.sawDown
		} else {
			f.c.DownBytes += n
			f.c.DownPackets++
			if !f.sawDown {
				f.firstDn = true
			}
			if f.firstDn {
				f.c.FirstDownBytes += uint32(n)
			}
			f.sawDown = true
			f.firstUp = false
		}
		f.lastUp = up
	}
	if p.proto == protoTCP {
		switch {
		case p.flags&tcpRST != 0:
			k.end(f, EndReset)
		case p.flags&tcpFIN != 0:
			if up {
				f.finUp = true
			} else {
				f.finDown = true
			}
			if f.finUp && f.finDown {
				k.end(f, EndFin)
			}
		}
	}
}
