package shield

import (
	"encoding/json"
	"sync"
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/shield/trackerdata"
)

// Gate is the layer that made a decision: its index in the report.
type Gate uint8

const (
	GateTLS Gate = iota
	GateQUIC
	GateHTTP
	GateDNS   // in-place DNS answers (DESIGN13 C4, v1 mechanism A) and the resolver's
	GateCNAME // C5: a forwarded answer aliasing to a listed or cloaking zone
	gateCount
)

var gateCodes = [gateCount]string{"tls", "quic", "http", "dns", "cname"}

// maxReportedService bounds the per-service counters: catalogue ids beyond it are counted in their category only.
const maxReportedService = 1024

// Ring bounds (D-12, accepted): at most 32 recent blocks, each kept 10 minutes, for the provider message only.
const (
	ringSize      = 32
	ringAgeMillis = 10 * 60 * 1000
)

type gateCounters struct {
	checked, blocked, allowed, unchecked, observed atomic.Uint64
}

// ringEntry is one recent block: catalogue codes and a time, never a name or an address.
type ringEntry struct {
	service  uint16
	gate     Gate
	category trackerdata.Category
	atMillis uint32
}

// report holds the session's counters (DESIGN13 C6). Everything is an integer or a catalogue code; it lives only in
// the extension's memory and is wiped by Clear and at Close.
type report struct {
	gates      [gateCount]gateCounters
	categories [trackerdata.Suspect + 1]atomic.Uint64
	services   [maxReportedService]atomic.Uint32
	// uncheckedECH counts hellos with ECH whose outer name was a public name seen this session (C-a).
	uncheckedECH atomic.Uint64
	// ownDNS counts DNS the shield saw an app send past the system resolver (port 53 to other servers, 853).
	ownDNS atomic.Uint64

	ringMu   sync.Mutex
	ring     [ringSize]ringEntry
	ringNext int
	ringLen  int
}

func (r *report) checked(g Gate)   { r.gates[g].checked.Add(1) }
func (r *report) unchecked(g Gate) { r.gates[g].unchecked.Add(1) }
func (r *report) allowed(g Gate)   { r.gates[g].allowed.Add(1) }
func (r *report) observed(g Gate)  { r.gates[g].observed.Add(1) }

func (r *report) blocked(g Gate, service uint16, category trackerdata.Category, now uint32) {
	r.gates[g].blocked.Add(1)
	if int(category) < len(r.categories) {
		r.categories[category].Add(1)
	}
	if service != 0 && service < maxReportedService {
		r.services[service].Add(1)
	}
	r.ringMu.Lock()
	r.ring[r.ringNext] = ringEntry{service: service, gate: g, category: category, atMillis: now}
	r.ringNext = (r.ringNext + 1) % ringSize
	r.ringLen = min(r.ringLen+1, ringSize)
	r.ringMu.Unlock()
}

func (r *report) clear() {
	for i := range r.gates {
		g := &r.gates[i]
		g.checked.Store(0)
		g.blocked.Store(0)
		g.allowed.Store(0)
		g.unchecked.Store(0)
		g.observed.Store(0)
	}
	for i := range r.categories {
		r.categories[i].Store(0)
	}
	for i := range r.services {
		r.services[i].Store(0)
	}
	r.uncheckedECH.Store(0)
	r.ownDNS.Store(0)
	r.ringMu.Lock()
	r.ring = [ringSize]ringEntry{}
	r.ringNext, r.ringLen = 0, 0
	r.ringMu.Unlock()
}

// GateStats are one gate's counters.
type GateStats struct {
	Checked   uint64 `json:"checked"`
	Blocked   uint64 `json:"blocked"`
	Allowed   uint64 `json:"allowed"`
	Unchecked uint64 `json:"unchecked"`
	// Observed counts listed names with documented evidence only: 「疑似追踪（未核实）」, never blocked.
	Observed uint64 `json:"observed"`
}

// Stats is the report as the extension hands it to the app (TunnelStatsSnapshot's privacy field) and, unchanged, to
// the 统计中转: states, the catalogue version, counts per gate and category, and per catalogue service id (D-09,
// accepted). No name, address or key; a walker test proves it.
type Stats struct {
	V int `json:"v"`
	// State is "on", "paused" or "fault".
	State string `json:"state"`
	// Strict is set in 高安全模式 (no pause; 放行 for this connection only).
	Strict bool `json:"strict"`
	// Version is the tracker-core version the set was compiled from; Services the catalogue's size.
	Version  int                  `json:"version"`
	Services int                  `json:"services"`
	Gates    map[string]GateStats `json:"gates"`
	// Categories are blocks per category code.
	Categories map[string]uint64 `json:"categories"`
	// ByService are [service id, blocks] pairs, ascending by id.
	ByService [][2]uint64 `json:"byService"`
	// Suspect counts beacon-shaped flows to unlisted names the C7 scorer flagged (counts only, never names).
	Suspect uint64 `json:"suspect"`
	// UncheckedECH and OwnDNS: see report.
	UncheckedECH uint64 `json:"uncheckedECH"`
	OwnDNS       uint64 `json:"ownDNS"`
	// PauseSeconds is what is left of a pause.
	PauseSeconds int `json:"pauseSeconds"`
	// Revision echoes the last control revision applied.
	Revision int64 `json:"revision"`
}

// RingEntry is one recent block as the provider message carries it (D-12): never over the 统计中转.
type RingEntry struct {
	Service  uint16 `json:"service"`
	Gate     string `json:"gate"`
	Category string `json:"category"`
	// AgoSeconds is how long ago the block happened.
	AgoSeconds uint32 `json:"agoSeconds"`
}

func (r *report) stats(s *Stats) {
	s.Gates = make(map[string]GateStats, gateCount)
	for i := range r.gates {
		g := &r.gates[i]
		s.Gates[gateCodes[i]] = GateStats{g.checked.Load(), g.blocked.Load(), g.allowed.Load(), g.unchecked.Load(), g.observed.Load()}
	}
	s.Categories = map[string]uint64{}
	for c := trackerdata.Ads; c <= trackerdata.Suspect; c++ {
		s.Categories[c.Code()] = r.categories[c].Load()
	}
	s.ByService = [][2]uint64{}
	for id := range r.services {
		if n := r.services[id].Load(); n != 0 {
			s.ByService = append(s.ByService, [2]uint64{uint64(id), uint64(n)})
		}
	}
	s.UncheckedECH = r.uncheckedECH.Load()
	s.OwnDNS = r.ownDNS.Load()
}

func (r *report) recent(now uint32) []RingEntry {
	r.ringMu.Lock()
	defer r.ringMu.Unlock()
	out := []RingEntry{}
	for i := range r.ringLen {
		e := r.ring[(r.ringNext-1-i+ringSize)%ringSize]
		if now-e.atMillis > ringAgeMillis {
			break
		}
		out = append(out, RingEntry{Service: e.service, Gate: gateCodes[e.gate], Category: e.category.Code(), AgoSeconds: (now - e.atMillis) / 1000})
	}
	return out
}

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
