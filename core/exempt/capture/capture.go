// Package capture records the names a device asks for while the user captures them for 例外网络 (DESIGN6-capture
// §2–§5): every system DNS query the exemption resolver answers, plain DNS queries apps send to other servers, and
// the SNI of TLS ClientHellos on tunnel-bound TCP. It also keeps a baseline of names seen before a capture as keyed
// hashes, so the cleaner can tell background polling from what the user did. Everything lives in memory, is bounded,
// is wiped on stop/discard/timeout or when the session ends, and is never logged.
package capture

import (
	"encoding/binary"
	"encoding/json"
	"hash/maphash"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/exempt/names"
)

const (
	maxObservations = 1024
	maxCapture      = 15 * time.Minute
	retention       = 10 * time.Minute
	maxRequest      = 256
)

// Sources (bit set).
const (
	SourceDNS      = 1 << iota // a system query to the exemption resolver
	SourceOtherDNS             // an app's own plain DNS query to another server
	SourceTLS                  // a TLS ClientHello's SNI on tunnel-bound TCP
)

// Query type classes (bit set).
const (
	QueryA = 1 << iota
	QueryAAAA
	QueryHTTPS // HTTPS or SVCB
	QueryOther
)

// Baseline classes.
const (
	BaselineNone       = 0 // not seen before the capture started
	BaselineRecent     = 1 // seen before, but not as steady background
	BaselineBackground = 2 // polled steadily before, and not more during the capture
)

// Observation is one name's record. JSON keys follow DESIGN6-capture §5.1.
type Observation struct {
	Name     string `json:"n"`
	Count    uint16 `json:"c"` // events (queries and ClientHellos), saturating
	First    uint16 `json:"f"` // first event, seconds since start
	Last     uint16 `json:"l"` // last event, seconds since start
	Seconds  uint16 `json:"a"` // distinct seconds with an event
	Sources  uint8  `json:"s"`
	Queries  uint8  `json:"q"`
	Baseline uint8  `json:"b"`
	Exempt   uint8  `json:"x"` // 1 when a rule covered the name when last seen

	dnsQueries uint16
	lastSecond int64
}

// Status is the reply to every request.
type Status struct {
	V        int           `json:"v"`
	State    string        `json:"state"`
	ID       string        `json:"id"`
	Session  string        `json:"session"`
	Started  int64         `json:"started"`
	Seconds  int64         `json:"seconds"`
	Names    int           `json:"names"`
	Dropped  int           `json:"dropped"`
	Stop     string        `json:"stop"`
	Expires  int64         `json:"expires"`
	Reason   string        `json:"reason"`
	Obs      []Observation `json:"obs,omitempty"`
	Skipped  int           `json:"skipped,omitempty"`
	Unparsed int           `json:"unparsed,omitempty"`
}

type request struct {
	V  int    `json:"v"`
	Op string `json:"op"`
	ID string `json:"id"`
}

// Recorder is a session's capture state and baseline. Its Query and Outbound methods are the exemption layer's tap;
// they return at once and cost one atomic load when no capture runs.
type Recorder struct {
	session   string
	matches   func(string) bool
	now       func() time.Time
	capturing atomic.Bool

	mu        sync.Mutex
	state     string
	id        string
	started   time.Time
	stopped   time.Time
	stopKind  string
	obs       map[string]*Observation
	dropped   int
	unparsed  int
	before    *baseline
	baseline  *baseline
	stashes   stashes
	timer     *time.Timer
	createdAt time.Time
}

// New returns an idle recorder. session identifies the tunnel session (the stats session UUID); matches reports
// whether a rule covers a name.
func New(session string, matches func(string) bool) *Recorder {
	r := &Recorder{
		session:  session,
		matches:  matches,
		now:      time.Now,
		state:    "idle",
		baseline: newBaseline(),
	}
	r.createdAt = r.now()
	return r
}

// Close wipes everything; the recorder stays idle.
func (r *Recorder) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.wipeLocked()
	r.baseline = newBaseline()
}

func (r *Recorder) wipeLocked() {
	r.capturing.Store(false)
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.state, r.id, r.stopKind = "idle", "", ""
	r.obs, r.before = nil, nil
	r.dropped, r.unparsed = 0, 0
	r.stashes = stashes{}
}

// Query records a system DNS query (always for the baseline; for the capture while one runs).
func (r *Recorder) Query(name string, qtype uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.baseline.note(name, now)
	if r.state != "capturing" {
		return
	}
	r.recordLocked(name, SourceDNS, qtypeClass(qtype), now, true)
}

// Outbound inspects a tunnel-bound packet while a capture runs: plain DNS queries to other servers and TLS
// ClientHellos.
func (r *Recorder) Outbound(packet []byte) {
	if !r.capturing.Load() {
		return
	}
	proto, src, dst, srcPort, dstPort, payload, ok := parse(packet)
	if !ok || len(payload) == 0 {
		return
	}
	switch {
	case proto == 17 && dstPort == 53:
		name, qtype, ok := dnsQuestion(payload)
		r.mu.Lock()
		if r.state == "capturing" {
			if ok {
				r.recordLocked(name, SourceOtherDNS, qtypeClass(qtype), r.now(), false)
			} else {
				r.unparsed++
			}
		}
		r.mu.Unlock()
	case proto == 6:
		key := flowKey{src: src, dst: dst, srcPort: srcPort, dstPort: dstPort}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.state != "capturing" {
			return
		}
		sni, done := r.stashes.feed(key, packet, payload, r.now())
		if !done {
			return
		}
		if sni == "" {
			return
		}
		r.recordLocked(sni, SourceTLS, 0, r.now(), false)
	}
}

func (r *Recorder) recordLocked(raw string, source, query uint8, now time.Time, systemQuery bool) {
	name, _, code := names.Normalize(raw)
	if code != names.OK {
		r.unparsed++
		return
	}
	o, ok := r.obs[name]
	if !ok {
		if len(r.obs) >= maxObservations {
			r.dropped++
			return
		}
		second := uint16(min(now.Sub(r.started)/time.Second, 65535))
		o = &Observation{Name: name, First: second, lastSecond: -1}
		r.obs[name] = o
	}
	second := int64(now.Sub(r.started) / time.Second)
	if o.Count < 65535 {
		o.Count++
	}
	if second != o.lastSecond {
		o.lastSecond = second
		if o.Seconds < 65535 {
			o.Seconds++
		}
	}
	o.Last = uint16(min(second, 65535))
	o.Sources |= source
	o.Queries |= query
	if systemQuery && o.dnsQueries < 65535 {
		o.dnsQueries++
	}
	if r.matches != nil && r.matches(name) {
		o.Exempt = 1
	} else {
		o.Exempt = 0
	}
}

func qtypeClass(qtype uint16) uint8 {
	switch qtype {
	case 0:
		return 0
	case 1:
		return QueryA
	case 28:
		return QueryAAAA
	case 64, 65:
		return QueryHTTPS
	default:
		return QueryOther
	}
}

// Handle answers one request (DESIGN6-capture §5.1). It never blocks on the network.
func (r *Recorder) Handle(requestJSON string) string {
	var req request
	if len(requestJSON) > maxRequest || json.Unmarshal([]byte(requestJSON), &req) != nil || req.V != 1 {
		return r.encode(Status{V: 1, State: "unavailable", Reason: "badRequest"})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	switch req.Op {
	case "start":
		if req.ID == "" || len(req.ID) > 64 {
			return r.encode(r.statusLocked(now))
		}
		if r.state != "idle" && r.id == req.ID {
			return r.encode(r.statusLocked(now))
		}
		r.wipeLocked()
		r.state, r.id, r.started = "capturing", req.ID, now
		r.obs = make(map[string]*Observation)
		r.before = r.baseline.snapshot()
		r.capturing.Store(true)
		id := req.ID
		r.timer = time.AfterFunc(maxCapture, func() { r.expire(id, "time") })
	case "stop":
		if r.state == "capturing" && r.id == req.ID {
			r.stopLocked(now, "user")
		}
	case "discard":
		if r.state != "idle" && r.id == req.ID {
			r.wipeLocked()
		}
	case "result":
		status := r.statusLocked(now)
		if r.state == "stopped" && r.id == req.ID {
			status.Obs = r.observationsLocked()
			status.Unparsed = r.unparsed
		}
		return r.encode(status)
	case "status":
		if req.ID != "" && req.ID != r.id {
			return r.encode(r.statusLocked(now))
		}
	}
	return r.encode(r.statusLocked(now))
}

// expire runs from the capture and retention timers.
func (r *Recorder) expire(id, kind string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id != id {
		return
	}
	switch {
	case r.state == "capturing" && kind == "time":
		r.stopLocked(r.now(), "time")
	case r.state == "stopped" && kind == "retention":
		r.wipeLocked()
	}
}

func (r *Recorder) stopLocked(now time.Time, kind string) {
	r.capturing.Store(false)
	if r.timer != nil {
		r.timer.Stop()
	}
	r.state, r.stopped, r.stopKind = "stopped", now, kind
	r.stashes = stashes{}
	window := now.Sub(r.createdAt)
	captureMinutes := max(1, int64((now.Sub(r.started)+time.Minute-1)/time.Minute))
	for _, o := range r.obs {
		o.Baseline = r.before.classify(o.Name, o.dnsQueries, window, captureMinutes)
	}
	r.before = nil
	id := r.id
	r.timer = time.AfterFunc(retention, func() { r.expire(id, "retention") })
}

func (r *Recorder) statusLocked(now time.Time) Status {
	status := Status{V: 1, State: r.state, ID: r.id, Session: r.session, Dropped: r.dropped}
	switch r.state {
	case "capturing":
		status.Started = r.started.Unix()
		status.Seconds = int64(now.Sub(r.started) / time.Second)
		status.Names = len(r.obs)
	case "stopped":
		status.Started = r.started.Unix()
		status.Seconds = int64(r.stopped.Sub(r.started) / time.Second)
		status.Names = len(r.obs)
		status.Stop = r.stopKind
		status.Expires = max(0, int64((retention-now.Sub(r.stopped))/time.Second))
	}
	return status
}

func (r *Recorder) observationsLocked() []Observation {
	out := make([]Observation, 0, len(r.obs))
	for _, o := range r.obs {
		out = append(out, *o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (r *Recorder) encode(status Status) string {
	data, err := json.Marshal(status)
	if err != nil {
		return `{"v":1,"state":"unavailable","reason":"encode"}`
	}
	return string(data)
}

// Unavailable is the reply when the session has no exemption layer.
func Unavailable(reason string) string {
	data, _ := json.Marshal(Status{V: 1, State: "unavailable", Reason: reason})
	return string(data)
}

// baseline keeps, per keyed hash of a name, which of the last 16 minutes it was queried in and how often.
type baseline struct {
	seed  maphash.Seed
	slots map[uint64]*baselineSlot
}

type baselineSlot struct {
	minutes    uint16 // bit i: queried in minute (lastMinute - i)
	queries    uint16
	lastMinute int64
}

const (
	baselineSlots  = 2048
	baselineWindow = 10 // minutes
)

func newBaseline() *baseline {
	return &baseline{seed: maphash.MakeSeed(), slots: make(map[uint64]*baselineSlot)}
}

func (b *baseline) key(name string) uint64 { return maphash.String(b.seed, strings.ToLower(name)) }

func (b *baseline) note(name string, now time.Time) {
	minute := now.Unix() / 60
	key := b.key(name)
	slot, ok := b.slots[key]
	if !ok {
		if len(b.slots) >= baselineSlots {
			b.evict()
		}
		slot = &baselineSlot{lastMinute: minute}
		b.slots[key] = slot
	}
	if shift := minute - slot.lastMinute; shift > 0 {
		if shift >= 16 {
			slot.minutes = 0
		} else {
			slot.minutes <<= uint(shift)
		}
		slot.lastMinute = minute
	}
	slot.minutes |= 1
	if slot.queries < 65535 {
		slot.queries++
	}
}

func (b *baseline) evict() {
	var oldestKey uint64
	oldest := int64(1<<63 - 1)
	for key, slot := range b.slots {
		if slot.lastMinute < oldest {
			oldest, oldestKey = slot.lastMinute, key
		}
	}
	delete(b.slots, oldestKey)
}

func (b *baseline) snapshot() *baseline {
	copied := &baseline{seed: b.seed, slots: make(map[uint64]*baselineSlot, len(b.slots))}
	for key, slot := range b.slots {
		s := *slot
		copied.slots[key] = &s
	}
	return copied
}

// classify applies DESIGN6-capture §3: background when present in ≥ 3 of the last minutes before the capture and
// queried no more during the capture than its earlier rate predicts.
func (b *baseline) classify(name string, dnsQueries uint16, window time.Duration, captureMinutes int64) uint8 {
	if b == nil {
		return BaselineNone
	}
	slot, ok := b.slots[b.key(name)]
	if !ok {
		return BaselineNone
	}
	recent := slot.minutes & (1<<baselineWindow - 1)
	w := max(1, min(int64(baselineWindow), int64(window/time.Minute)))
	limit := max(1, (3*int64(slot.queries)*captureMinutes+2*w-1)/(2*w))
	if bits.OnesCount16(recent) >= 3 && int64(dnsQueries) <= limit {
		return BaselineBackground
	}
	return BaselineRecent
}

// parse reads an IPv4 or IPv6 (without extension headers) UDP or TCP packet.
func parse(packet []byte) (proto uint8, src, dst [16]byte, srcPort, dstPort uint16, payload []byte, ok bool) {
	if len(packet) < 20 {
		return
	}
	var transport []byte
	switch packet[0] >> 4 {
	case 4:
		header := int(packet[0]&0x0f) * 4
		if header < 20 || len(packet) < header || binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 {
			return
		}
		proto = packet[9]
		copy(src[12:], packet[12:16])
		copy(dst[12:], packet[16:20])
		transport = packet[header:]
	case 6:
		if len(packet) < 40 {
			return
		}
		proto = packet[6]
		copy(src[:], packet[8:24])
		copy(dst[:], packet[24:40])
		transport = packet[40:]
	default:
		return
	}
	switch proto {
	case 17:
		if len(transport) < 8 {
			return
		}
		srcPort, dstPort = binary.BigEndian.Uint16(transport[0:2]), binary.BigEndian.Uint16(transport[2:4])
		payload = transport[8:]
	case 6:
		if len(transport) < 20 {
			return
		}
		offset := int(transport[12]>>4) * 4
		if offset < 20 || offset > len(transport) {
			return
		}
		srcPort, dstPort = binary.BigEndian.Uint16(transport[0:2]), binary.BigEndian.Uint16(transport[2:4])
		payload = transport[offset:]
	default:
		return
	}
	return proto, src, dst, srcPort, dstPort, payload, true
}

// dnsQuestion reads the first question of a DNS query.
func dnsQuestion(message []byte) (string, uint16, bool) {
	if len(message) < 12 || message[2]&0x80 != 0 || binary.BigEndian.Uint16(message[4:6]) == 0 {
		return "", 0, false
	}
	var labels []string
	i := 12
	for {
		if i >= len(message) {
			return "", 0, false
		}
		length := int(message[i])
		if length == 0 {
			i++
			break
		}
		if length > 63 || i+1+length > len(message) {
			return "", 0, false
		}
		labels = append(labels, string(message[i+1:i+1+length]))
		i += 1 + length
	}
	if i+4 > len(message) || len(labels) == 0 {
		return "", 0, false
	}
	return strings.Join(labels, "."), binary.BigEndian.Uint16(message[i : i+2]), true
}
