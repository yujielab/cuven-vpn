package wg

import (
	"encoding/binary"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Flow-start scheduling (DESIGN19 REL-4 part 1, Config.FlowFairQueue; the app's default is on): page-load latency
// is the time to a new flow's first byte, and on the uplink a new flow's SYN, ClientHello and request used to wait in
// the carrier's send queue behind a bulk upload (an iCloud backup, a video call), or be dropped there by CoDel or a
// full queue and cost the inner TCP a 1 s initial RTO.
//
// The tagger classifies every inner packet as wireguard-go reads it from the TUN (flow: a keyed hash of its 5-tuple;
// start: a TCP SYN, a QUIC Initial, a DNS query, or one of a flow's first schedEarly packets) and matches them in
// order to the transport messages the bind sends, as LOSSY-E's duplicator does (flow_dup.go: wireguard-go keeps one
// peer's messages in order, and a transport message's length follows from its plaintext's). The carrier's send queue
// gets each envelope's sendq.Tag:
//
//   - every carrier: flow starts are exempt from CoDel and from the full-queue drop (up to sendq.PrioLimit);
//   - the HTTPS/3 carrier additionally runs the queue in fair mode (FQ-CoDel over the inner flows, flow starts
//     first), so a new flow never waits behind a bulk one. TCP carriers stay in order (envelope v4 is strict there).
//
// No address or port is kept: the hashes are keyed per tunnel, and the early-packet table holds hashes and counts.

const (
	// schedEarly is how many of a flow's first packets count as its start: the SYN or Initial, the handshake's
	// last ACK, the ClientHello and the first request.
	schedEarly = 4
	// schedTable bounds the early-packet table; it is cleared when full (a long flow then gets schedEarly packets of
	// priority again, which costs nothing).
	schedTable = 4096
	// schedHandshakeFlow is the flow key of WireGuard handshake messages.
	schedHandshakeFlow = 1
	wgTypeCookieReply  = 3
)

// schedEntry is one inner packet read by wireguard-go: its transport message length and its tag.
type schedEntry struct {
	wireLen uint16
	tag     sendq.Tag
	at      int64
}

// flowTagger tags the transport messages the bind sends with their inner flow. A nil one tags nothing.
type flowTagger struct {
	// outbound, when set, is called after each TUN read that returned inner packets (idle hibernation's wake,
	// carriers_hibernate.go).
	outbound atomic.Pointer[func()]
	mtu      int
	extended bool // Config.FlowFairQueue: a flow's first schedEarly packets and priority flows also start flows
	seed     maphash.Seed
	now      func() time.Time

	mu    sync.Mutex
	queue [dupQueue]schedEntry
	head  int
	count int
	early map[uint64]uint8
	prio  map[uint64]struct{} // flows whose every packet is a flow start (WritePriorityPacket)
}

func newFlowTagger(mtu int) *flowTagger {
	return &flowTagger{mtu: mtu, seed: maphash.MakeSeed(), now: time.Now, early: make(map[uint64]uint8),
		prio: make(map[uint64]struct{})}
}

// noteInner records a packet wireguard-go read from the TUN.
func (g *flowTagger) noteInner(packet []byte) {
	if g == nil {
		return
	}
	flow, ok := g.flowKey(packet)
	start := flowStartPacket(packet) // the one definition, shared with LOSSY-E's duplicator
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, p := g.prio[flow]; ok && p && g.extended {
		start = true
	}
	if ok && g.extended {
		n := g.early[flow]
		if n < schedEarly {
			if len(g.early) >= schedTable {
				clear(g.early)
			}
			g.early[flow] = n + 1
			start = true
		}
	}
	start = start && flowStartKeep.Load()
	entry := schedEntry{wireLen: uint16(min(g.wireLen(len(packet)), 0xffff)), tag: sendq.Tag{Flow: flow, Start: start},
		at: g.now().UnixNano()}
	if g.count == dupQueue {
		g.head = (g.head + 1) % dupQueue
		g.count--
	}
	g.queue[(g.head+g.count)%dupQueue] = entry
	g.count++
}

// tags returns the tag of each message the bind is about to send.
func (g *flowTagger) tags(messages [][]byte) []sendq.Tag {
	if g == nil {
		return nil
	}
	out := make([]sendq.Tag, len(messages))
	now := g.now().UnixNano()
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, msg := range messages {
		if len(msg) < 4 {
			continue
		}
		switch binary.LittleEndian.Uint32(msg[:4]) {
		case wgTypeInitiation, wgTypeResponse, wgTypeCookieReply:
			out[i] = sendq.Tag{Flow: schedHandshakeFlow, Start: flowStartKeep.Load()}
		case wgTypeTransport:
			if len(msg) > wgTransportExtra {
				out[i] = g.match(len(msg), now)
			}
		}
	}
	return out
}

// match pops the queue up to the entry for a transport message of n bytes (flow_dup.go's match).
func (g *flowTagger) match(n int, now int64) sendq.Tag {
	for g.count > 0 && now-g.queue[g.head].at > int64(dupStale) {
		g.head = (g.head + 1) % dupQueue
		g.count--
	}
	for skipped := 0; g.count > 0 && skipped <= dupResync; skipped++ {
		entry := g.queue[g.head]
		g.head = (g.head + 1) % dupQueue
		g.count--
		if int(entry.wireLen) == n {
			return entry.tag
		}
	}
	return sendq.Tag{}
}

// flowKey returns the keyed hash of an inner packet's flow (protocol, addresses, and ports for TCP and UDP first
// fragments), never 0 or schedHandshakeFlow.
func (g *flowTagger) flowKey(p []byte) (uint64, bool) {
	if len(p) < 1 {
		return 0, false
	}
	var h maphash.Hash
	h.SetSeed(g.seed)
	var proto byte
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return 0, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return 0, false
		}
		proto = p[9]
		_, _ = h.Write(p[12:20])
		if binary.BigEndian.Uint16(p[6:8])&0x1fff == 0 {
			l4 = p[ihl:]
		}
	case 6:
		if len(p) < 40 {
			return 0, false
		}
		proto = p[6]
		_, _ = h.Write(p[8:40])
		l4 = p[40:]
	default:
		return 0, false
	}
	_ = h.WriteByte(proto)
	if (proto == 6 || proto == 17) && len(l4) >= 4 {
		_, _ = h.Write(l4[:4])
	}
	key := h.Sum64()
	if key <= schedHandshakeFlow {
		key += 2
	}
	return key, true
}

// schedPrioFlows bounds the priority flows; the set is cleared when full.
const schedPrioFlows = 256

// markPriority makes every packet of packet's flow a flow start.
func (g *flowTagger) markPriority(packet []byte) {
	if g == nil {
		return
	}
	flow, ok := g.flowKey(packet)
	if !ok {
		return
	}
	g.mu.Lock()
	if _, seen := g.prio[flow]; !seen {
		if len(g.prio) >= schedPrioFlows {
			clear(g.prio)
		}
		g.prio[flow] = struct{}{}
	}
	g.mu.Unlock()
}

// WritePriorityPacket is WritePacket for a packet whose whole flow is latency-critical: the core's own resolver
// (its DoH connections) and forwarded DNS. With Config.FlowFairQueue on, every packet of its flow rides the send
// queue's flow-start lane; off, it is WritePacket.
func (t *Tunnel) WritePriorityPacket(packet []byte) error {
	t.mgr.starts.markPriority(packet)
	return t.WritePacket(packet)
}

// reset forgets everything queued (the device closed).
func (g *flowTagger) reset() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.head, g.count = 0, 0
	clear(g.early)
	g.mu.Unlock()
}

// schedTUN is the tunnel's TUN as wireguard-go reads it with Config.FlowFairQueue on.
type schedTUN struct {
	tun.Device
	tagger *flowTagger
}

func (t schedTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(buffers, sizes, offset)
	for i := range n {
		t.tagger.noteInner(buffers[i][offset : offset+sizes[i]])
	}
	if n > 0 {
		if f := t.tagger.outbound.Load(); f != nil {
			(*f)() // R18 prototype: an inner packet ends idle hibernation
		}
	}
	return n, err
}

// withFlowScheduling wraps the TUN wireguard-go reads with the tagger and gives it to the bind. The tagger always
// runs: it feeds REL-4 part 1's exemption (SetFlowStartProtection) on every carrier; fair (Config.FlowFairQueue)
// adds the HTTPS/3 queue's fair mode and the extended flow starts (a flow's first packets, priority flows).
func withFlowScheduling(fair bool, mtu int, m *carrierManager, device tun.Device, bind *relayBind) tun.Device {
	g := newFlowTagger(mtu)
	g.extended = fair
	bind.tagger = g
	m.starts = g
	wake := m.hibernateWake
	g.outbound.Store(&wake)
	m.flowFair = fair
	return schedTUN{Device: device, tagger: g}
}

// taggedWriter is a carrier whose send queue takes each data envelope's inner-flow tag.
type taggedWriter interface {
	writeTagged(envelope []byte, eligible bool, tag sendq.Tag) error
}

// fairQueuer is a carrier whose send queue may reorder data by inner flow (the HTTPS/3 datagram carrier).
type fairQueuer interface {
	setFairQueue(on bool)
}
