package wg

import (
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// DESIGN19 LOSSY-E, selective duplication (实验性, Config.FlowDuplication, off by default): on the HTTPS/3 carrier
// the client sends one spaced copy of the WireGuard messages that start flows, so a single loss at a flow's start
// (where the inner sender has no RTT estimate and waits a full initial RTO, 1 s for TCP) costs nothing. Duplicated:
//
//   - WireGuard handshake initiations and responses;
//   - the message that carries an inner TCP SYN, a QUIC Initial (long header, at least 1200 bytes) or a DNS query
//     (UDP or TCP to port 53);
//   - the burst tail: the last data message before 4–8 ms (drawn per burst) of silence, whose loss the inner sender can only
//     detect by its RTO (no later packet triggers a duplicate acknowledgement).
//
// The copy goes out 8–15 ms (drawn per copy) after the original, so one loss burst rarely takes both and copies sit at
// no fixed offset. It is sealed directly, outside the 混淆 layer, which neither holds nor counts it (REGISTRY §11.3,
// DUP). The receiver needs no
// change: WireGuard's replay window drops the second copy of a transport message by its counter, a repeated
// initiation is refused by its timestamp, and a repeated response finds no handshake waiting, so nothing reaches
// the inner stack twice and nothing on the wire is new (no NEG bit). The copies are bounded: at most dupShare of the
// bytes the bind has sent, plus dupAllowance at the start.
//
// The inner packets are classified as wireguard-go reads them from the TUN, then matched in order to the transport
// messages the bind sends: a transport message is 32 bytes longer than its plaintext padded to 16 (capped at the
// MTU), so a match checks the length too and a mismatch (a packet wireguard-go dropped) resynchronizes.

// flowDupOn turns the flow-start duplicate on for every HTTPS/3 tunnel (off by default). The app's default is the
// per-mode Config.FlowDuplication (mobile pushLossFeatures: 标准 over HTTPS/3 only), the one default-on mechanism, as
// TCP-TERM's; this process-wide switch is for tools and labs.
var flowDupOn atomic.Bool

// EnableFlowDuplicationByDefault turns the flow-start duplicate on or off for tunnels whose Config does not ask for it.
func EnableFlowDuplicationByDefault(on bool) { flowDupOn.Store(on) }

// flowDuplication reports whether cfg's tunnel duplicates flow-start messages.
func flowDuplication(cfg Config) bool { return cfg.FlowDuplication || flowDupOn.Load() }

const (
	// The same budget as the relay's copies (cuventransport/relay_dup.go); the spacing and the tail gap are drawn
	// from the same ranges there (cuventransport.FlowDupSpacing, FlowDupTailGap).
	dupShare     = cuventransport.FlowDupShare
	dupAllowance = cuventransport.FlowDupAllowance
	// dupStale is wireguard-go's RekeyAttemptTime: a packet staged that long without a session is flushed unsent
	// (FlushStagedPackets), so its queue entry would only mismatch later messages.
	dupStale = 90 * time.Second
	// dupQueue bounds the inner packets waiting for their transport message (the TUN queue's size).
	dupQueue = packetQueueSize
	// dupResync bounds how many queued entries one transport message may skip to find its match.
	dupResync = 8

	wgTypeInitiation = 1
	wgTypeResponse   = 2
	wgTypeTransport  = 4
	wgTransportExtra = 32 // header 16 + Poly1305 tag 16
)

// dupEntry is one inner packet read by wireguard-go: the transport message length it will have, and whether it
// starts a flow.
type dupEntry struct {
	wireLen uint16
	start   bool
	at      int64 // when wireguard-go read it, unix nanoseconds
}

// flowDuplicator holds the classification queue, the budget and the tail timer. A nil one does nothing.
type flowDuplicator struct {
	mtu    int
	enable func() bool // the switch is on and the carrier is HTTPS/3
	// send sends one copy, sealed directly (outside the 混淆 layer), on a carrier that passes enable's test itself
	// (one load, so a carrier swap cannot redirect it). It returns the wire bytes and whether the copy left.
	send  func(message []byte) (int, bool)
	after func(time.Duration, func()) // time.AfterFunc, replaced in tests
	now   func() time.Time

	mu        sync.Mutex
	queue     [dupQueue]dupEntry
	head      int
	count     int
	sent      int64 // bytes the bind sent
	dups      int64 // bytes of copies sent
	tail      []byte
	timer     *time.Timer // the tail timer, reset by every send
	epoch     uint64      // bumped by every send, so a stale tail timer does nothing
	tailEpoch uint64
	sentDups  int64 // message bytes of the copies actually handed to the carrier (tests: equals dups once settled)

	copies    atomic.Uint64
	wireBytes atomic.Int64 // the copies' envelope bytes (REGISTRY §11.3's DUP tag)
}

func newFlowDuplicator(mtu int, enable func() bool, send func([]byte) (int, bool)) *flowDuplicator {
	return &flowDuplicator{mtu: mtu, enable: enable, send: send, now: time.Now,
		after: func(d time.Duration, f func()) { time.AfterFunc(d, f) }}
}

// wireLen is the transport message length of an inner packet of n bytes (wireguard-go's padding).
func (d *flowDuplicator) wireLen(n int) int {
	padded := (n + 15) &^ 15
	if d.mtu > 0 && padded > d.mtu {
		padded = d.mtu
	}
	return padded + wgTransportExtra
}

// noteInner records a packet wireguard-go read from the TUN.
func (d *flowDuplicator) noteInner(packet []byte) {
	if d == nil {
		return
	}
	entry := dupEntry{wireLen: uint16(min(d.wireLen(len(packet)), 0xffff)), start: flowStartPacket(packet),
		at: d.now().UnixNano()}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.count == dupQueue {
		// The bind fell behind (or wireguard-go dropped packets without a session): forget the oldest.
		d.head = (d.head + 1) % dupQueue
		d.count--
	}
	d.queue[(d.head+d.count)%dupQueue] = entry
	d.count++
}

// outbound sees every WireGuard message the bind sends and schedules the copies.
func (d *flowDuplicator) outbound(messages [][]byte) {
	if d == nil {
		return
	}
	enabled := d.enable()
	d.mu.Lock()
	d.epoch++
	var copies [][]byte
	var lastData []byte
	lastCopied := false
	for _, msg := range messages {
		d.sent += int64(len(msg))
		if len(msg) < 4 {
			continue
		}
		duplicate := false
		switch binary.LittleEndian.Uint32(msg[:4]) {
		case wgTypeInitiation, wgTypeResponse:
			duplicate = true
		case wgTypeTransport:
			if len(msg) == wgTransportExtra {
				continue // a keepalive: no inner packet behind it
			}
			duplicate = d.match(len(msg), d.now().UnixNano())
			lastData = msg
		}
		copied := duplicate && enabled && d.affordLocked(len(msg))
		if copied {
			copies = append(copies, append([]byte(nil), msg...))
		}
		if lastData != nil && &msg[0] == &lastData[0] {
			lastCopied = copied
		}
	}
	d.tail = d.tail[:0]
	if enabled && lastData != nil && !lastCopied {
		d.tail = append(d.tail, lastData...)
		d.tailEpoch = d.epoch
		if d.timer == nil {
			d.timer = time.AfterFunc(cuventransport.FlowDupTailGap(), d.tailDue)
		} else {
			d.timer.Reset(cuventransport.FlowDupTailGap())
		}
	}
	d.mu.Unlock()
	for _, c := range copies {
		d.after(cuventransport.FlowDupSpacing(), func() { d.sendCopy(c) })
	}
}

// match pops the queue up to the entry for a transport message of n bytes and reports whether it starts a flow.
// Entries older than dupStale (packets wireguard-go flushed unsent) are dropped first and do not count as skips.
func (d *flowDuplicator) match(n int, now int64) bool {
	for d.count > 0 && now-d.queue[d.head].at > int64(dupStale) {
		d.head = (d.head + 1) % dupQueue
		d.count--
	}
	for skipped := 0; d.count > 0 && skipped <= dupResync; skipped++ {
		entry := d.queue[d.head]
		d.head = (d.head + 1) % dupQueue
		d.count--
		if int(entry.wireLen) == n {
			return entry.start
		}
	}
	return false
}

// affordLocked charges a copy of n bytes to the budget if it fits.
func (d *flowDuplicator) affordLocked(n int) bool {
	if float64(d.dups+int64(n)) > dupShare*float64(d.sent)+dupAllowance {
		return false
	}
	d.dups += int64(n)
	return true
}

// tailDue duplicates the last data message when nothing was sent since.
func (d *flowDuplicator) tailDue() {
	enabled := d.enable() // checked before the budget is charged
	d.mu.Lock()
	if !enabled || d.tailEpoch != d.epoch || len(d.tail) == 0 || !d.affordLocked(len(d.tail)) {
		d.mu.Unlock()
		return
	}
	c := append([]byte(nil), d.tail...)
	d.tail = d.tail[:0]
	d.mu.Unlock()
	d.sendCopy(c)
}

// sendCopy sends one copy unless the carrier has changed from HTTPS/3 (or the switch went off) since it was
// scheduled. send checks and uses one carrier, so the copy goes on the carrier that was checked or not at all.
func (d *flowDuplicator) sendCopy(message []byte) {
	wire, ok := d.send(message)
	d.mu.Lock()
	if !ok {
		d.dups -= int64(len(message)) // never left: give its bytes back to the budget
	} else {
		d.sentDups += int64(len(message))
	}
	d.mu.Unlock()
	if ok {
		d.copies.Add(1)
		d.wireBytes.Add(int64(wire))
	}
}

// flowStartPacket reports whether an inner IP packet starts a flow: a TCP SYN without ACK, a QUIC Initial (long
// header with the Initial type, at least 1200 bytes of UDP payload) or a DNS query (UDP or TCP to port 53).
func flowStartPacket(p []byte) bool {
	if len(p) < 1 {
		return false
	}
	var proto byte
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl || binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return false // not the first fragment
		}
		proto, l4 = p[9], p[ihl:]
	case 6:
		if len(p) < 40 {
			return false
		}
		proto, l4 = p[6], p[40:] // extension headers are not followed: such packets are not duplicated
	default:
		return false
	}
	switch proto {
	case 6: // TCP
		if len(l4) < 20 {
			return false
		}
		flags := l4[13]
		if flags&0x02 != 0 && flags&0x10 == 0 {
			return true
		}
		return binary.BigEndian.Uint16(l4[2:4]) == 53 && flags&0x08 != 0 // DNS over TCP, with data
	case 17: // UDP
		if len(l4) < 8 {
			return false
		}
		if binary.BigEndian.Uint16(l4[2:4]) == 53 {
			return true
		}
		payload := l4[8:]
		// QUIC v1/v2 long header, Initial type: v1 uses type 0, v2 type 1; both carry ≥ 1200 bytes.
		return len(payload) >= 1200 && payload[0]&0xc0 == 0xc0 && (payload[0]&0x30 == 0x00 || payload[0]&0x30 == 0x10)
	}
	return false
}

// stop ends the tail timer.
func (d *flowDuplicator) stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.timer != nil {
		d.timer.Stop()
	}
	d.tail = nil
	d.head, d.count = 0, 0 // nothing queued outlives the device
}

// dupTUN is the tunnel's TUN as wireguard-go reads it with LOSSY-E on: every packet read is classified.
type dupTUN struct {
	*memoryTUN
	dup *flowDuplicator
}

func (t dupTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.memoryTUN.Read(buffers, sizes, offset)
	for i := range n {
		t.dup.noteInner(buffers[i][offset : offset+sizes[i]])
	}
	return n, err
}

// dupBind is the relay bind with LOSSY-E on: every message sent is seen by the duplicator.
type dupBind struct {
	*relayBind
	dup *flowDuplicator
}

func (b dupBind) Send(buffers [][]byte, endpoint conn.Endpoint) error {
	err := b.relayBind.Send(buffers, endpoint)
	if err == nil {
		b.dup.outbound(buffers)
	}
	return err
}

// withFlowDuplication returns the TUN and bind wireguard-go uses: wrapped with a duplicator when
// Config.FlowDuplication is on (the copies are sent only while the carrier is HTTPS/3), as they are otherwise.
func withFlowDuplication(on bool, mtu int, m *carrierManager, t *memoryTUN, b *relayBind) (tun.Device, conn.Bind, *flowDuplicator) {
	if !on {
		return t, b, nil
	}
	eligible := func(ac *activeCarrier) bool {
		return ac != nil && ac.conn.kind() == CarrierHTTPS3 && handshakeComplete(ac.conn) && !delayLineActive(m.obf)
	}
	dup := newFlowDuplicator(mtu, func() bool { return eligible(m.current.Load()) }, func(message []byte) (int, bool) {
		// Sealed directly, as cover is: the 混淆 layer neither holds a copy nor counts it as payload; its bytes are
		// the DUP tag of REGISTRY §11.3 (FlowDuplicateBytes).
		ac := m.current.Load()
		if !eligible(ac) {
			return 0, false
		}
		if h3, ok := ac.conn.(*https3Carrier); ok && h3.gateState.On() {
			return 0, false // rcg (gated.go): the stream delivers the original, a copy would be spent bytes
		}
		if hook := dupSendHook.Load(); hook != nil {
			(*hook)(message, ac)
		}
		wire, err := m.sendCopy(ac, message)
		return wire, err == nil
	})
	return dupTUN{memoryTUN: t, dup: dup}, dupBind{relayBind: b, dup: dup}, dup
}

// dupSendHook, set only by tests, sees each copy and the carrier it is sent on.
var dupSendHook atomic.Pointer[func(message []byte, ac *activeCarrier)]

// handshakeComplete reports whether an HTTPS/3 carrier's QUIC handshake has completed. Before it (快速恢复连接's
// 0-RTT) no copy is sent: a copy must never travel as 0-RTT data. Defence in depth: today a carrier is installed
// only after authorize and awaitProbe, and sendEarly refuses an answer before HandshakeComplete, so this condition
// is redundant and no test can make it false through an installed carrier. A WireGuard initiation that 握手合并 holds while no
// carrier is up is never copied either: enable() is false without a carrier when the bind sees it.
func handshakeComplete(c carrierConn) bool {
	h3, ok := c.(*https3Carrier)
	return ok && h3.conn.ConnectionState().TLS.HandshakeComplete
}

// delayLineActive reports whether the 混淆 level 2 delay line is holding data now (holdData's condition). Copies are
// off then: they are sealed outside the delay line, so a copy could leave before its delayed original at an
// un-jittered time and show what the delay line hides (R1).
func delayLineActive(o *clientObfuscation) bool {
	return o != nil && o.delay != nil && o.running.Load() && o.params().MaxJitter > 0
}

// FlowDuplicates returns how many copies LOSSY-E has sent (0 with the switch off).
func (t *Tunnel) FlowDuplicates() uint64 {
	if t == nil || t.dup == nil {
		return 0
	}
	return t.dup.copies.Load()
}

// FlowDuplicateBytes returns the envelope bytes of those copies: the DUP tag of REGISTRY §11.3.
func (t *Tunnel) FlowDuplicateBytes() int64 {
	if t == nil || t.dup == nil {
		return 0
	}
	return t.dup.wireBytes.Load()
}

// dupSeenSize is how many received transport messages dupSeen remembers: the relay sends a copy 8–15 ms after its
// original, so a few dozen cover it even at high packet rates for the flow-start and tail messages it copies.
const dupSeenSize = 64

// dupSeen recognises a received WireGuard transport message seen moments ago (the relay's LOSSY-E copy) by its
// receiver index and counter, which are in the clear. It does not decide delivery: WireGuard's replay window does.
type dupSeen struct {
	mu   sync.Mutex
	keys [dupSeenSize]uint64
	next int
}

// repeat records message and reports whether it was seen already.
func (s *dupSeen) repeat(message []byte) bool {
	if len(message) < 16 {
		return false
	}
	key := binary.LittleEndian.Uint64(message[8:16]) ^ uint64(binary.LittleEndian.Uint32(message[4:8]))<<48
	if key == 0 {
		key = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k == key {
			return true
		}
	}
	s.keys[s.next] = key
	s.next = (s.next + 1) % dupSeenSize
	return false
}
