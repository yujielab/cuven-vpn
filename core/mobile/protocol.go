package mobile

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/crash"
)

// One install, both protocols (owner, final IPA): the engine runs Solomon (StartWireGuard) or Rome (StartRome) and
// can move to the other at any time without dropping the VPN. The app registers the protocol it did not start with
// (SetSolomonParams or SetRomeLink) for this run, then calls SwitchProtocol.
//
// A switch is make-before-break. The new backend is opened while the old one runs; once it is up it becomes the
// engine's session: new flows go to it at once. Flows in progress stay on the old backend (the drain) until they
// end (TCP FIN or RST, or idle), at most protocolDrain, and then the old backend closes. A connection never moves
// between protocols. If the new backend is not up within protocolSwitchTimeout the engine stays on the old one and
// ProtocolState reports why in lastError. Every packet goes to one of the two backends or is dropped: nothing leaves
// outside the tunnel during a switch. DNS queries are flows like any other (a new query goes to the new backend).
//
// Which flows are in progress: while the other protocol is registered the engine notes the 5-tuples of the device's
// UDP flows and TCP SYNs (flowTable). After a switch, a TCP segment other than a new SYN belongs to the old backend
// unless its flow started on the new one; a UDP datagram does if its tuple was seen before the switch.

// Protocol names for SwitchProtocol and ProtocolState.
const (
	ProtocolSolomon = "solomon"
	ProtocolRome    = "rome"
)

// Seams for tests.
var (
	// protocolSwitchTimeout bounds how long the new backend may take to come up.
	protocolSwitchTimeout = 8 * time.Second
	// protocolDrain caps how long the old backend keeps its flows after a switch.
	protocolDrain = 120 * time.Second
	// drainTCPIdle and drainUDPIdle end an old flow without traffic for that long; drainTick is the check interval.
	drainTCPIdle = 30 * time.Second
	drainUDPIdle = 10 * time.Second
	drainTick    = time.Second
	// recentFlow is how long a flow seen before the switch counts as in progress.
	recentFlow = 60 * time.Second
)

var (
	errUnknownProtocol = errors.New("unknown protocol: want \"solomon\" or \"rome\"")
	errProtocolNotSet  = errors.New("the other protocol was not registered for this run (SetSolomonParams or SetRomeLink)")
	errNotRunning      = errors.New("the engine is not running")
	errSwitchTimeout   = errors.New("the new protocol did not come up in time; staying on the current one")
)

// solomonParams are StartWireGuard's parameters.
type solomonParams struct {
	endpoint, privateKey, peerPublicKey, presharedKey, transportKey string
	mtu                                                             int64
	blockLAN, highSecurity, https3                                  bool
	serverName, certificatePin                                      string
	shaping                                                         int64
}

// romeParams are StartRome's parameters (SetRomeLink takes mtu and blockLAN from the running protocol's).
type romeParams struct {
	link         string
	mtu          int64
	blockLAN     bool
	highSecurity bool
}

// protocolRegistry holds this run's registered protocols and the switch's state.
type protocolRegistry struct {
	switching sync.Mutex // one switch at a time
	mu        sync.Mutex
	solomon   *solomonParams
	rome      *romeParams
	active    string // "" before a start
	draining  string // the protocol whose flows drain, "" when none
	lastError string
	// tracking is set while the other protocol is registered: the engine then notes flows for a switch.
	tracking atomic.Bool
	seen     flowTable
}

// started records the protocol a start brought up.
func (r *protocolRegistry) started(active string, s *solomonParams, ro *romeParams) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active = active
	if s != nil {
		r.solomon = s
	}
	if ro != nil {
		r.rome = ro
	}
	r.tracking.Store(r.solomon != nil && r.rome != nil)
}

// SetSolomonParams registers Solomon for this run (StartWireGuard's parameters, same meaning), so SwitchProtocol can
// move to it. It starts nothing. The values are checked as StartWireGuard checks them.
func (e *Engine) SetSolomonParams(endpoint, privateKey, peerPublicKey, presharedKey, transportKey string, mtu int64,
	blockLAN, highSecurity, https3 bool, serverName, certificatePin string, shaping int64) error {
	quiet()
	if _, err := parseCertificatePin(certificatePin); err != nil {
		return err
	}
	if _, err := selectSizePolicy(shaping); err != nil {
		return err
	}
	p := &solomonParams{endpoint, privateKey, peerPublicKey, presharedKey, transportKey, mtu, blockLAN, highSecurity,
		https3, serverName, certificatePin, shaping}
	r := &e.protocols
	r.mu.Lock()
	r.solomon = p
	r.tracking.Store(r.rome != nil)
	r.mu.Unlock()
	return nil
}

// SetRomeLink registers Rome for this run (a ROME1: link; the seed stays in memory only), so SwitchProtocol can move
// to it. It starts nothing; a malformed link is an error. The MTU and 阻止局域网 are the running protocol's.
func (e *Engine) SetRomeLink(link string, highSecurity bool) error {
	quiet()
	if _, err := RomeLinkSummary(link); err != nil {
		return err
	}
	r := &e.protocols
	r.mu.Lock()
	r.rome = &romeParams{link: link, highSecurity: highSecurity}
	r.tracking.Store(r.solomon != nil)
	r.mu.Unlock()
	return nil
}

// SwitchProtocol moves the running engine to protocol to ("solomon" or "rome"), make-before-break (see above). It
// returns once the new protocol carries new flows, or with an error while the old one keeps running. Switching to
// the active protocol does nothing. A switch during another one's drain ends that drain first.
func (e *Engine) SwitchProtocol(to string) error {
	quiet()
	if to != ProtocolSolomon && to != ProtocolRome {
		return errUnknownProtocol
	}
	r := &e.protocols
	r.switching.Lock()
	defer r.switching.Unlock()
	err := e.switchTo(to)
	r.mu.Lock()
	if err != nil {
		r.lastError = err.Error()
	} else {
		r.lastError = ""
	}
	r.mu.Unlock()
	return err
}

func (e *Engine) switchTo(to string) error {
	r := &e.protocols
	r.mu.Lock()
	active, solomon, ro := r.active, r.solomon, r.rome
	r.mu.Unlock()
	if to == active {
		return nil
	}
	e.mu.Lock()
	old, root := e.live, e.rootCtx
	running := e.state == engineRunning && old != nil
	e.mu.Unlock()
	if !running {
		return errNotRunning
	}
	var spec backendSpec
	var err error
	switch {
	case to == ProtocolSolomon && solomon != nil:
		p := *solomon
		p.mtu = int64(old.mtu)
		spec, err = e.solomonSpec(p)
	case to == ProtocolRome && ro != nil:
		p := *ro
		p.mtu, p.blockLAN = int64(old.mtu), old.policy.blockLAN || ro.blockLAN
		spec, err = e.romeSpec(p)
	default:
		return errProtocolNotSet
	}
	if err != nil {
		return err
	}
	// The previous switch's drain ends now: at most two backends at a time.
	e.endDrain()

	// The new backend lives until Stop (root) or until a later switch closes it (cancel).
	ctx, cancel := context.WithCancel(root)
	type opened struct {
		stack     packetTunnel
		transport interface{ Close() error }
		err       error
	}
	result := make(chan opened, 1)
	crash.Go("mobile/protocol open", func() {
		stack, transport, err := spec.open(ctx)
		result <- opened{stack, transport, err}
	})
	timer := time.NewTimer(protocolSwitchTimeout)
	defer timer.Stop()
	var got opened
	select {
	case got = <-result:
	case <-timer.C:
		cancel()
		crash.Go("mobile/protocol abandon", func() {
			if late := <-result; late.err == nil {
				if late.transport != nil {
					_ = late.transport.Close()
				}
				_ = late.stack.Close()
			}
		})
		return errSwitchTimeout
	}
	if got.err != nil {
		cancel()
		return got.err
	}
	policy := spec.policy
	policy.resolver = e.resolverAddrs
	live := e.newSession(ctx, spec.carrier, spec.mtu, policy, spec.shaper, got.stack, got.transport)
	live.cancel = cancel

	e.mu.Lock()
	if e.state != engineRunning || e.live != old {
		e.mu.Unlock()
		live.close()
		return errNotRunning
	}
	d := newDrain(old, &r.seen, time.Now())
	e.live = live
	e.drain.Store(d)
	if live.shaper != nil {
		applyShaperCost(live.shaper)
	}
	e.mu.Unlock()
	r.mu.Lock()
	r.draining, r.active = active, to
	r.mu.Unlock()
	e.wakeReader()
	e.watchSession(live, got.stack, spec.carrier)
	crash.Go("mobile/protocol drain", func() { e.runDrain(d) })
	return nil
}

// ProtocolState returns the switch's state as JSON: {"active": "solomon"|"rome"|"", "draining": "solomon"|"rome"|"",
// "lastError": "" or the last failed switch's reason}.
func (e *Engine) ProtocolState() string {
	quiet()
	r := &e.protocols
	r.mu.Lock()
	state := struct {
		Active    string `json:"active"`
		Draining  string `json:"draining"`
		LastError string `json:"lastError"`
	}{r.active, r.draining, r.lastError}
	r.mu.Unlock()
	b, _ := json.Marshal(state)
	return string(b)
}

// ---- Flow ownership ------------------------------------------------------------------------------------------------

// protoFlow is a flow's 5-tuple as the device sends it: protocol, source and destination address and port.
type protoFlow struct {
	proto    byte
	src, dst [16]byte
	sport    uint16
	dport    uint16
}

// tcp flags in a protoFlow's packet.
const (
	pfFIN = 0x01
	pfSYN = 0x02
	pfRST = 0x04
	pfACK = 0x10
)

// parseFlow returns an outbound IP packet's flow and TCP flags; ok is false for anything but TCP and UDP (ICMP and
// fragments follow the active backend).
func parseFlow(p []byte) (k protoFlow, flags byte, ok bool) {
	if len(p) < 1 {
		return k, 0, false
	}
	var l4 []byte
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return k, 0, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl+4 || binary.BigEndian.Uint16(p[6:8])&0x1fff != 0 {
			return k, 0, false // a fragment after the first carries no ports
		}
		k.proto = p[9]
		copy(k.src[12:], p[12:16])
		copy(k.dst[12:], p[16:20])
		l4 = p[ihl:]
	case 6:
		if len(p) < 44 {
			return k, 0, false
		}
		k.proto = p[6]
		copy(k.src[:], p[8:24])
		copy(k.dst[:], p[24:40])
		l4 = p[40:]
	default:
		return k, 0, false
	}
	switch k.proto {
	case 6:
		if len(l4) < 14 {
			return k, 0, false
		}
		flags = l4[13]
	case 17:
	default:
		return k, 0, false
	}
	k.sport, k.dport = binary.BigEndian.Uint16(l4), binary.BigEndian.Uint16(l4[2:])
	return k, flags, true
}

// reverse is the flow key of a packet coming back to the device on the same flow.
func (k protoFlow) reverse() protoFlow {
	k.src, k.dst = k.dst, k.src
	k.sport, k.dport = k.dport, k.sport
	return k
}

// flowTable notes recent device flows (UDP datagrams, TCP SYNs) while a switch is possible, bounded.
type flowTable struct {
	mu   sync.Mutex
	seen map[protoFlow]int64 // last seen, unix seconds
}

const maxSeenFlows = 4096

func (t *flowTable) note(k protoFlow, now int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = make(map[protoFlow]int64)
	}
	if last, ok := t.seen[k]; ok && last == now {
		return
	}
	if len(t.seen) >= maxSeenFlows {
		for key, last := range t.seen {
			if now-last > int64(recentFlow/time.Second) {
				delete(t.seen, key)
			}
		}
		if len(t.seen) >= maxSeenFlows {
			return
		}
	}
	t.seen[k] = now
}

// take returns the flows seen since cutoff and empties the table (the drain owns them from here).
func (t *flowTable) take(cutoff int64) map[protoFlow]int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[protoFlow]int64, len(t.seen))
	for k, last := range t.seen {
		if last >= cutoff {
			out[k] = last
		}
	}
	t.seen = nil
	return out
}

// noteOutbound records the device's flows for a later switch (only while the other protocol is registered).
func (e *Engine) noteOutbound(packets [][]byte) {
	if !e.protocols.tracking.Load() {
		return
	}
	now := time.Now().Unix()
	for _, p := range packets {
		k, flags, ok := parseFlow(p)
		if !ok || k.proto == 6 && flags&(pfSYN|pfACK) != pfSYN {
			continue // TCP: only a new connection's SYN
		}
		e.protocols.seen.note(k, now)
	}
}

// drainState is the old backend after a switch and the flows it keeps.
type drainState struct {
	old   *session
	start time.Time
	mu    sync.Mutex
	// flows: the old backend's flows, with their last packet time (unix nanoseconds) and whether they closed.
	flows map[protoFlow]*drainFlow
	// fresh: TCP flows that started on the new backend after the switch.
	fresh map[protoFlow]struct{}
	in    chan []byte   // the old backend's packets to the device, copied
	done  chan struct{} // closed when the drain ended
	once  sync.Once
}

type drainFlow struct {
	last   int64
	udp    bool
	closed bool
}

func newDrain(old *session, seen *flowTable, now time.Time) *drainState {
	d := &drainState{old: old, start: now, flows: make(map[protoFlow]*drainFlow), fresh: make(map[protoFlow]struct{}),
		in: make(chan []byte, 256), done: make(chan struct{})}
	for k, last := range seen.take(now.Add(-recentFlow).Unix()) {
		d.flows[k] = &drainFlow{last: time.Unix(last, 0).UnixNano(), udp: k.proto == 17}
	}
	return d
}

// owns reports whether an outbound packet belongs to the old backend, and notes it.
func (d *drainState) owns(p []byte, now int64) bool {
	k, flags, ok := parseFlow(p)
	if !ok {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	f := d.flows[k]
	switch {
	case f != nil:
	case k.proto == 17:
		return false
	case flags&(pfSYN|pfACK) == pfSYN:
		d.fresh[k] = struct{}{} // a new connection: the new backend's
		return false
	default:
		if _, ok := d.fresh[k]; ok {
			return false
		}
		f = &drainFlow{} // a connection that was open before the switch
		d.flows[k] = f
	}
	f.last = now
	if flags&(pfFIN|pfRST) != 0 {
		f.closed = true
	}
	return true
}

// inbound notes a packet from the old backend to the device (its flow is alive, or closing).
func (d *drainState) inbound(p []byte, now int64) {
	k, flags, ok := parseFlow(p)
	if !ok {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if f := d.flows[k.reverse()]; f != nil {
		f.last = now
		if flags&(pfFIN|pfRST) != 0 {
			f.closed = true
		}
	}
}

// idle reports whether every old flow ended (closed for 2 s, or idle past its limit), forgetting the ended ones.
func (d *drainState) idle(now int64) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, f := range d.flows {
		limit := drainTCPIdle
		switch {
		case f.closed:
			limit = 2 * time.Second
		case f.udp:
			limit = drainUDPIdle
		}
		if now-f.last > int64(limit) {
			delete(d.flows, k)
		}
	}
	return len(d.flows) == 0
}

// routeOutbound splits packets between the old backend (flows in progress at the switch) and the new one.
func (d *drainState) routeOutbound(packets [][]byte, oldOut, newOut [][]byte) ([][]byte, [][]byte) {
	now := time.Now().UnixNano()
	for _, p := range packets {
		if d.owns(p, now) {
			oldOut = append(oldOut, p)
		} else {
			newOut = append(newOut, p)
		}
	}
	return oldOut, newOut
}

// runDrain moves the old backend's packets to the device until its flows ended or protocolDrain passed, then closes
// it.
func (e *Engine) runDrain(d *drainState) {
	crash.Go("mobile/protocol drain pump", func() { e.pumpDrain(d) })
	tick := time.NewTicker(drainTick)
	defer tick.Stop()
	limit := time.NewTimer(protocolDrain)
	defer limit.Stop()
	for {
		select {
		case <-d.done:
			return
		case <-limit.C:
			e.endDrainOf(d)
			return
		case <-tick.C:
			if d.idle(time.Now().UnixNano()) {
				e.endDrainOf(d)
				return
			}
		}
	}
}

// pumpDrain reads the old backend's packets for ReadBatch (copied: the backend's buffers go back to it at once).
func (e *Engine) pumpDrain(d *drainState) {
	old := d.old
	for {
		p, err := old.tunnel.ReadPacket(d.ctx())
		if err != nil {
			return
		}
		c := append([]byte(nil), p...)
		if r, ok := old.tunnel.(packetReleaser); ok {
			r.ReleasePacket(p)
		}
		d.inbound(c, time.Now().UnixNano())
		select {
		case d.in <- c:
			e.wakeReader()
		case <-d.done:
			return
		}
	}
}

// ctx ends when the drain does (the old session's own context may be the engine's).
func (d *drainState) ctx() context.Context {
	ctx, cancel := context.WithCancel(d.old.ctx)
	go func() {
		select {
		case <-d.done:
		case <-ctx.Done():
		}
		cancel()
	}()
	return ctx
}

// endDrain ends the running drain, if any.
func (e *Engine) endDrain() {
	if d := e.drain.Load(); d != nil {
		e.endDrainOf(d)
	}
}

// endDrainOf closes d's old backend once and clears the drain.
func (e *Engine) endDrainOf(d *drainState) {
	d.once.Do(func() {
		e.mu.Lock()
		e.drain.CompareAndSwap(d, nil)
		e.mu.Unlock()
		close(d.done)
		d.old.close()
		r := &e.protocols
		r.mu.Lock()
		r.draining = ""
		r.mu.Unlock()
	})
}

// wakeReader interrupts a ReadBatch blocked on the current session, so it looks at the drain and a new session.
func (e *Engine) wakeReader() {
	if wake := e.readWake.Load(); wake != nil {
		(*wake)()
	}
}
