package cuventransport

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/yujielab/cuven-vpn/core/cover"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// The relay half of TCP carrier striping (stripe.go). Off unless TCPStripeMembers is above 1 (cuven-wg-relay's
// -tcp-stripe): a relay with it off never reads the header and serves every request as before.

// TCPStripeMembers is the most connections one striped TCP carrier session may have on this relay; below 2 is off.
var TCPStripeMembers atomic.Int32

// StripeRelayCounters count the relay's striped sessions (lab and operator visibility).
var StripeRelayCounters struct {
	Sessions, Joins, JoinsRefused atomic.Uint64
	Held, Skipped, Late           atomic.Uint64
	QueueOverflow, QueueCoDel     atomic.Uint64
	// Resent envelopes went out again on another member; Nacks are repair requests sent; Duplicates arrived twice.
	Resent, Nacks, Duplicates atomic.Uint64
	// Hints counts the samples in which the relay reported loss to a client's adaptive rule.
	Hints atomic.Uint64
}

// stripeNewest is the relay's newest striped session, for StripeRelayLive.
var stripeNewest atomic.Pointer[stripeGroup]

// StripeRelayLive describes the relay's newest striped session while it runs (StripeRelayCounters only gain a
// session's figures when it ends): its connections, its send queue's drops, its resequencer and its repairs.
func StripeRelayLive() (members int, overflow, codel uint64, reseq ResequencerStats, resent, nacks uint64) {
	g := stripeNewest.Load()
	if g == nil {
		return
	}
	members = int(g.count.Load())
	overflow, codel = g.queue.Drops()
	resent, nacks = g.sender.Counts()
	select {
	case <-g.ready:
		reseq = g.reseq.Stats()
	default:
	}
	return
}

// stripeGroups holds the relay's striped sessions by stripe id.
var stripeGroups sync.Map // [16]byte -> *stripeGroup

// stripeGranted is the member limit of a session whose client asked for stp and was granted bits: 0 for none.
func stripeGranted(bits NegSet) int {
	limit := int(TCPStripeMembers.Load())
	if limit < 2 || !bits.Has(NegStp) {
		return 0
	}
	return min(limit, StripeMaxMembers)
}

// stripeJoinRequested reports whether r is a joining connection's request on a relay that stripes.
func stripeJoinRequested(r *http.Request) bool {
	return TCPStripeMembers.Load() > 1 && strings.HasPrefix(r.Header.Get(ClientHeader), stripeJoinPrefix)
}

// stripeGroup is one striped session: the envelopeConn its hub session runs on.
type stripeGroup struct {
	key    StripeKey
	limit  int
	queue  *sendq.Queue
	sender *StripeSender
	reseq  *Resequencer
	ready  chan struct{} // closed once serve has set reseq
	done   chan struct{}
	closed sync.Once

	mu      sync.Mutex
	members map[*stripeMember]struct{}
	count   atomic.Int32
	first   *stripeMember
	minRTT  atomic.Int64
}

// stripeMember is one connection of a striped session.
type stripeMember struct {
	g          *stripeGroup
	w          http.ResponseWriter
	controller *http.ResponseController
	body       io.Reader
	conn       net.Conn
	tcp        *net.TCPConn
	done       chan struct{}
	closed     sync.Once
	// stop ends the writer: closed with done, or alone when the client retires the connection (its request body
	// ended) and the writer has one more capsule to send.
	stop    chan struct{}
	stopped sync.Once
	// gone is closed when a joined connection's request ends (the client closed the connection); nil for the first.
	gone <-chan struct{}
	// judge belongs to the group's monitor.
	judge StripeJudge
}

func (m *stripeMember) stopWriter() { m.stopped.Do(func() { close(m.stop) }) }

// newStripeGroup registers a striped session whose first connection is the given carrier stream.
func newStripeGroup(w http.ResponseWriter, controller *http.ResponseController, body io.Reader, conn net.Conn,
	key []byte, session TLSSession, limit int) (*stripeGroup, error) {
	k, err := NewStripeKey(key, session)
	if err != nil {
		return nil, err
	}
	g := &stripeGroup{
		key: k, limit: limit, queue: sendq.New(h2DataQueue, h2CoverQueue),
		ready: make(chan struct{}), done: make(chan struct{}), members: map[*stripeMember]struct{}{},
	}
	g.sender = NewStripeSender(g.queue.Wake)
	g.first = &stripeMember{g: g, w: w, controller: controller, body: body, conn: conn, tcp: tcpConnOf(conn),
		done: make(chan struct{}), stop: make(chan struct{})}
	g.members[g.first] = struct{}{}
	g.count.Store(1)
	if _, taken := stripeGroups.LoadOrStore(k.ID, g); taken {
		return nil, errFrame // two connections cannot share an exporter; refuse rather than guess
	}
	StripeRelayCounters.Sessions.Add(1)
	stripeNewest.Store(g)
	return g, nil
}

// add admits a joining member; false when the session is full or over.
func (g *stripeGroup) add(m *stripeMember) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	select {
	case <-g.done:
		return false
	default:
	}
	if len(g.members) >= g.limit {
		return false
	}
	g.members[m] = struct{}{}
	g.count.Store(int32(len(g.members)))
	return true
}

// pendingFirst is the first connection's extra reason to wake: a second connection joined and the numbering has
// not begun.
func (g *stripeGroup) pendingFirst() bool { return g.count.Load() > 1 && !g.sender.Numbering() }

func (g *stripeGroup) remove(m *stripeMember) {
	g.mu.Lock()
	delete(g.members, m)
	g.count.Store(int32(len(g.members)))
	g.mu.Unlock()
}

func (g *stripeGroup) serve(ctx context.Context, incoming chan<- inbound) {
	deliver := func(envelope []byte) {
		select {
		case incoming <- inbound{packet: envelope, capsule: true}:
		case <-ctx.Done():
		case <-g.done:
		}
	}
	g.reseq = NewResequencer(deliver, StripeHoleTimeout, StripeHoldBytes)
	g.reseq.SetNack(StripeNackDelay, g.sender.Request)
	close(g.ready)
	stop := context.AfterFunc(ctx, g.close)
	defer stop()
	go g.monitor()
	g.first.run(deliver)
	g.close()
}

// monitor is the relay's half of the adaptive rule: while its sender loses packets that no queue of its own
// explains, with envelopes waiting or dropped for want of room, it tells the client (StripeSender.Hint), which
// decides whether to open another connection.
func (g *stripeGroup) monitor() {
	ticker := time.NewTicker(StripeSampleEvery)
	defer ticker.Stop()
	var waited [stripeLossWindow]bool
	var lastDrops uint64
	var evidence StripeEvidence
	for i := 0; ; i++ {
		select {
		case <-ticker.C:
		case <-g.done:
			return
		}
		g.mu.Lock()
		members := make([]*stripeMember, 0, len(g.members))
		for m := range g.members {
			members = append(members, m)
		}
		g.mu.Unlock()
		var out, retrans uint64
		for _, m := range members {
			if s, ok := stripeSample(m.tcp); ok {
				o, r := m.judge.Add(s)
				out, retrans = out+o, retrans+r
			}
		}
		overflow, codel := g.queue.Drops()
		waited[i%len(waited)] = g.queue.Waiting() || overflow+codel != lastDrops
		lastDrops = overflow + codel
		demand := false
		for _, w := range waited {
			demand = demand || w
		}
		if evidence.Note(demand && StripeLossy(out, retrans), time.Now()) {
			g.sender.Hint()
			StripeRelayCounters.Hints.Add(1)
		}
	}
}

// close ends the session's every connection. It is idempotent.
func (g *stripeGroup) close() {
	g.closed.Do(func() {
		close(g.done)
		stripeGroups.Delete(g.key.ID)
		g.mu.Lock()
		members := make([]*stripeMember, 0, len(g.members))
		for m := range g.members {
			members = append(members, m)
		}
		g.mu.Unlock()
		for _, m := range members {
			m.close()
		}
		resent, nacks := g.sender.Counts()
		StripeRelayCounters.Resent.Add(resent)
		StripeRelayCounters.Nacks.Add(nacks)
		overflow, codel := g.queue.Drops()
		StripeRelayCounters.QueueOverflow.Add(overflow)
		StripeRelayCounters.QueueCoDel.Add(codel)
		select {
		case <-g.ready:
			stats := g.reseq.Stats()
			StripeRelayCounters.Held.Add(stats.Held)
			StripeRelayCounters.Skipped.Add(stats.Skipped)
			StripeRelayCounters.Late.Add(stats.Late)
			StripeRelayCounters.Duplicates.Add(stats.Duplicates)
			g.reseq.Close()
		default:
		}
	})
}

func (g *stripeGroup) full() bool { return g.queue.DataFull() }

func (g *stripeGroup) send(envelope []byte) error {
	select {
	case <-g.done:
		return net.ErrClosed
	default:
	}
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return errFrame
	}
	g.queue.PushData(bytes.Clone(envelope)) // Dropped when full.
	return nil
}

func (g *stripeGroup) sendCover(envelope []byte) bool {
	select {
	case <-g.done:
		return false
	default:
	}
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return false
	}
	return g.queue.PushCover(bytes.Clone(envelope))
}

func (g *stripeGroup) queueDrops() (overflow, codel uint64) { return g.queue.Drops() }

func (g *stripeGroup) maxEnvelope() int { return MaxDatagramSize }

func (g *stripeGroup) busy() bool {
	if g.queue.Waiting() {
		return true
	}
	srtt, ok := tcpSmoothedRTT(g.first.tcp)
	if !ok || srtt <= 0 {
		return false
	}
	minRTT := time.Duration(g.minRTT.Load())
	if minRTT == 0 || srtt < minRTT {
		g.minRTT.Store(int64(srtt))
		minRTT = srtt
	}
	return cover.Congested(srtt, minRTT)
}

// run serves one member until its connection or the session ends: a writer that pulls from the session's queue,
// and the reader in the caller's goroutine. unnumbered takes plain DATAGRAM capsules (the request flight).
func (m *stripeMember) run(unnumbered func(envelope []byte)) {
	g := m.g
	setStripeLowat(m.tcp)
	var writer sync.WaitGroup
	writer.Go(func() {
		if !m.writeLoop() {
			m.close()
		}
	})
	reader := NewStripeReader(m.body)
	var scratch [MaxDatagramSize]byte
	for {
		payload, seq, kind, err := reader.Next(scratch[:])
		if err == io.EOF && m != g.first {
			// The client retired this connection: everything it sent on it has arrived. The writer sends what it
			// holds and the end capsule; the client closes the connection when it has read that.
			m.stopWriter()
			writer.Wait()
			select {
			case <-m.done:
			case <-m.gone:
			case <-time.After(StripeStall):
			}
			break
		}
		if err != nil {
			break
		}
		switch kind {
		case StripePlain:
			unnumbered(bytes.Clone(payload))
		case StripeNack:
			g.sender.Repair(payload)
		case StripeNumbered:
			err = g.reseq.Push(seq, bytes.Clone(payload))
		}
		if err != nil {
			break
		}
	}
	// The writer may wait on the connection, which only the close ends; the handler must not return while it
	// still writes.
	m.close()
	writer.Wait()
	g.remove(m)
}

// writeLoop reports whether it ended by retiring the connection cleanly (the end capsule was written).
func (m *stripeMember) writeLoop() (retired bool) {
	g := m.g
	buf := make([]byte, 0, StripeSoloBatch+MaxDatagramSize+StripeCapsuleOverhead)
	var out []byte
	pending := func() bool { return g.sender.Pending(m) || (m == g.first && g.pendingFirst()) }
	if m != g.first {
		select { // the first connection begins the numbering
		case <-g.sender.Started():
		case <-m.stop:
			return m.end()
		}
	}
	var rttUpdated time.Time
	for {
		limit := StripeBatch
		if g.count.Load() <= 1 {
			limit = StripeSoloBatch
		} else if m == g.first {
			g.sender.Begin()
		}
		numbering := g.sender.Numbering()
		buf = buf[:0]
		if !g.queue.PopSome(m.stop, pending, func(envelope []byte, _ bool) bool {
			if numbering {
				buf = g.sender.Number(buf, envelope, m)
			} else {
				buf = appendDatagramCapsule(buf, envelope) // one connection: the plain carrier's capsules
			}
			return len(buf) < limit
		}) {
			return m.end()
		}
		// Control capsules (repair requests and repaired envelopes) go first.
		out = append(g.sender.Control(out[:0], m), buf...)
		if len(out) == 0 {
			continue
		}
		if now := time.Now(); m == g.first && now.Sub(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = now
			if target := StripeCoDelTarget; target > 0 {
				g.queue.SetCoDel(target, 20*target)
			} else if rtt, known := tcpSmoothedRTT(m.tcp); known {
				g.queue.SetRTT(rtt)
			}
		}
		var stall *time.Timer
		if m != g.first {
			stall = time.AfterFunc(StripeStall, m.close) // a connection that takes nothing for this long is dead weight
		}
		_, err := m.w.Write(out)
		if err == nil {
			err = m.controller.Flush()
		}
		if stall != nil {
			stall.Stop()
		}
		g.queue.Written()
		if err != nil {
			return false
		}
	}
}

// end finishes the writer: on a connection the client retired (stop without done) it writes the end capsule.
func (m *stripeMember) end() bool {
	select {
	case <-m.done:
		return false
	default:
	}
	if _, err := m.w.Write(AppendStripeEnd(nil)); err != nil {
		return false
	}
	return m.controller.Flush() == nil
}

func (m *stripeMember) close() {
	m.closed.Do(func() {
		close(m.done)
		m.stopWriter()
		_ = m.conn.Close()
	})
}

// serveStripeJoin handles an authorized request that asks to join a striped session (the caller verified the
// bearer). It always handles the request: a join that cannot be admitted is answered 409 and its connection closed,
// and the client carries on with the members it has.
func (h *relayHub) serveStripeJoin(w http.ResponseWriter, r *http.Request, state *h2ConnState, session TLSSession) bool {
	refuse := func(status int) bool {
		w.WriteHeader(status)
		_ = http.NewResponseController(w).Flush() // before the deferred close, so the client reads the status
		StripeRelayCounters.JoinsRefused.Add(1)
		h.counters.refused()
		return true
	}
	if !state.claimed.CompareAndSwap(false, true) {
		return refuse(http.StatusConflict)
	}
	// From here every way out closes the TCP connection, as for a carrier stream.
	defer state.conn.Close()
	id, mac, ok := parseStripeJoin(r.Header.Get(ClientHeader))
	if !ok {
		return refuse(http.StatusConflict)
	}
	value, ok := stripeGroups.Load(id)
	if !ok {
		return refuse(http.StatusConflict)
	}
	g := value.(*stripeGroup)
	if !g.key.verifyJoin(session, mac) {
		return refuse(http.StatusConflict)
	}
	if state.slot != nil && !state.slot.authorize() {
		return refuse(http.StatusServiceUnavailable)
	}
	select {
	case <-g.ready:
	case <-g.done:
		return refuse(http.StatusConflict)
	case <-r.Context().Done():
		return true
	}
	controller := http.NewResponseController(w)
	m := &stripeMember{g: g, w: w, controller: controller, body: r.Body, conn: state.conn, tcp: tcpConnOf(state.conn),
		done: make(chan struct{}), stop: make(chan struct{}), gone: r.Context().Done()}
	if !g.add(m) {
		return refuse(http.StatusConflict)
	}
	if raiser, ok := w.(interface{ RaiseReceiveWindow(stream, conn uint32) }); ok {
		raiser.RaiseReceiveWindow(relayCarrierWindow, relayCarrierWindow)
	}
	if controller.SetReadDeadline(time.Time{}) != nil || controller.SetWriteDeadline(time.Time{}) != nil {
		g.remove(m)
		return true
	}
	w.Header().Set(http3.CapsuleProtocolHeader, ConnectUDPCapsuleValue)
	w.Header().Set(RelayHeader, StripeJoined)
	setRelayPadding(w.Header(), h.firstFlightPadding)
	w.WriteHeader(http.StatusOK)
	if controller.Flush() != nil {
		g.remove(m)
		return true
	}
	StripeRelayCounters.Joins.Add(1)
	g.queue.Wake() // the first connection's writer begins the numbering
	// A plain capsule on a joined connection has no place; drop it.
	m.run(func([]byte) {})
	return true
}
