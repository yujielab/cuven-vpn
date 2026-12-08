package wg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/internal/crash"
	"github.com/yujielab/cuven-vpn/core/internal/sendq"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// The client half of TCP carrier striping (cuventransport/stripe.go; R18 robustness, sub-track tcp-stripe). 实验性,
// off unless SetTCPStripes is called with 2 or more: a carrier then asks the relay for a striped session, and, when
// the relay grants one, spreads the session's envelopes over up to that many TLS connections. Everything above the
// carrier (the codec, the manager, WireGuard) sees one tcpCarrier as before; a relay without striping grants
// nothing and the carrier runs unchanged. The h2lite HTTP/2 layer does not stripe.

var (
	tcpStripes        atomic.Int32
	tcpStripeAdaptive atomic.Bool
)

// SetTCPStripes sets how many connections a TCP carrier session may use (实验性; 0 or 1: one, as today). It applies
// to carriers opened after the call.
func SetTCPStripes(n int) {
	tcpStripes.Store(int32(min(max(n, 0), cuventransport.StripeMaxMembers)))
}

// SetTCPStripeAdaptive chooses when a striped session opens its further connections: at once (false, the
// default), or only while the kernel reports loss on the connections it has and data is waiting (true), closing
// them again once the path has been clean for a while. With it, a clean path keeps one connection.
func SetTCPStripeAdaptive(on bool) { tcpStripeAdaptive.Store(on) }

// TCPStripeStats describe the process's striped TCP carriers (lab visibility).
type TCPStripeStats struct {
	// Sessions were granted striping; Joined and JoinFailed count further connections; Closed counts those that
	// ended before their session did; Retired counts those the adaptive rule closed.
	Sessions, Joined, JoinFailed, Closed, Retired uint64
	// Members is the connection count of the newest striped session, the first included.
	Members int
	// Resequencer counters of ended sessions plus the newest one's.
	Held, Skipped, Late uint64
	MaxHeldBytes        int
	// Resent, Nacks and Duplicates are the newest session's repair counters: envelopes sent again on another
	// connection, repair requests sent, and envelopes that arrived twice.
	Resent, Nacks, Duplicates uint64
	// QueueOverflow and QueueCoDel are the newest session's send queue drops; Retransmits and SegmentsOut sum its
	// live connections' kernel counters.
	QueueOverflow, QueueCoDel, Retransmits, SegmentsOut uint64
	// Queued is the newest session's send queue length now.
	Queued int
}

var tcpStripeCounters struct {
	sessions, joined, joinFailed, closed, retired atomic.Uint64
	held, skipped, late                           atomic.Uint64
	maxHeld                                       atomic.Int64
	newest                                        atomic.Pointer[tcpStripe]
}

// ReadTCPStripeStats returns the counters.
func ReadTCPStripeStats() TCPStripeStats {
	c := &tcpStripeCounters
	s := TCPStripeStats{
		Sessions: c.sessions.Load(), Joined: c.joined.Load(), JoinFailed: c.joinFailed.Load(), Closed: c.closed.Load(),
		Retired: c.retired.Load(), Held: c.held.Load(), Skipped: c.skipped.Load(), Late: c.late.Load(),
		MaxHeldBytes: int(c.maxHeld.Load()),
	}
	if n := c.newest.Load(); n != nil {
		s.Members = int(n.count.Load())
		s.QueueOverflow, s.QueueCoDel = n.c.queue.Drops()
		s.Queued = n.c.queue.DataQueued()
		s.Resent, s.Nacks = n.sender.Counts()
		s.Duplicates = n.reseq.Stats().Duplicates
		n.mu.Lock()
		for l := range n.members {
			if info, ok := readTCPInfo(l.conn.tcp); ok {
				s.Retransmits += info.retransmits
				s.SegmentsOut += info.segmentsOut
			}
		}
		n.mu.Unlock()
		select {
		case <-n.done:
		default:
			r := n.reseq.Stats()
			s.Held, s.Skipped, s.Late = s.Held+r.Held, s.Skipped+r.Skipped, s.Late+r.Late
			s.MaxHeldBytes = max(s.MaxHeldBytes, r.MaxHeldBytes)
		}
	}
	return s
}

const (
	// stripeJoinGap spaces a session's further connections apart, with jitter, so they do not leave as one burst.
	stripeJoinGap = 150 * time.Millisecond
	// stripeRetry is the wait after a failed or lost connection before the session opens another.
	stripeRetry = 2 * time.Second
	// The adaptive rule (cuventransport.StripeJudge holds the judgement and its constants): a sample every
	// stripeSample; a connection is added, at most one per stripeGrowGap, while this end's sender is lossy with
	// envelopes waiting or the relay reported the same of its sender within stripeHintFor; all further connections
	// are retired after stripeShrinkAfter without either.
	stripeSample      = cuventransport.StripeSampleEvery
	stripeGrowGap     = 500 * time.Millisecond
	stripeHintFor     = time.Second
	stripeShrinkAfter = 30 * time.Second
)

// tcpStripe is a tcpCarrier's striped session.
type tcpStripe struct {
	c   *tcpCarrier
	key cuventransport.StripeKey
	// limit is the most connections the session opens: the client's wish, lowered to what it has once the relay
	// refuses more (its -tcp-stripe is not announced). refusals belongs to manage's goroutine.
	limit    atomic.Int32
	refusals int
	// hinted is when the relay last reported loss on its sender (UnixNano).
	hinted atomic.Int64
	// evidence is the adaptive rule's memory of this end's lossy samples (manage's goroutine only).
	evidence  cuventransport.StripeEvidence
	demand    cuventransport.StripeDemand
	lastDrops uint64
	sender    *cuventransport.StripeSender
	reseq     *cuventransport.Resequencer
	done      chan struct{}
	once      sync.Once
	count     atomic.Int32

	mu      sync.Mutex
	members map[*stripeLink]struct{}
}

// stripeLink is one connection of a striped session: the carrier itself (first), or a joined one.
type stripeLink struct {
	s     *tcpStripe
	conn  *tcpCarrier // The connection's holder; the session's carrier for the first.
	first bool
	body  io.ReadCloser
	out   io.WriteCloser
	done  chan struct{}
	once  sync.Once
	// stop ends the writer: closed with done, or alone when the link is retired (retire), and the writer then ends
	// the request body so the relay ends its half.
	stop    chan struct{}
	stopped sync.Once
	retired atomic.Bool
	// judge is the adaptive rule's view of this connection (manage's goroutine only).
	judge cuventransport.StripeJudge
}

// stripeWanted is the member count a new carrier asks for: 0 for none.
func stripeWanted() int {
	if n := int(tcpStripes.Load()); n > 1 {
		return n
	}
	return 0
}

// askStripe adds NEG stp to the carrier's request while the switch is on. The positions travel in a fixed-width
// item, so the request is as long as without it.
func (c *tcpCarrier) askStripe() {
	if stripeWanted() > 0 {
		c.opts.client.Bits = c.opts.client.Bits.With(cuventransport.NegStp)
	}
}

// startStripe starts the striped session the relay granted, taking over the carrier's stream (body, out) in place
// of readLoop and writeLoop. It reports false, having done nothing, when the relay granted none.
func (c *tcpCarrier) startStripe(_ http.Header, body io.ReadCloser, out io.WriteCloser, earlyDone <-chan struct{}) bool {
	wanted := stripeWanted()
	if wanted == 0 || !c.opts.client.Bits.Has(cuventransport.NegStp) || !c.relayFeatures().Granted(cuventransport.NegStp) {
		return false
	}
	key, err := cuventransport.NewStripeKey(c.opts.relayKey, chrometls.Session(c.tls))
	if err != nil {
		return false
	}
	s := &tcpStripe{c: c, key: key, done: make(chan struct{}), members: map[*stripeLink]struct{}{}}
	s.limit.Store(int32(wanted))
	s.reseq = cuventransport.NewResequencer(func(envelope []byte) {
		select {
		case c.incoming <- envelope:
		default:
		}
	}, cuventransport.StripeHoleTimeout, cuventransport.StripeHoldBytes)
	s.sender = cuventransport.NewStripeSender(c.queue.Wake)
	s.reseq.SetNack(cuventransport.StripeNackDelay, s.sender.Request)
	c.striped.Store(true)
	context.AfterFunc(c.ctx, s.close)
	first := &stripeLink{s: s, conn: c, first: true, body: body, out: out, done: make(chan struct{}), stop: make(chan struct{})}
	s.members[first] = struct{}{}
	s.count.Store(1)
	tcpStripeCounters.sessions.Add(1)
	tcpStripeCounters.newest.Store(s)
	crash.Go("wg/tcp_stripe first.read", first.readLoop)
	crash.Go("wg/tcp_stripe first.write", func() {
		select {
		case <-earlyDone:
		case <-c.ctx.Done():
			return
		}
		first.writeLoop()
	})
	crash.Go("wg/tcp_stripe manage", s.manage)
	return true
}

func (s *tcpStripe) close() {
	s.once.Do(func() {
		close(s.done)
		s.mu.Lock()
		links := make([]*stripeLink, 0, len(s.members))
		for l := range s.members {
			links = append(links, l)
		}
		s.mu.Unlock()
		for _, l := range links {
			l.close()
		}
		r := s.reseq.Stats()
		tcpStripeCounters.held.Add(r.Held)
		tcpStripeCounters.skipped.Add(r.Skipped)
		tcpStripeCounters.late.Add(r.Late)
		for {
			m := tcpStripeCounters.maxHeld.Load()
			if int64(r.MaxHeldBytes) <= m || tcpStripeCounters.maxHeld.CompareAndSwap(m, int64(r.MaxHeldBytes)) {
				break
			}
		}
		s.reseq.Close()
	})
}

// close ends one connection; the first one's end is the carrier's.
func (l *stripeLink) close() {
	l.once.Do(func() {
		close(l.done)
		l.stopWriter()
		s := l.s
		s.mu.Lock()
		delete(s.members, l)
		s.count.Store(int32(len(s.members)))
		s.mu.Unlock()
		if l.first {
			s.c.Close()
			return
		}
		select {
		case <-s.done:
		default:
			if !l.retired.Load() {
				tcpStripeCounters.closed.Add(1)
			}
		}
		l.conn.Close()
	})
}

func (l *stripeLink) readLoop() {
	defer l.close()
	defer l.body.Close()
	reader := cuventransport.NewStripeReader(l.body)
	var scratch [cuventransport.MaxDatagramSize]byte
	for {
		payload, seq, kind, err := reader.Next(scratch[:])
		if err != nil {
			return
		}
		switch kind {
		case cuventransport.StripeNumbered:
			if l.s.reseq.Push(seq, bytes.Clone(payload)) != nil {
				return
			}
		case cuventransport.StripeNack:
			l.s.sender.Repair(payload)
		case cuventransport.StripeEnd:
			return // a retired link: the relay has sent everything it had for it
		case cuventransport.StripeHint:
			l.s.hinted.Store(time.Now().UnixNano())
		case cuventransport.StripePlain:
			select {
			case l.s.c.incoming <- bytes.Clone(payload):
			default:
			}
		}
	}
}

// writeLoop pulls envelopes from the carrier's queue whenever this connection takes more, numbering them as they
// leave the queue.
func (l *stripeLink) writeLoop() {
	s, c := l.s, l.s.c
	defer func() {
		if l.retired.Load() {
			select {
			case <-l.done:
			default:
				// Retired: end the request body; readLoop closes the link when the relay's end capsule arrives.
				_ = l.out.Close()
				return
			}
		}
		l.close()
	}()
	netpath.SetNotSentLowat(l.conn.tcp, cuventransport.StripeLowat)
	buf := make([]byte, 0, cuventransport.StripeSoloBatch+cuventransport.MaxDatagramSize+cuventransport.StripeCapsuleOverhead)
	var out []byte
	pending := func() bool {
		return s.sender.Pending(l) || (l.first && s.count.Load() > 1 && !s.sender.Numbering())
	}
	if !l.first {
		select { // the first connection begins the numbering
		case <-s.sender.Started():
		case <-l.stop:
			return
		}
	}
	var rttUpdated time.Time
	for {
		limit := cuventransport.StripeBatch
		if s.count.Load() <= 1 {
			limit = cuventransport.StripeSoloBatch
		} else if l.first {
			s.sender.Begin()
		}
		numbering := s.sender.Numbering()
		buf = buf[:0]
		if !c.queue.PopSome(l.stop, pending, func(capsule []byte, _ bool) bool {
			if !numbering {
				buf = append(buf, capsule...) // one connection: the plain carrier's capsules
			} else if envelope, ok := tcpCapsuleEnvelope(capsule); ok {
				buf = s.sender.Number(buf, envelope, l)
			}
			return len(buf) < limit
		}) {
			return
		}
		// Control capsules (repair requests and repaired envelopes) go first.
		out = append(s.sender.Control(out[:0], l), buf...)
		if len(out) == 0 {
			continue
		}
		if now := time.Now(); l.first && now.Sub(rttUpdated) >= sendq.RTTUpdate {
			rttUpdated = now
			if target := cuventransport.StripeCoDelTarget; target > 0 {
				c.queue.SetCoDel(target, 20*target)
			} else if info, known := c.kernelInfo(); known {
				c.queue.SetRTT(info.srtt)
			}
		}
		var stall *time.Timer
		if !l.first {
			stall = time.AfterFunc(cuventransport.StripeStall, l.close) // its kernel takes nothing: open another
		}
		_, err := l.out.Write(out)
		if stall != nil {
			stall.Stop()
		}
		c.queue.Written()
		if err != nil {
			l.close()
			return
		}
	}
}

// tcpCapsuleEnvelope returns the envelope of a queued DATAGRAM capsule (appendTCPCapsule, writeSealed).
func tcpCapsuleEnvelope(capsule []byte) ([]byte, bool) {
	if len(capsule) < 3 || capsule[0] != 0 {
		return nil, false
	}
	length, n, err := quicvarint.Parse(capsule[1:])
	if err != nil || 1+n+int(length) != len(capsule) || length < 2 || capsule[1+n] != 0 {
		return nil, false
	}
	return capsule[1+n+1:], true
}

// manage opens and retires the session's further connections.
func (s *tcpStripe) manage() {
	adaptive := tcpStripeAdaptive.Load()
	wait := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-s.done:
			return false
		}
	}
	jitter := func(d time.Duration) time.Duration { return d/2 + rand.N(d) }
	if !adaptive {
		for {
			if s.count.Load() >= s.limit.Load() {
				if !wait(stripeSample) {
					return
				}
				continue
			}
			if !wait(jitter(stripeJoinGap)) {
				return
			}
			if !s.join() && !wait(jitter(stripeRetry)) {
				return
			}
		}
	}
	var lastLoss, lastJoin time.Time
	for wait(stripeSample) {
		now := time.Now()
		if s.lossy() {
			lastLoss = now
			if s.count.Load() < s.limit.Load() && now.Sub(lastJoin) >= stripeGrowGap {
				lastJoin = now
				if !s.join() && !wait(jitter(stripeRetry)) {
					return
				}
			}
			continue
		}
		if s.count.Load() > 1 && !lastLoss.IsZero() && now.Sub(lastLoss) >= stripeShrinkAfter {
			s.retire()
			lastLoss = time.Time{}
		}
	}
}

// lossy reports whether the path lost packets over the last samples, in a direction that was in use, and not by
// the session's own doing: toward the relay, the kernel retransmitted a share of what it sent, on connections
// whose round trip stayed near its minimum (cuventransport.StripeJudge), while envelopes waited, so one
// connection's rate is what holds the session back; from the relay, the relay said the same of its sender.
func (s *tcpStripe) lossy() bool {
	s.mu.Lock()
	links := make([]*stripeLink, 0, len(s.members))
	for l := range s.members {
		links = append(links, l)
	}
	s.mu.Unlock()
	var out, retrans uint64
	for _, l := range links {
		info, ok := readTCPInfo(l.conn.tcp)
		if !ok {
			continue
		}
		o, r := l.judge.Add(cuventransport.StripeSample{SRTT: info.srtt, Out: info.segmentsOut, Retrans: info.retransmits})
		out, retrans = out+o, retrans+r
	}
	overflow, codel := s.c.queue.Drops()
	wanted := s.demand.Note(s.c.queue.Waiting() || overflow+codel != s.lastDrops)
	s.lastDrops = overflow + codel
	up := s.evidence.Note(wanted && cuventransport.StripeLossy(out, retrans), time.Now())
	down := time.Since(time.Unix(0, s.hinted.Load())) < stripeHintFor
	return up || down
}

// retire closes every joined connection (the path has been clean): each stops taking envelopes, ends its request
// body so the relay ends its half, and closes once the relay has, or after a bound.
func (s *tcpStripe) retire() {
	s.mu.Lock()
	var links []*stripeLink
	for l := range s.members {
		if !l.first {
			links = append(links, l)
		}
	}
	s.mu.Unlock()
	for _, l := range links {
		tcpStripeCounters.retired.Add(1)
		l.retired.Store(true)
		l.stopWriter()
		time.AfterFunc(cuventransport.StripeStall, l.close) // the bound, should the relay's end capsule never come
	}
}

func (l *stripeLink) stopWriter() { l.stopped.Do(func() { close(l.stop) }) }

// join opens one more connection and adds it to the session.
func (s *tcpStripe) join() bool {
	ctx, cancel := context.WithTimeout(context.Background(), tcpAuthorizeTimeout+4*time.Second)
	defer cancel()
	stop := context.AfterFunc(s.c.ctx, cancel)
	defer stop()
	conn, err := dialTCPCarrier(ctx, s.c.opts)
	if err != nil {
		tcpStripeCounters.joinFailed.Add(1)
		return false
	}
	body, out, err := conn.joinStripe(ctx, s.key)
	if err != nil {
		conn.Close()
		tcpStripeCounters.joinFailed.Add(1)
		// The relay answered the TLS handshake and then did not admit the connection: after two in a row the
		// session keeps what it has (the relay's limit, which it does not announce, or a relay that stopped
		// striping), instead of knocking again and again.
		if s.refusals++; s.refusals >= 2 {
			s.limit.Store(s.count.Load())
		}
		return false
	}
	s.refusals = 0
	l := &stripeLink{s: s, conn: conn, body: body, out: out, done: make(chan struct{}), stop: make(chan struct{})}
	s.mu.Lock()
	select {
	case <-s.done:
		s.mu.Unlock()
		conn.Close()
		return false
	default:
	}
	s.members[l] = struct{}{}
	s.count.Store(int32(len(s.members)))
	s.mu.Unlock()
	tcpStripeCounters.joined.Add(1)
	crash.Go("wg/tcp_stripe link.read", l.readLoop)
	crash.Go("wg/tcp_stripe link.write", l.writeLoop)
	s.c.queue.Wake() // the first connection's writer begins the numbering
	return true
}

var errStripeRefused = errors.New("Cuven relay refused the stripe connection")

// joinStripe sends a joining connection's request on c, a phase 1 connection (dialTCPCarrier), and returns the
// stream's two halves.
func (c *tcpCarrier) joinStripe(ctx context.Context, key cuventransport.StripeKey) (io.ReadCloser, io.WriteCloser, error) {
	session := chrometls.Session(c.tls)
	authorization, err := cuventransport.HTTPS2Authorization(c.opts.relayKey, session)
	if err != nil {
		return nil, nil, &tcpStageError{stage: "authorization", err: err}
	}
	join, err := key.JoinHeader(session, len(c.opts.client.Header()))
	if err != nil {
		return nil, nil, &tcpStageError{stage: "stripe token", err: err}
	}
	client, err := chrometls.NewHTTP2ClientConn(c.tls)
	if err != nil {
		return nil, nil, &tcpStageError{stage: "HTTP/2", err: err}
	}
	body, bodyWriter := io.Pipe()
	c.mu.Lock()
	c.client, c.closeBody = client, func() { _ = bodyWriter.CloseWithError(net.ErrClosed) }
	c.mu.Unlock()
	if c.ctx.Err() != nil {
		return nil, nil, net.ErrClosed
	}
	request := (&http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: c.opts.authority, Path: cuventransport.StreamPathForKey(c.opts.relayKey)},
		Host:   c.opts.authority,
		Header: http.Header{
			"Authorization":             {authorization},
			http3.CapsuleProtocolHeader: {cuventransport.ConnectUDPCapsuleValue},
			"Content-Type":              {"application/octet-stream"},
			cuventransport.ClientHeader: {join},
			"User-Agent":                {""},
		},
		Body:          body,
		ContentLength: -1,
	}).WithContext(c.ctx)
	type result struct {
		response *http.Response
		err      error
	}
	results := make(chan result, 1)
	go func() {
		defer crash.Guard("wg/tcp_stripe join")
		response, err := client.RoundTrip(request)
		results <- result{response, err}
	}()
	var response *http.Response
	select {
	case r := <-results:
		if r.err != nil {
			return nil, nil, &tcpStageError{stage: "request", err: r.err}
		}
		response = r.response
	case <-ctx.Done():
		go func() {
			defer crash.Guard("wg/tcp_stripe join late")
			if r := <-results; r.response != nil {
				r.response.Body.Close()
			}
		}()
		return nil, nil, ctx.Err()
	}
	if response.StatusCode != http.StatusOK ||
		strings.TrimSpace(response.Header.Get(http3.CapsuleProtocolHeader)) != cuventransport.ConnectUDPCapsuleValue ||
		strings.TrimSpace(response.Header.Get(cuventransport.RelayHeader)) != cuventransport.StripeJoined {
		response.Body.Close()
		return nil, nil, fmt.Errorf("%w (HTTP %d)", errStripeRefused, response.StatusCode)
	}
	return response.Body, bodyWriter, nil
}
