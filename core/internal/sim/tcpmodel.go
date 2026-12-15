//go:build sim

package sim

import (
	"encoding/binary"
	"math"
	"net"
	"time"
)

// peerOf returns the address a conn of the model writes to: its RemoteAddr.
func peerOf(c net.PacketConn) net.Addr {
	if r, ok := c.(interface{ RemoteAddr() net.Addr }); ok {
		return r.RemoteAddr()
	}
	return nil
}

// The TCP model stands in for gVisor's TCP in the bubble (spike result, TestSpikeGVisorDurability): a segment-level
// sender and receiver with SACK loss recovery (an RFC 6675 scoreboard, three SACK blocks per ACK), Karn's RTT
// samples, delayed ACKs, RFC 6298 retransmission timeouts and either Reno or CUBIC (RFC 9438, with a HyStart-style delay exit from
// slow start) window growth, running over the same Path as QUIC, so a TCP A/B label sees the same policer, queue and
// loss. It is a model of a kernel TCP, not one: no pacing, no receive window limit, no RACK. Its calibration against the real-time harness's kernel TCP cells is part of the Sim rows (F8), not of
// the spike.

// CC is a congestion controller of the TCP model.
type CC int

// Congestion controllers.
const (
	Reno CC = iota
	Cubic
)

// TCPOptions configure one transfer.
type TCPOptions struct {
	// Bytes is the transfer size, rounded up to whole segments.
	Bytes int64
	// MSS is the segment payload; 0 selects 1400.
	MSS int
	CC  CC
	// InitialWindow is in segments; 0 selects 10 (RFC 6928).
	InitialWindow int
	// NoHyStart turns CUBIC's HyStart delay exit off (slow start then ends at the first loss only).
	NoHyStart bool
	// Deadline, when not zero, ends the transfer after that much virtual time, delivered or not.
	Deadline time.Duration
	// Trace, when not nil, is called after every ACK and timeout with the virtual time since the start, the
	// window and the segments delivered in order so far.
	Trace func(at time.Duration, cwnd float64, delivered uint32)
}

// TCPResult reports one transfer.
type TCPResult struct {
	// Bytes is the payload delivered in order; Partial marks a transfer the deadline ended.
	Bytes       int64
	Partial     bool
	Duration    time.Duration
	Retransmits int
	Timeouts    int
}

// Goodput is the transfer's payload rate in bits per second.
func (r TCPResult) Goodput() float64 {
	if r.Duration <= 0 {
		return 0
	}
	return float64(r.Bytes*8) / r.Duration.Seconds()
}

const (
	segData   = 1
	segAck    = 2
	segHdr    = 9 // type, seq or cumulative ack (uint32), total segments (uint32) or SACK block count (byte)
	sackSlots = 3
	ackSize   = segHdr + sackSlots*8
)

const (
	minRTO = 200 * time.Millisecond // Linux's floor; RFC 6298 says 1 s
	maxRTO = 60 * time.Second
	// dupThresh: a hole with this many segments SACKed above it is lost (RFC 6675).
	dupThresh = 3
)

// TCPDownload runs one TCP download from the relay end (1) to the client end (0) of path, inside the caller's
// bubble, and returns when the client has every byte. It owns both endpoints' reads while it runs; close the
// endpoints afterwards to end its readers.
func TCPDownload(path *Path, opts TCPOptions) TCPResult {
	return TCPTransfer(path.Endpoint(0), path.Endpoint(1), opts)
}

// TCPTransfer runs one TCP transfer from sender to receiver, each a net.PacketConn whose WriteTo reaches the other
// (its RemoteAddr when it has one): a Path's endpoints, or two ends of a tunnel (DatagramConn). It returns when the
// receiver has every byte; close both conns afterwards to end its readers.
func TCPTransfer(receiver, sender net.PacketConn, opts TCPOptions) TCPResult {
	if opts.MSS == 0 {
		opts.MSS = 1400
	}
	if opts.InitialWindow == 0 {
		opts.InitialWindow = 10
	}
	total := uint32((opts.Bytes + int64(opts.MSS) - 1) / int64(opts.MSS))
	done := make(chan time.Time, 1)
	stop := make(chan struct{})
	go tcpReceive(receiver, total, done, stop)
	result := tcpSend(sender, total, opts, done, stop)
	if !result.Partial {
		result.Bytes = int64(total) * int64(opts.MSS)
	}
	return result
}

// delayedAck is the receiver's delayed-ACK timer (Linux's minimum, 40 ms).
const delayedAck = 40 * time.Millisecond

// tcpReceive acknowledges like a kernel receiver with delayed ACKs: every second in-order segment, at once for a
// segment out of order or one that fills a hole, and otherwise within delayedAck. An ACK carries the cumulative ack
// and up to three SACK blocks, the lowest above it.
func tcpReceive(end net.PacketConn, total uint32, done chan<- time.Time, stop <-chan struct{}) {
	segs := make(chan uint32, 1024)
	go func() {
		defer close(segs)
		buf := make([]byte, 2048)
		for {
			n, _, err := end.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < segHdr || buf[0] != segData {
				continue
			}
			select {
			case segs <- binary.BigEndian.Uint32(buf[1:]):
			case <-stop:
				return
			}
		}
	}()
	var have []bool // grows with the highest segment seen
	var next, highest uint32
	ack := make([]byte, ackSize)
	pending := 0
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	sendAck := func() {
		pending = 0
		timer.Stop()
		ack[0] = segAck
		binary.BigEndian.PutUint32(ack[1:], next)
		blocks := 0
		for seq := next; seq < highest && blocks < sackSlots; {
			if !have[seq] {
				seq++
				continue
			}
			end := seq
			for end < highest && have[end] {
				end++
			}
			binary.BigEndian.PutUint32(ack[segHdr+blocks*8:], seq)
			binary.BigEndian.PutUint32(ack[segHdr+blocks*8+4:], end)
			blocks++
			seq = end
		}
		ack[5] = byte(blocks)
		_, _ = end.WriteTo(ack[:segHdr+blocks*8], peerOf(end))
	}
	for {
		select {
		case <-stop:
			return
		case <-timer.C:
			if pending > 0 {
				sendAck()
			}
			continue
		case seq, ok := <-segs:
			if !ok {
				return
			}
			if seq >= total {
				continue
			}
			if int(seq) >= len(have) {
				have = append(have, make([]bool, int(seq)+1-len(have)+len(have)/2)...)
			}
			inOrder := seq == next && highest <= next
			have[seq] = true
			highest = max(highest, seq+1)
			for next < total && int(next) < len(have) && have[next] {
				next++
			}
			pending++
			if !inOrder || pending >= 2 || next == total {
				sendAck()
			} else if pending == 1 {
				timer.Reset(delayedAck)
			}
			if next == total {
				select {
				case done <- time.Now():
				default:
				}
			}
		}
	}
}

// ackInfo is one parsed ACK.
type ackInfo struct {
	cum    uint32
	blocks [sackSlots][2]uint32
	n      int
}

// sender is the TCP model's sender state, in segments.
type sender struct {
	opts      TCPOptions
	total     uint32
	una, next uint32
	cwnd      float64
	ssthresh  float64
	sacked    []bool
	// highSack is one past the highest SACKed segment.
	highSack uint32
	// lostBelow: after a timeout, every unSACKed segment below it is lost.
	lostBelow uint32
	recovery  bool
	// recover is the highest segment sent when the last loss response (fast recovery or timeout) began; no new loss
	// response starts until the cumulative ack passes it (RFC 6582), -1 before the first.
	recover int64
	// retxEpoch[seq] is the loss epoch in which seq was last retransmitted; epoch counts recoveries and timeouts.
	retxEpoch []uint32
	epoch     uint32
	everRetx  []bool
	sentAt    []time.Time
	srtt      time.Duration
	rvar      time.Duration
	minRTT    time.Duration
	rto       time.Duration
	// HyStart state: the minimum RTT of this round and the last, and this round's samples.
	roundEnd     uint32
	roundMin     time.Duration
	lastRoundMin time.Duration
	roundSamples int
	// CUBIC state.
	wMax      float64
	cubicAt   time.Time
	ackedSeen float64
	result    TCPResult
}

func tcpSend(end net.PacketConn, total uint32, opts TCPOptions, done <-chan time.Time, stop chan struct{}) TCPResult {
	s := &sender{
		opts: opts, total: total, cwnd: float64(opts.InitialWindow), ssthresh: math.Inf(1), rto: time.Second,
		epoch: 1, recover: -1,
	}
	acks := make(chan ackInfo, 1024)
	go func() {
		buf := make([]byte, 64)
		for {
			n, _, err := end.ReadFrom(buf)
			if err != nil {
				close(acks)
				return
			}
			if n < segHdr || buf[0] != segAck {
				continue
			}
			a := ackInfo{cum: binary.BigEndian.Uint32(buf[1:]), n: min(int(buf[5]), sackSlots, (n-segHdr)/8)}
			for i := range a.n {
				a.blocks[i] = [2]uint32{binary.BigEndian.Uint32(buf[segHdr+i*8:]), binary.BigEndian.Uint32(buf[segHdr+i*8+4:])}
			}
			select {
			case acks <- a:
			case <-stop:
				return
			}
		}
	}()
	segment := make([]byte, segHdr+opts.MSS)
	segment[0] = segData
	send := func(seq uint32) {
		s.ensure(seq)
		binary.BigEndian.PutUint32(segment[1:], seq)
		binary.BigEndian.PutUint32(segment[5:], total)
		_, _ = end.WriteTo(segment, peerOf(end))
		if !s.sentAt[seq].IsZero() {
			s.everRetx[seq] = true
			s.retxEpoch[seq] = s.epoch
			s.result.Retransmits++
		}
		s.sentAt[seq] = time.Now()
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	rearm := func() {
		timer.Stop()
		select {
		case <-timer.C:
		default:
		}
		if s.una < s.next {
			timer.Reset(s.rto)
		}
	}
	start := time.Now()
	var deadline <-chan time.Time
	if opts.Deadline > 0 {
		t := time.NewTimer(opts.Deadline)
		defer t.Stop()
		deadline = t.C
	}
	for {
		armed := s.una < s.next
		s.transmit(send)
		if !armed && s.una < s.next {
			rearm()
		}
		select {
		case at := <-done:
			close(stop)
			s.result.Duration = at.Sub(start)
			return s.result
		case at := <-deadline:
			close(stop)
			s.result.Duration = at.Sub(start)
			s.result.Bytes = int64(s.una) * int64(opts.MSS)
			s.result.Partial = true
			return s.result
		case a, ok := <-acks:
			if !ok {
				return s.result
			}
			if s.onAck(a) {
				rearm()
			}
			if opts.Trace != nil {
				opts.Trace(time.Since(start), s.cwnd, s.una)
			}
		case <-timer.C:
			s.onTimeout()
			if opts.Trace != nil {
				opts.Trace(time.Since(start), s.cwnd, s.una)
			}
			s.transmit(send)
			rearm()
		}
	}
}

// ensure grows the per-segment state to hold seq: a long transfer that a deadline ends never allocates its whole
// length.
func (s *sender) ensure(seq uint32) {
	if int(seq) < len(s.sentAt) {
		return
	}
	n := int(seq) + 1 + len(s.sentAt)/2
	s.sacked = append(s.sacked, make([]bool, n-len(s.sacked))...)
	s.retxEpoch = append(s.retxEpoch, make([]uint32, n-len(s.retxEpoch))...)
	s.everRetx = append(s.everRetx, make([]bool, n-len(s.everRetx))...)
	s.sentAt = append(s.sentAt, make([]time.Time, n-len(s.sentAt))...)
}

// lost reports whether the unSACKed segment seq is lost: dupThresh segments are SACKed above it, or a timeout
// declared it lost.
func (s *sender) lost(seq uint32) bool {
	return seq < s.lostBelow || seq+dupThresh <= s.highSack
}

// transmit sends while the pipe (RFC 6675: segments believed in the network) is below the window: lost segments
// not yet retransmitted in this epoch first, then new data.
func (s *sender) transmit(send func(uint32)) {
	pipe := 0
	var holes []uint32
	for seq := s.una; seq < s.next; seq++ {
		if s.sacked[seq] {
			continue
		}
		if s.lost(seq) && s.retxEpoch[seq] != s.epoch {
			holes = append(holes, seq)
			continue
		}
		pipe++
	}
	for float64(pipe) < s.cwnd {
		switch {
		case len(holes) > 0:
			send(holes[0])
			holes = holes[1:]
		case s.next < s.total:
			send(s.next)
			s.next++
		default:
			return
		}
		pipe++
	}
}

func (s *sender) beta() float64 {
	if s.opts.CC == Cubic {
		return 0.7
	}
	return 0.5
}

// onAck processes an ACK and reports whether the cumulative ack advanced.
func (s *sender) onAck(a ackInfo) bool {
	for _, b := range a.blocks[:a.n] {
		for seq := max(b[0], s.una); seq < min(b[1], s.next); seq++ {
			if !s.sacked[seq] {
				s.sacked[seq] = true
				if !s.everRetx[seq] {
					s.sample(time.Since(s.sentAt[seq]))
				}
			}
		}
		s.highSack = max(s.highSack, min(b[1], s.next))
	}
	advanced := a.cum > s.una && a.cum <= s.next
	if advanced {
		newly := 0.0
		for seq := s.una; seq < a.cum; seq++ {
			if !s.sacked[seq] {
				newly++
				if !s.everRetx[seq] {
					s.sample(time.Since(s.sentAt[seq]))
				}
			}
		}
		s.una = a.cum
		s.highSack = max(s.highSack, s.una)
		if s.recovery && int64(s.una) > s.recover {
			s.recovery = false
		}
		if !s.recovery {
			s.grow(newly)
		}
		s.endRound()
	}
	// Enter recovery at the first loss the scoreboard shows outside one.
	if !s.recovery && int64(s.una) > s.recover && s.una < s.next && s.lost(s.una) && !s.sacked[s.una] {
		s.reduce()
		s.cwnd = s.ssthresh
		s.recovery = true
		s.recover = int64(s.next) - 1
		s.epoch++
	}
	return advanced
}

func (s *sender) reduce() {
	s.wMax = s.cwnd
	s.ssthresh = max(s.cwnd*s.beta(), 2)
	s.cubicAt = time.Time{}
}

func (s *sender) grow(acked float64) {
	if acked <= 0 {
		return
	}
	if s.cwnd < s.ssthresh {
		s.cwnd += acked
		return
	}
	if s.opts.CC == Reno {
		s.cwnd += acked / s.cwnd
		return
	}
	// CUBIC (RFC 9438): W(t) = C·(t−K)³ + Wmax, with the Reno-friendly estimate as a floor; at most 1.5·cwnd.
	const c = 0.4
	now := time.Now()
	if s.cubicAt.IsZero() {
		s.cubicAt = now
		s.ackedSeen = 0
		if s.wMax < s.cwnd {
			s.wMax = s.cwnd
		}
	}
	s.ackedSeen += acked
	k := math.Cbrt(s.wMax * (1 - s.beta()) / c)
	t := now.Sub(s.cubicAt).Seconds() + s.srtt.Seconds()
	target := c*math.Pow(t-k, 3) + s.wMax
	alpha := 3 * (1 - s.beta()) / (1 + s.beta())
	reno := s.wMax*s.beta() + alpha*s.ackedSeen/s.cwnd
	target = min(max(target, reno), 1.5*s.cwnd)
	if target > s.cwnd {
		s.cwnd += (target - s.cwnd) / s.cwnd * acked
	} else {
		s.cwnd += acked / (100 * s.cwnd)
	}
}

func (s *sender) onTimeout() {
	if s.una >= s.next {
		return
	}
	s.result.Timeouts++
	s.reduce()
	s.cwnd = 1
	s.recovery = false
	s.lostBelow = s.next
	s.recover = int64(s.next) - 1
	s.epoch++
	s.rto = min(s.rto*2, maxRTO)
}

// sample updates the RTT estimate (RFC 6298) and the round's minimum RTT for HyStart.
func (s *sender) sample(rtt time.Duration) {
	if s.srtt == 0 {
		s.srtt, s.rvar = rtt, rtt/2
	} else {
		diff := s.srtt - rtt
		if diff < 0 {
			diff = -diff
		}
		s.rvar = (3*s.rvar + diff) / 4
		s.srtt = (7*s.srtt + rtt) / 8
	}
	if s.minRTT == 0 || rtt < s.minRTT {
		s.minRTT = rtt
	}
	s.rto = min(max(s.srtt+4*s.rvar, minRTO), maxRTO)
	if s.roundMin == 0 || rtt < s.roundMin {
		s.roundMin = rtt
	}
	s.roundSamples++
	// HyStart++ checks within the round, as soon as it has 8 samples.
	if s.opts.CC == Cubic && !s.opts.NoHyStart && s.cwnd < s.ssthresh && s.cwnd >= 16 && s.roundSamples >= 8 && s.lastRoundMin > 0 &&
		s.roundMin >= s.lastRoundMin+min(max(s.lastRoundMin/8, 4*time.Millisecond), 16*time.Millisecond) {
		s.ssthresh = s.cwnd
	}
}

// endRound closes a HyStart round once the cumulative ack passes the segment that was next when it began. Within a
// round (sample), CUBIC leaves slow start when the round's minimum RTT over at least 8 samples exceeds the previous
// round's by an eighth, at least 4 ms and at most 16 ms, as Linux's HyStart++ does.
func (s *sender) endRound() {
	if s.una < s.roundEnd {
		return
	}
	if s.roundSamples >= 8 {
		s.lastRoundMin = s.roundMin
	}
	s.roundMin, s.roundSamples, s.roundEnd = 0, 0, s.next
}
