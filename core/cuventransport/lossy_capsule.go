package cuventransport

import (
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// Reliable carriage on a lossy path (Solomon CC session, the in-tunnel h3 collapse at 10 % loss; off by default).
//
// A data envelope goes as a QUIC DATAGRAM whenever it fits the connection's datagram room, else as a DATAGRAM
// capsule on the request stream, which QUIC retransmits. The room follows PMTUD, and at 10 % loss PMTUD's probes
// are mostly lost, so whether a full-size (1280 B) inner packet fits was left to chance: as capsules the inner
// traffic saw no random loss and an inner QUIC download ran at about 10 Mbit/s; once PMTUD succeeded the same
// packets went as datagrams, the inner QUIC saw the path's 10 % loss and collapsed to about 0.4 Mbit/s (the
// lab's "2 of 27" runs). With the switch, a sender whose connection measures a loss rate above the threshold sends
// its data envelopes as capsules whatever their size, and goes back to datagrams below half of it.
//
// CUVEN_R18_LOSSY_CAPSULE=P (per cent, 0 < P ≤ 50) turns it on; each end reads its own (the relay for the download,
// the client for the upload). Cover envelopes are never capsules. Capsules stay best effort: one that would leave
// more than the backlog bound unsent is dropped as before.
var lossyCapsuleThreshold = parseLossyCapsule(os.Getenv("CUVEN_R18_LOSSY_CAPSULE"))

// lossyCapsuleMin (CUVEN_R18_LOSSY_CAPSULE_MIN=B bytes; 0: every data envelope) scopes the switch to envelopes of at
// least B bytes: full-size inner packets are bulk (an inner QUIC or TCP download), while a real-time flow's smaller
// packets keep going as datagrams, so they keep their latency (in the in-process real-time measure at 10 % loss,
// reliable carriage took the one-way p50 from 41 to about 125 ms and the jitter from 7 to 290 ms).
var lossyCapsuleMin = func() int {
	n, err := strconv.Atoi(os.Getenv("CUVEN_R18_LOSSY_CAPSULE_MIN"))
	if err != nil || n < 0 {
		return 0
	}
	return n
}()

// SetLossyCapsuleMin sets the switch's smallest envelope (bytes; 0: every data envelope) for meters made afterwards.
func SetLossyCapsuleMin(n int) { lossyCapsuleMin = max(n, 0) }

func parseLossyCapsule(v string) float64 {
	if p, err := strconv.ParseFloat(v, 64); err == nil && p > 0 && p <= 50 {
		return p / 100
	}
	return 0
}

// SetLossyCapsule sets the threshold (a fraction; 0 turns it off) for meters made afterwards.
func SetLossyCapsule(threshold float64) { lossyCapsuleThreshold = max(threshold, 0) }

// LossyMeter decides, from a connection's cumulative packet counts, whether data goes as capsules. Not safe for
// concurrent use: one writer goroutine owns it.
type LossyMeter struct {
	threshold        float64
	min              int // the smallest envelope the switch applies to
	sent, lost       uint64
	at               time.Time
	rate             float64
	reliable, primed bool
}

// NewLossyMeter returns a meter with the switch's threshold, or nil when the switch is off. A new meter starts
// reliable, until its first sample: an inner sender's slow start that meets the path's raw loss before the first
// sample is cut to a small window it then regains slowly (the repro's bimodal 2 vs 12 Mbit/s); on a clean path the
// first quarter second of capsules costs nothing.
func NewLossyMeter() *LossyMeter {
	if lossyCapsuleThreshold <= 0 {
		return nil
	}
	return &LossyMeter{threshold: lossyCapsuleThreshold, min: lossyCapsuleMin, reliable: true}
}

// ReliableFor reports whether an envelope of n bytes goes as a capsule now: Reliable, for envelopes of at least the
// switch's smallest size.
func (m *LossyMeter) ReliableFor(n int, now time.Time, stats func() (sent, lost uint64)) bool {
	return m != nil && n >= m.min && m.Reliable(now, stats)
}

const (
	lossyMeterInterval = 250 * time.Millisecond
	lossyMeterMinSent  = 20 // packets per interval for a sample
	lossyMeterAlpha    = 0.25
)

// Reliable reports whether data envelopes go as capsules now; stats is read at most once per interval. A nil meter
// never does.
func (m *LossyMeter) Reliable(now time.Time, stats func() (sent, lost uint64)) bool {
	if m == nil {
		return false
	}
	if !m.at.IsZero() && now.Sub(m.at) < lossyMeterInterval {
		return m.reliable
	}
	sent, lost := stats()
	if m.at.IsZero() {
		m.sent, m.lost, m.at = sent, lost, now
		return m.reliable
	}
	ds, dl := sent-m.sent, lost-m.lost
	if ds < lossyMeterMinSent {
		return m.reliable // keep the window open until it has enough packets
	}
	m.sent, m.lost, m.at = sent, lost, now
	sample := min(float64(dl)/float64(ds), 1)
	if !m.primed {
		m.rate, m.primed = sample, true
		m.reliable = sample > m.threshold/2 // the first sample decides the start's state
	} else {
		m.rate += lossyMeterAlpha * (sample - m.rate)
	}
	switch {
	case m.rate > m.threshold:
		m.reliable = true
	case m.rate < m.threshold/2:
		m.reliable = false
	}
	return m.reliable
}

// ConnLossStats reads conn's cumulative sent and lost packet counts, for LossyMeter.Reliable.
func ConnLossStats(conn *quic.Conn) func() (sent, lost uint64) {
	return func() (uint64, uint64) {
		s := conn.ConnectionStats()
		return s.PacketsSent, s.PacketsLost
	}
}

// SendConnectUDPCapsule sends envelope as a DATAGRAM capsule on the request stream, never as a QUIC DATAGRAM
// (reliable carriage); a capsule the stream has no room for is dropped (DroppedCapsule, nil), as in
// SendConnectUDPPath.
func SendConnectUDPCapsule(stream DatagramWriter, envelope []byte) (SendPath, error) {
	if len(envelope) == 0 || len(envelope) > MaxDatagramSize {
		return SentCapsule, errFrame
	}
	buf := connectUDPBuffers.Get().(*[connectUDPBufferSize]byte)
	defer connectUDPBuffers.Put(buf)
	capsule := quicvarint.Append(buf[:0], uint64(datagramCapsule))
	capsule = quicvarint.Append(capsule, uint64(1+len(envelope)))
	capsule = append(capsule, 0) // context ID 0
	capsule = append(capsule, envelope...)
	err := stream.TryWriteAll(capsule)
	if errors.Is(err, quic.ErrWouldBlock) {
		return DroppedCapsule, nil
	}
	return SentCapsule, err
}
