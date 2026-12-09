package cuventransport

import (
	"os"
	"sync/atomic"
)

// Solomon's lean wire (solomon-goodput, experimental, off by default): on a clean path a full tunnel packet pays
// twice for padding it does not need. Downstream, a 1280-byte inner packet is a 1333-byte version 4 envelope that the
// default buckets pad to 1360, and the QUIC packet that carries it is then padded by FullPad (fullpad.go) to the
// path's maximum: about 93 of 1480 wire bytes (6 %). The lean wire keeps both at their size for bulk-sized packets
// only, as Rome's nofullpad does (rome_goodput.go): smaller packets keep the buckets and the wire policy's shaping.
// The cost is DESIGN19 R17's tell: full tunnel packets sit in their own size class, not real H3's.
//
// The switch is the environment variable CUVEN_R18_LEANWIRE=1, read by the relay where it builds its HTTPS/3
// listener and a session's codec, and by the client where it builds an HTTP/3 carrier (wg). SetLeanWire overrides it
// (tests, the app's 实验性 row).

// LeanWireEnv is the switch's environment variable.
const LeanWireEnv = "CUVEN_R18_LEANWIRE"

// leanFloor: packets and envelopes of this many bytes and more are bulk-sized (fullPadFloor, so the lean wire leaves
// alone exactly what FullPad would consider).
const leanFloor = fullPadFloor

var leanWire atomic.Bool

func init() { leanWire.Store(os.Getenv(LeanWireEnv) == "1") }

// SetLeanWire turns the lean wire on or off for listeners, sessions and carriers built afterwards.
func SetLeanWire(on bool) { leanWire.Store(on) }

// LeanWire reports the switch.
func LeanWire() bool { return leanWire.Load() }

// LeanBulkPolicy is the lean wire's quic PacketSizePolicy: 1-RTT packets of leanFloor bytes and more keep their size;
// smaller ones go to Inner (nil: unchanged). Active, if set, is asked per packet; false hands every packet to Inner
// (the client: only where FullPad would act, so 高安全 and 智能 keep their shaping).
type LeanBulkPolicy struct {
	Inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
	Active func() bool
}

// NewLeanBulkPolicy returns the policy over inner (nil: none).
func NewLeanBulkPolicy(inner interface {
	PacketSize(size, max int, ackOnly bool) int
}) *LeanBulkPolicy {
	return &LeanBulkPolicy{Inner: inner}
}

// PacketSize implements quic.PacketSizePolicy.
func (p *LeanBulkPolicy) PacketSize(size, max int, ackOnly bool) int {
	if p.Inner == nil || size >= leanFloor && (p.Active == nil || p.Active()) {
		return size
	}
	return p.Inner.PacketSize(size, max, ackOnly)
}

// LeanEnvelopePolicy is the lean wire's envelope SizePolicy: a Data envelope of leanFloor bytes and more keeps its
// size, as does a SeqData one (loss repair's numbered Data, when a row turns it on); every other envelope goes to
// Inner (nil: the default buckets).
type LeanEnvelopePolicy struct{ Inner SizePolicy }

// TargetSize implements SizePolicy.
func (p LeanEnvelopePolicy) TargetSize(direction Direction, kind Kind, minWire, maxWire int) int {
	if (kind == Data || kind == SeqData) && minWire >= leanFloor {
		return minWire
	}
	if p.Inner == nil {
		return bucketPolicy{}.TargetSize(direction, kind, minWire, maxWire)
	}
	return p.Inner.TargetSize(direction, kind, minWire, maxWire)
}
