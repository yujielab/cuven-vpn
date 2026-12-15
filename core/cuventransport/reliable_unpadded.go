package cuventransport

import (
	"os"
	"sync/atomic"
)

// R21 loss-8, HELD (off): no envelope padding on a backlogged reliable stream.
//
// Under reliable carriage (reliable_carriage.go) a Data envelope is a capsule on the request stream, and QUIC cuts
// the stream's bytes into packets. While the stream holds a packet or more of data it has not sent, every packet it
// sends is full whatever the envelopes inside are padded to, so the padding (27 bytes on a full tunnel packet: 1333
// to the 1360 bucket, about 2 %) hides nothing and only takes room from data. With the switch on such an envelope
// is sealed at its own size. With less than a packet unsent the envelope may leave in a packet of its own, whose
// length an observer reads: it keeps the size policy's padding, as does everything that is not a stream-borne Data
// envelope.
//
// Why it is held: the tell is not measured, and reliable carriage runs in production only on 高安全 sessions, the
// mode that puts stealth first (R21 review G1-2). The tell: the padding no longer adds its noise to the byte count
// of a burst, so the short packet that ends a backlogged burst (or follows a drained stream: the test is made at
// seal time, the write comes later) reflects the sum of the exact envelope sizes. To measure it: the distribution
// of sub-full packet lengths in a bulk transfer, with and without the switch, against the same capture of real
// HTTP/3.
//
// Where it acts when on: the relay's half (hubSession.send) on every session granted rc, which in production is
// 高安全's download. The client's half (wg sendFramedAs) only on a carrier that sends its upload as capsules, which
// today is the lab's reliable-carriage switch alone (wg.SetReliableCarriage): a production client's upload is
// DATAGRAMs and is never touched.
//
// The switch is the environment variable CUVEN_R18_RC_UNPADDED=1, read once at start by the relay and the client;
// SetReliableUnpadded overrides it (tests).

// ReliableUnpaddedEnv is the switch's environment variable.
const ReliableUnpaddedEnv = "CUVEN_R18_RC_UNPADDED"

var reliableUnpadded atomic.Bool

func init() { reliableUnpadded.Store(os.Getenv(ReliableUnpaddedEnv) == "1") }

// SetReliableUnpadded turns the switch on or off.
func SetReliableUnpadded(on bool) { reliableUnpadded.Store(on) }

// ReliableUnpadded reports the switch.
func ReliableUnpadded() bool { return reliableUnpadded.Load() }

// StreamBacklogged reports whether stream holds at least packet bytes it has not sent: what is written to it now
// leaves in full packets.
func StreamBacklogged(stream ReliableStream, packet int) bool {
	return stream != nil && packet > 0 && stream.UnsentBytes() >= packet
}

// streamBacklogged reports whether a Data envelope sealed now rides a backlogged reliable stream: the session is in
// reliable carriage and the request stream has a packet or more unsent.
func (c *h3EnvelopeConn) streamBacklogged() bool {
	return c.reliable.Load() && c.stream != nil && StreamBacklogged(c.stream, c.maxEnvelope())
}
