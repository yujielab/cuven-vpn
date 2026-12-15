package cuventransport

import (
	"os"
	"strings"
	"sync/atomic"
)

// R21 loss-8: no envelope padding on a backlogged reliable stream.
//
// Under reliable carriage (reliable_carriage.go) a Data envelope is a capsule on the request stream, and QUIC cuts
// the stream's bytes into packets. While the stream holds a packet or more of data it has not sent, every packet it
// sends is full whatever the envelopes inside are padded to, so the padding (27 bytes on a 1280-byte tunnel packet:
// 1333 to the 1360 bucket, about 2 %) hides nothing and only takes room from data. Such an envelope is sealed at its
// own size. With less than a packet unsent the envelope may leave in a packet of its own, whose length an observer
// reads: it keeps the size policy's padding, as does everything that is not a stream-borne Data envelope.
//
// The tell: the padding no longer adds its noise to the byte count of a burst, so the short packet that ends a
// backlogged burst (or follows a drained stream: the test is made at seal time, the write comes later) reflects the
// sum of the exact envelope sizes. To measure it: the distribution of sub-full packet lengths in a bulk transfer,
// with and without the switch, against the same capture of real HTTP/3. Not measured.
//
// Built in, on by default; "rc-unpadded" in CUVEN_LAB_OFF turns it off (read once at start; the client's half is
// wg's built-in of the same name).
var reliableUnpaddedOff atomic.Bool

func init() {
	for _, name := range strings.Split(os.Getenv("CUVEN_LAB_OFF"), "+") {
		if strings.TrimSpace(name) == "rc-unpadded" {
			reliableUnpaddedOff.Store(true)
		}
	}
}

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
