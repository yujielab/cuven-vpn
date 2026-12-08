package cuventransport

import (
	"errors"
	"os"

	"github.com/quic-go/quic-go"
)

// R18 throughput research prototype, off unless the lab sets CUVEN_R18_RELAY_BYPASS=1 on the relay: the relay's
// data envelopes (the client's download) go out through quic-go patch 15's datagram bypass, as the client's upload
// can. Without it every inner packet waits for the carrier's own congestion window behind CoDel, so an inner flow
// with its own congestion control (QUIC in the browser) is controlled twice. Cover envelopes and capsules are not
// bypassed.
var r18RelayBypass = os.Getenv("CUVEN_R18_RELAY_BYPASS") == "1"

type r18BypassWriter struct{ w *limitedDatagramWriter }

func (b r18BypassWriter) SendDatagram(data []byte) error {
	s, ok := b.w.stream.(interface{ SendDatagramBypass([]byte) error })
	if !ok {
		return b.w.SendDatagram(data)
	}
	err := s.SendDatagramBypass(data)
	if _, tooLarge := errors.AsType[*quic.DatagramTooLargeError](err); tooLarge {
		return b.w.SendDatagram(data) // the limited writer learns the limit from its own refusal
	}
	return err
}

func (b r18BypassWriter) TryWriteAll(data []byte) error { return b.w.TryWriteAll(data) }
