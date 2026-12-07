package wire

import (
	"testing"

	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/quicvarint"
)

// paramSizes returns the encoded size of each transport parameter in b, keyed by identifier.
func paramSizes(t *testing.T, b []byte) map[uint64]int {
	t.Helper()
	sizes := map[uint64]int{}
	for len(b) > 0 {
		id, n1, err := quicvarint.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		l, n2, err := quicvarint.Parse(b[n1:])
		if err != nil {
			t.Fatal(err)
		}
		size := n1 + n2 + int(l)
		sizes[id] += size
		b = b[size:]
	}
	return sizes
}

// Cuven patch 35: without max_datagram_frame_size, DatagramPad sends a reserved parameter of exactly its length, so
// the server's parameters are as long with DATAGRAM as without (beside quic-go's own random grease).
func TestDatagramPadKeepsLength(t *testing.T) {
	for _, size := range []protocol.ByteCount{16383, 1200, 60, 65536, 1 << 30} {
		with := &TransportParameters{MaxDatagramFrameSize: size, StatelessResetToken: &protocol.StatelessResetToken{}}
		without := &TransportParameters{MaxDatagramFrameSize: protocol.InvalidByteCount, DatagramPad: size,
			StatelessResetToken: &protocol.StatelessResetToken{}}
		for range 50 {
			a, b := paramSizes(t, with.Marshal(protocol.PerspectiveServer)), paramSizes(t, without.Marshal(protocol.PerspectiveServer))
			dg := a[uint64(maxDatagramFrameSizeParameterID)]
			if dg == 0 {
				t.Fatal("no max_datagram_frame_size")
			}
			if _, ok := b[uint64(maxDatagramFrameSizeParameterID)]; ok {
				t.Fatal("max_datagram_frame_size sent with DatagramPad")
			}
			sumOthers := func(m map[uint64]int) (total int) {
				for id, n := range m {
					if id%31 != 27 && id != uint64(maxDatagramFrameSizeParameterID) {
						total += n
					}
				}
				return total
			}
			if sumOthers(a) != sumOthers(b) {
				t.Fatal("other parameters differ")
			}
		}
		// Deterministic: the pad alone, without quic-go's grease, is as long as the datagram parameter.
		padded := appendDatagramPad(nil, size, 7)
		plain := quicvarint.Append(quicvarint.Append(nil, uint64(maxDatagramFrameSizeParameterID)),
			uint64(quicvarint.Len(uint64(size))))
		plain = quicvarint.Append(plain, uint64(size))
		if len(padded) != len(plain) {
			t.Fatalf("size %d: pad %d bytes, max_datagram_frame_size %d", size, len(padded), len(plain))
		}
		if sizes := paramSizes(t, padded); len(sizes) != 1 {
			t.Fatalf("size %d: the pad is not one parameter: %v", size, sizes)
		}
		for id := range paramSizes(t, padded) {
			if id%31 != 27 {
				t.Fatalf("size %d: identifier %d is not reserved", size, id)
			}
		}
	}
	// The padded parameters parse, the pad ignored.
	without := &TransportParameters{MaxDatagramFrameSize: protocol.InvalidByteCount, DatagramPad: 16383,
		StatelessResetToken: &protocol.StatelessResetToken{}, ActiveConnectionIDLimit: 2}
	var parsed TransportParameters
	if err := parsed.Unmarshal(without.Marshal(protocol.PerspectiveServer), protocol.PerspectiveServer); err != nil {
		t.Fatal(err)
	}
	if parsed.MaxDatagramFrameSize != protocol.InvalidByteCount {
		t.Fatal("the pad parsed as DATAGRAM support")
	}
}
