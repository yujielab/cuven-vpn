package cuventransport

import (
	"crypto/rand"
	"encoding/binary"
	"net/http"
)

// RelayPaddingHeader is DESIGN14 P5c's random-length response header (core/REGISTRY.md: outside Cuven-Relay-X's
// 512-byte budget). A carrier's 200 response otherwise has a fixed length per relay version, which an observer of
// record lengths can match; with HTTPS3Options.FirstFlightPadding (实验性) it varies. Clients ignore unknown headers,
// old ones included.
const RelayPaddingHeader = "Cuven-Relay-P"

// maxRelayPadding bounds the header's value.
const maxRelayPadding = 255

// paddingAlphabet keeps the value's HPACK/QPACK Huffman length close to its length (lower-case letters and digits).
const paddingAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

// setRelayPadding adds the padding header, of a length uniform in [0, maxRelayPadding], when enabled.
func setRelayPadding(header http.Header, enabled bool) {
	if !enabled {
		return
	}
	var seed [2 + maxRelayPadding]byte
	_, _ = rand.Read(seed[:])
	n := int(binary.BigEndian.Uint16(seed[:2])) % (maxRelayPadding + 1)
	value := make([]byte, n)
	for i := range value {
		value[i] = paddingAlphabet[int(seed[2+i])%len(paddingAlphabet)]
	}
	header.Set(RelayPaddingHeader, string(value))
}
