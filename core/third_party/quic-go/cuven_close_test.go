package quic

import (
	"testing"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/internal/wire"
)

// Cuven: patch 25. With IgnoreUnauthenticatedClose a client ignores a CONNECTION_CLOSE in an Initial packet and any
// Version Negotiation packet; a CONNECTION_CLOSE at a later level, and every close without the option, still ends
// the connection.
func TestCuvenIgnoreUnauthenticatedClose(t *testing.T) {
	newConn := func(ignore bool) *Conn {
		return &Conn{
			perspective: protocol.PerspectiveClient,
			config:      &Config{IgnoreUnauthenticatedClose: ignore},
			logger:      utils.DefaultLogger,
		}
	}
	closeFrame := &wire.ConnectionCloseFrame{ErrorCode: uint64(0x2)}
	for _, c := range []struct {
		ignore bool
		level  protocol.EncryptionLevel
		closes bool
	}{
		{true, protocol.EncryptionInitial, false},
		{true, protocol.EncryptionHandshake, true},
		{true, protocol.Encryption1RTT, true},
		{false, protocol.EncryptionInitial, true},
	} {
		_, err := newConn(c.ignore).handleFrame(closeFrame, c.level, protocol.ConnectionID{}, monotime.Now())
		if (err != nil) != c.closes {
			t.Errorf("ignore %v, %s: error %v, want close %v", c.ignore, c.level, err, c.closes)
		}
	}
	vn := wire.ComposeVersionNegotiation(protocol.ArbitraryLenConnectionID{1}, protocol.ArbitraryLenConnectionID{2}, []protocol.Version{0x1a2a3a4a})
	if err := newConn(true).handleVersionNegotiationPacket(receivedPacket{data: vn}); err != nil {
		t.Fatalf("a Version Negotiation packet: %v", err)
	}
}
