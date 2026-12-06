package wg

import (
	"context"
	"crypto/tls"
	"errors"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/netpath"
)

// Carrier names the kind of connection that carries the envelopes.
type Carrier uint8

const (
	// CarrierNone means no carrier: the tunnel is reconnecting or closed.
	CarrierNone Carrier = iota
	// CarrierUDP is raw UDP, for profiles without HTTPS/3.
	CarrierUDP
	// CarrierHTTPS3 is an HTTP/3 CONNECT-UDP request over QUIC.
	CarrierHTTPS3
	// CarrierTCP is an HTTP/2 POST stream over TLS 1.3 (uTLS) on TCP.
	CarrierTCP
)

// String returns "", "udp", "https3" or "tcp".
func (c Carrier) String() string {
	switch c {
	case CarrierUDP:
		return "udp"
	case CarrierHTTPS3:
		return "https3"
	case CarrierTCP:
		return "tcp"
	default:
		return ""
	}
}

// ErrRelayRejected is wrapped by every error that means the relay answered a
// carrier request but did not authorize it (an HTTP status other than 200),
// for example because the client's key was removed. An older relay answers a
// TCP carrier request the same way.
var ErrRelayRejected = errors.New("Cuven relay rejected the connection")

// carrierStats are a carrier's counters and congestion signals. Zero values
// mean unknown.
type carrierStats struct {
	srtt, rttvar, minRTT time.Duration
	// packetsSent and packetsLost are cumulative transport packets (QUIC
	// packets, TCP segments). Without kernel TCP counters, TCP counts the
	// socket's writes and reads as its packets sent and received instead,
	// and no losses.
	packetsSent, packetsLost uint64
	// packetsReceived counts transport packets from the relay; packetsMissing
	// counts the relay's QUIC packets that a newer one skipped and that never
	// arrived (loss on the path from the relay, which packetsLost does not
	// show). TCP leaves packetsMissing at zero.
	packetsReceived, packetsMissing uint64
	// bytesSent and bytesReceived are cumulative bytes on the wire: QUIC
	// packets, TCP payload bytes, or UDP payloads.
	bytesSent, bytesReceived uint64
	// queued reports envelopes waiting to be written by the carrier.
	queued bool
	// keyExchange is the TLS key exchange group the carrier negotiated, or
	// 0 for raw UDP or when unknown.
	keyExchange tls.CurveID
	// capsules and capsuleDrops are cumulative envelopes the HTTPS/3 carrier
	// sent as DATAGRAM capsules and dropped for want of flow-control window.
	capsules, capsuleDrops uint64
	// datagrams counts the HTTPS/3 carrier's data envelopes sent as QUIC
	// DATAGRAMs (cover excluded), so capsules/(capsules+datagrams) is the
	// capsule share.
	datagrams uint64
}

// carrierConn is one connection to the relay that exchanges sealed version 3
// envelopes. udpCarrier and https3Carrier (unit 1) and tcpCarrier (unit 2)
// implement it. The method set is fixed by SPEC4; every method except Close
// and migrate is called concurrently and must not block, except readPacket.
type carrierConn interface {
	kind() Carrier
	// readPacket blocks for the next envelope from the relay. The slice is
	// valid until the next call. It returns net.ErrClosed once the carrier
	// is closed.
	readPacket() ([]byte, error)
	// writePacket sends one Data, Probe or ProbeAck envelope. QUIC may fall
	// back to a capsule on the request stream. It drops the envelope rather
	// than block under backpressure. An error means the carrier is closing.
	writePacket(envelope []byte) error
	// writeCover sends one Cover envelope without a reliable fallback and
	// without waiting: a QUIC DATAGRAM, or the TCP cover queue that is only
	// written while no data waits. It reports false when it dropped it.
	writeCover(envelope []byte) bool
	// maxEnvelope is the largest envelope the carrier sends now without a
	// slower path.
	maxEnvelope() int
	stats() carrierStats
	// packetsReceived counts every transport packet received from the relay
	// below the envelopes, acknowledgments included: QUIC packets, TCP
	// segments as the kernel counts them, or authenticated envelopes on raw
	// UDP. It never decreases.
	packetsReceived() uint64
	// relayFeatures is the parsed Cuven-Relay header of the authorized
	// response; the zero value for raw UDP and older relays.
	relayFeatures() cuventransport.RelayFeatures
	// migrate moves the carrier to a new socket on hint's interface. Carriers
	// that cannot migrate return netpath.ErrMigrationUnsupported.
	migrate(ctx context.Context, hint netpath.Hint) error
	// done is closed when the carrier can no longer exchange envelopes.
	done() <-chan struct{}
	Close() error
}
