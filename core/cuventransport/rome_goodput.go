package cuventransport

import (
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Rome's goodput switches on the relay (rome-goodput; core/rome/exp, off by default, read when the listener is
// built). The QUIC listener is shared, so they apply to every connection on it, Solomon's included:
//
//   - pmtu1500: announce max_udp_payload_size 1472 (a 1500-byte IPv4 path), read datagrams up to 1472 B, and probe
//     towards the client's announced maximum ceiling-first (quic-go patch 41). A peer that announces 1452, as
//     Solomon's clients and the QUIC persona do, still gets at most 1452.
//   - ackdec: acknowledge a bulk upload every 10 packets or a quarter of the minimum RTT (quic-go patch 28), as
//     -quic-ack-decimation does for the whole relay.
//   - nofullpad: bulk-sized packets (fullPadFloor, 1100 B, and up) keep their own size: DESIGN19 R17's FullPad
//     (fullpad.go) no longer pads them to the path's maximum, and the profile's wire policy no longer draws them
//     larger; smaller packets keep the wire policy's shaping. A bulk stream's packets are full anyway; what changes
//     is a UDP flow's: a 1252-byte inner packet (a 1280 TUN) leaves in a 1280-byte datagram instead of one padded to
//     the path's maximum, about 11 % fewer bytes on the wire. The cost is R17's tell: full tunnel packets sit in
//     their own size class, not real H3's.
const (
	romeExpPMTU1500 = "pmtu1500"
	romeExpAckDec   = "ackdec"
	// ackdec-loss (with ackdec): quic-go patch 52 pauses the decimation while at least 1 % of the peer's packets
	// are missing, judged every 256 received. At 10 % loss decimated ACKs cost a BBR sender about 2 % of the line
	// (internal/romegoodput TestGoodputLoss); a clean path keeps ackdec as it is.
	romeExpAckDecLoss = "ackdec-loss"
	romeExpNoFullPad  = "nofullpad"
	// fit (rome-mtu, internal/pmtufit): the relay drops an inner QUIC connection's path MTU probe that would cross
	// the client's HTTP Datagram room, so the origin's search settles on packets that travel whole in one datagram
	// instead of in DATAGRAM capsules on the session stream. Only probes (a short-header packet larger than any
	// the flow sent before), at most 3 per flow in 10 s, and not while udpfec sends; nothing on the wire changes.
	romeExpFit = "fit"
	// capband (rome-mtu): while udpfec's gate is off (a clean path), a UDP payload whose HTTP Datagram FullPad would
	// pad by more than capBandSlack bytes to the path maximum goes in a DATAGRAM capsule on the session stream
	// instead, where it shares full-size stream packets: no padding spent, and the observer still sees full-size
	// packets only (FullPad's size class). Real H3 retransmits what is lost, as the stream does. A lossy path turns
	// the gate on, and payloads go back to datagrams under FEC.
	romeExpCapBand = "capband"
	romePMTU1500   = 1472
)

// romeGoodputQUIC applies the switches to the listener's configuration.
func romeGoodputQUIC(config *quic.Config) {
	if exp.On(romeExpPMTU1500) {
		quic.SetMaxReceivePacketSize(romePMTU1500)
		config.MaxPacketSize, config.FastPMTUD = romePMTU1500, true
	}
	if exp.On(romeExpAckDec) {
		config.AckDecimation = true
	}
	if exp.On(romeSendInlineExp) {
		config.InlineSend = true
	}
	if exp.On(romeExpAckDecLoss) {
		config.AckDecimationLossPause = true
	}
}

// capBandBatch and capBandHold bound exp:capband's batch: about six full packets, or 3 ms (at 20 Mbit/s a
// 1252-byte payload arrives every 0.5 ms).
const (
	capBandBatch = 8 << 10
	capBandHold  = 3 * time.Millisecond
)

// capBandSlack is the padding FullPad may add to a datagram before exp:capband sends the payload in a capsule.
const capBandSlack = 64

// romeCapBand reports the capband switch.
func romeCapBand() bool { return exp.On(romeExpCapBand) }

// romeInPadBand reports whether an HTTP Datagram payload of n bytes, at a room of room bytes, would be padded by
// FullPad by more than capBandSlack: the packet is at least fullPadFloor bytes and within FullPadReach of the
// maximum. The packet is n plus its header, tag and frame type, so checking fullPadFloor against n alone errs
// towards the datagram: a payload FullPad would not pad never takes the capsule.
func romeInPadBand(n, room int) bool {
	pad := room - n
	return pad > capBandSlack && pad <= FullPadReach && n >= fullPadFloor
}

// romeFit reports the fit switch (read when a UDP flow opens).
func romeFit() bool { return exp.On(romeExpFit) }

// romeNoFullPad reports the nofullpad switch. https3QUICConfig reads it where it builds the packet size policy, so
// whatever wraps the policy later wraps romeBulkKeep, never a FullPad that nofullpad would have to find.
func romeNoFullPad() bool { return exp.On(romeExpNoFullPad) }

// romeBulkKeep leaves packets of fullPadFloor bytes and more at their size and hands smaller ones to Inner.
type romeBulkKeep struct {
	Inner interface {
		PacketSize(size, max int, ackOnly bool) int
	}
}

// PacketSize implements quic.PacketSizePolicy.
func (p romeBulkKeep) PacketSize(size, max int, ackOnly bool) int {
	if size >= fullPadFloor {
		return size
	}
	return p.Inner.PacketSize(size, max, ackOnly)
}
