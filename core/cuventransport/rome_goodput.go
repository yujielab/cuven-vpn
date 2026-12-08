package cuventransport

import (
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
const (
	romeExpPMTU1500 = "pmtu1500"
	romeExpAckDec   = "ackdec"
	romePMTU1500    = 1472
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
}
