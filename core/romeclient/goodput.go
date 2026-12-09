package romeclient

import (
	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// Goodput per byte on the wire (rome-goodput), experiment switches, off by default:
//
//   - pmtu1500: carrier Q announces max_udp_payload_size 1472 and lets DPLPMTUD reach it (a 1500-byte IPv4 path;
//     upstream stops at 1452), probing that ceiling first as soon as the handshake is confirmed instead of a binary
//     search with probes 5 RTTs apart (quic-go patch 41). The process's sockets read datagrams up to 1472 B. With
//     the QUIC persona the encoded transport parameters keep the persona's 1452, so only the uplink grows.
//   - ackdec: carrier Q acknowledges a bulk download every 10 packets or a quarter of the minimum RTT, as Chromium
//     does (quic-go patch 28), instead of every 2.
const (
	expPMTU1500 = "pmtu1500"
	expAckDec   = "ackdec"
	// ackdec-loss: quic-go patch 52, as the relay's (cuventransport/rome_goodput.go).
	expAckDecLoss = "ackdec-loss"
)

// pmtu1500Size is the largest UDP payload of a 1500-byte IPv4 path.
const pmtu1500Size = 1472

// applyGoodputSwitches sets the goodput switches on carrier Q's QUIC configuration.
func applyGoodputSwitches(qc *quic.Config) {
	if exp.On(expPMTU1500) {
		quic.SetMaxReceivePacketSize(pmtu1500Size)
		qc.MaxPacketSize, qc.FastPMTUD = pmtu1500Size, true
	}
	if exp.On(expAckDec) {
		qc.AckDecimation = true
	}
	if exp.On(expAckDecLoss) {
		qc.AckDecimationLossPause = true
	}
}
