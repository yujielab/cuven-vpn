package wg

import "testing"

// TestHTTPS3ClientAckDecimationSwitch: SetQUICAckDecimation reaches the carrier's QUIC configuration (quic-go patch
// 28), off by default.
func TestHTTPS3ClientAckDecimationSwitch(t *testing.T) {
	defer SetQUICAckDecimation(quicAckDecimation.Load())
	SetQUICAckDecimation(false)
	if https3ClientQUICConfig(https3Options{}).AckDecimation {
		t.Fatal("ACK decimation on with the switch off")
	}
	SetQUICAckDecimation(true)
	if !https3ClientQUICConfig(https3Options{}).AckDecimation {
		t.Fatal("SetQUICAckDecimation(true) did not reach the QUIC configuration")
	}
}
