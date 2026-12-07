package cuventransport

import "testing"

// TestHTTPS3RelayAckDecimation: HTTPS3Options.AckDecimation reaches the listener's QUIC configuration (quic-go patch
// 28), off by default.
func TestHTTPS3RelayAckDecimation(t *testing.T) {
	if https3QUICConfig(RelayConfig{}, HTTPS3Options{}).AckDecimation {
		t.Fatal("ACK decimation on by default")
	}
	if !https3QUICConfig(RelayConfig{}, HTTPS3Options{AckDecimation: true}).AckDecimation {
		t.Fatal("HTTPS3Options.AckDecimation did not reach the QUIC configuration")
	}
}
