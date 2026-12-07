package wg

import "testing"

// TestHTTPS3ClientAckDecimationSwitch: the carrier option reaches the QUIC configuration (quic-go patch 28), and a
// tunnel asks for it with Config.QUICAckDecimation or SetQUICAckDecimation; off by default.
func TestHTTPS3ClientAckDecimationSwitch(t *testing.T) {
	if https3ClientQUICConfig(https3Options{}).AckDecimation {
		t.Fatal("ACK decimation on by default")
	}
	if !https3ClientQUICConfig(https3Options{ackDecimation: true}).AckDecimation {
		t.Fatal("ackDecimation did not reach the QUIC configuration")
	}
	defer SetQUICAckDecimation(quicAckDecimation.Load())
	for _, c := range []struct {
		global, config, want bool
	}{{false, false, false}, {true, false, true}, {false, true, true}} {
		SetQUICAckDecimation(c.global)
		if got := carrierAckDecimation(Config{QUICAckDecimation: c.config}); got != c.want {
			t.Errorf("SetQUICAckDecimation(%v), Config.QUICAckDecimation %v: %v, want %v", c.global, c.config, got, c.want)
		}
	}
}
