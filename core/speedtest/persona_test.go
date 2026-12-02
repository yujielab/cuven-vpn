package speedtest

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls"
)

// TestRelayQUICPersona reruns the HTTPS/3 speed test, pin and name checks
// with the QUIC persona on (DESIGN14 P2, ROADMAP16 decision 26).
func TestRelayQUICPersona(t *testing.T) {
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false) })
	t.Run("speed test", TestRelaySpeedTest)
	t.Run("authentication", TestRelayAuthentication)
}
