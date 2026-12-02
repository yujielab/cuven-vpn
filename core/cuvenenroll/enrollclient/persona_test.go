package enrollclient

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls"
)

// TestEnrollQUICPersona reruns enrollment over QUIC with the QUIC persona on
// (DESIGN14 P2): registration, name checks and the pin error code.
func TestEnrollQUICPersona(t *testing.T) {
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() { chrometls.SetQUICPersona(false) })
	t.Run("against relay", TestEnrollAgainstRelay)
	t.Run("pin mismatch", TestEnrollPinMismatch)
}
