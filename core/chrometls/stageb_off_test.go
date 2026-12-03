//go:build !cuvenstageb

package chrometls

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/quic-go/quic-go"
)

// Without the cuvenstageb tag there is no stage B: asking for it refuses the
// QUIC persona handshake, never uTLS or a stock handshake in its place, and
// its session cache is nil (nothing allocated).
func TestStageBNotBuiltRefuses(t *testing.T) {
	if NewStageBCache(64) != nil {
		t.Fatal("a stage B session cache in a build without stage B")
	}
	SetQUICPersona(true)
	SetQUICStageB(true)
	t.Cleanup(func() { SetQUICPersona(false); SetQUICStageB(false) })
	c, _, err := ActiveQUICConfig(&quic.Config{}, make([]byte, 32), QUICOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientTLSDriver == nil {
		t.Fatal("no driver: the handshake would be stock")
	}
	if _, err := c.ClientTLSDriver(&tls.Config{}); !errors.Is(err, errQUICPersona) {
		t.Fatalf("stage B in a build without it: %v", err)
	}
}
