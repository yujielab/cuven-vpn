package chrometls

import "testing"

// TestUQUICConnLayout: the vendored uTLS keeps the layout uquicConn reads (the Mirage token on QUIC depends on it).
func TestUQUICConnLayout(t *testing.T) {
	if !uquicConnOK {
		t.Fatal("utls.UQUICConn no longer starts with conn *UConn: the QUIC Mirage token is refused")
	}
}
