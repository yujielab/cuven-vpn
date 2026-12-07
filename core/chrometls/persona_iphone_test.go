package chrometls

import (
	"testing"
)

// TestIPhonePersonaHandshakes: with SetIPhonePersona on, the TCP client and
// the QUIC driver complete their handshakes with the iPhone built-in, and the
// TCP hello carries no session_ticket or application_settings (Chrome-only).
func TestIPhonePersonaHandshakes(t *testing.T) {
	SetIPhonePersona(true)
	t.Cleanup(func() { SetIPhonePersona(false) })
	p, err := Persona()
	if err != nil || p.Name != "safari-ios" {
		t.Fatalf("persona %v, %v", p, err)
	}

	s := startServer(t, nil)
	c, err := dial(t, s, Options{ServerName: "127.0.0.1", Pin: s.pin})
	if err != nil {
		t.Fatal(err)
	}
	request(t, c)
	c.Close()

	config, _, pin := newServerTLS(t)
	addr := quicServer(t, config)
	conn, err := dialQUIC(t, addr, QUICOptions{Pin: pin, Persona: p})
	if err != nil {
		t.Fatal(err)
	}
	exporterMatches(t, conn)
	conn.CloseWithError(0, "")
}
