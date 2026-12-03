package cuventransport

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// errPanic marks a case whose switch panics.
var errPanic = errors.New("panic")

// TestApplyDownlinkCC: a granted controller is switched and the grant kept; a failed or panicking switch, or none
// available, withdraws the grant from Relay-X; a session that asked for nothing is not switched.
func TestApplyDownlinkCC(t *testing.T) {
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{4}, SessionIDSize))
	h := newRelayHub(nil, RelayConfig{Negotiation: Negotiation{Offer: NegSetOf(NegTCC, NegBB3, NegHop)}}, HTTPS3Options{}, true)
	t.Cleanup(func() { DownlinkSwitch = nil })
	for _, c := range []struct {
		name     string
		asks     NegSet
		switchE  error // nil: succeeds
		noSwitch bool
		called   NegBit
		kept     NegSet
	}{
		{name: "tcc switched", asks: NegSetOf(NegTCC, NegHop), called: NegTCC, kept: NegSetOf(NegTCC, NegHop)},
		{name: "bb3 switched", asks: NegSetOf(NegBB3), called: NegBB3, kept: NegSetOf(NegBB3)},
		{name: "switch fails", asks: NegSetOf(NegTCC, NegHop), switchE: errors.New("refused"), called: NegTCC, kept: NegSetOf(NegHop)},
		{name: "no switch yet", asks: NegSetOf(NegBB3, NegHop), noSwitch: true, kept: NegSetOf(NegHop)},
		{name: "switch panics", asks: NegSetOf(NegTCC, NegHop), switchE: errPanic, called: NegTCC, kept: NegSetOf(NegHop)},
		{name: "asked for nothing", asks: NegSetOf(NegHop), kept: NegSetOf(NegHop)},
	} {
		var called NegBit
		DownlinkSwitch = func(_ *quic.Conn, controller NegBit) error {
			called = controller
			if c.switchE == errPanic {
				panic("a broken controller")
			}
			return c.switchE
		}
		if c.noSwitch {
			DownlinkSwitch = nil
		}
		_, _, granted, headers := h.negotiateCarrier(ClientFeatures{SessionID: sid, Bits: c.asks}.Header(), true)
		granted, headers = h.applyDownlinkCC(nil, granted, headers)
		if called != c.called {
			t.Errorf("%s: switched %v, want %v", c.name, called, c.called)
		}
		if granted.bits != c.kept || ParseRelayExtras(headers.x).Granted != c.kept {
			t.Errorf("%s: granted %v, Relay-X %q, want %v", c.name, granted.bits, headers.x, c.kept)
		}
	}
}

// TestDownlinkCCOverHTTP3: the hook runs on the HTTPS/3 authorization path with the session's own connection; the
// client learns the grant only if the switch succeeded.
func TestDownlinkCCOverHTTP3(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	sid := [SessionIDSize]byte(bytes.Repeat([]byte{5}, SessionIDSize))
	for _, mode := range []string{"switched", "refused", "panics"} {
		switched := mode == "switched"
		t.Run(mode, func(t *testing.T) {
			calls := make(chan *quic.Conn, 4)
			// Set before the relay starts and cleared after it stopped (Cleanup is last-in, first-out).
			t.Cleanup(func() { DownlinkSwitch = nil })
			DownlinkSwitch = func(conn *quic.Conn, controller NegBit) error {
				calls <- conn
				switch mode {
				case "refused":
					return errors.New("refused")
				case "panics":
					panic("a broken controller")
				}
				return nil
			}
			f := startHTTPS3Relay(t, RelayConfig{Key: key, Negotiation: Negotiation{Offer: NegSetOf(NegTCC)}}, HTTPS3Options{})
			client := newH3Client(t, f.mustDial(t))
			authorization, err := HTTPS3Authorization(key, client.conn.ConnectionState().TLS)
			if err != nil {
				t.Fatal(err)
			}
			// A deadline, so a session left hanging (a panic escaping the hook) fails in seconds, not at the test timeout.
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			stream, err := client.http.OpenRequestStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			// ReadResponse and the probe read the stream, which the context does not bound: a deadline on it does.
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			header := http.Header{http3.CapsuleProtocolHeader: {ConnectUDPCapsuleValue}, "Authorization": {authorization}}
			header.Set(ClientHeader, ClientFeatures{SessionID: sid, Bits: NegSetOf(NegTCC)}.Header())
			if err := stream.SendRequestHeader(&http.Request{
				Method: http.MethodConnect, Proto: ConnectUDPProtocol, Header: header,
				URL: &url.URL{Scheme: "https", Host: "relay.test:443", Path: ConnectUDPPathForKey(key)},
			}); err != nil {
				t.Fatal(err)
			}
			response, err := stream.ReadResponse()
			if err != nil || response.StatusCode != http.StatusOK {
				t.Fatalf("HTTP %v, %v", response, err)
			}
			granted := ParseRelayExtras(response.Header.Get(RelayXHeader)).Granted.Has(NegTCC)
			if len(calls) != 1 || <-calls == nil || granted != switched {
				t.Fatalf("tcc granted %v, switch calls %d", granted, len(calls))
			}
			if mode == "panics" {
				// The session goes on: a probe through it is answered.
				exchangeProbe(t, stream, mustCodec(t, key, client, stream))
			}
			stream.CancelRead(0)
			client.conn.CloseWithError(0, "")
		})
	}
}

func mustCodec(t *testing.T, key []byte, client *h3Client, stream *http3.RequestStream) *Codec {
	t.Helper()
	codec, err := NewHTTPS3Codec(key, client.conn.ConnectionState().TLS, stream.StreamID())
	if err != nil {
		t.Fatal(err)
	}
	return codec
}
