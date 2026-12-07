package cuventransport

import (
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/h2lite"
)

// TestH2liteRelayAnnounceThenRaise: with h2lite's server every peer sees the reference's 1 MiB windows; an
// authorized carrier stream then gets WINDOW_UPDATEs raising its stream and connection windows to relayCarrierWindow.
func TestH2liteRelayAnnounceThenRaise(t *testing.T) {
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{H2liteRelay: true})
	conn, err := tls.Dial("tcp4", f.tcp, f.cert.client("h2"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	authorization, err := HTTPS2Authorization(key, TLSSessionFromState(conn.ConnectionState()))
	if err != nil {
		t.Fatal(err)
	}
	block := h2lite.NewEncoder(4096).AppendBlock(nil, []h2lite.HeaderField{
		{Name: ":method", Value: "POST"}, {Name: ":scheme", Value: "https"}, {Name: ":authority", Value: "relay.test"},
		{Name: ":path", Value: StreamPathForKey(key)}, {Name: "authorization", Value: authorization},
		{Name: "capsule-protocol", Value: ConnectUDPCapsuleValue},
	})
	flight := append([]byte(h2lite.ClientPreface), h2lite.AppendSettings(nil, nil)...)
	flight = h2lite.AppendHeaders(flight, 1, block, false, 0, h2lite.DefaultMaxFrameSize)
	if _, err := conn.Write(flight); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	fr := h2lite.NewFrameReader(conn, 1<<20)
	var initial, connWindow, streamRaise, connRaise uint32
	status := ""
	for status == "" || streamRaise == 0 || connRaise == 0 {
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("initial %d, conn %d, raises %d/%d, status %q: %v", initial, connWindow, streamRaise, connRaise, status, err)
		}
		switch frame.Type {
		case h2lite.FrameSettings:
			if frame.Has(h2lite.FlagAck) {
				continue
			}
			settings, _ := frame.Settings()
			for _, s := range settings {
				if s.ID == h2lite.SettingInitialWindowSize {
					initial = s.Value
				}
			}
			conn.Write(h2lite.AppendSettingsAck(nil))
		case h2lite.FrameWindowUpdate:
			switch {
			case frame.StreamID == 1:
				streamRaise += frame.WindowIncrement()
			case connWindow == 0:
				connWindow = 65535 + frame.WindowIncrement()
			default:
				connRaise += frame.WindowIncrement()
			}
		case h2lite.FrameHeaders:
			h2lite.NewDecoder(4096, 1<<16).Decode(frame.Payload, func(f h2lite.HeaderField) error {
				if f.Name == ":status" {
					status = f.Value
				}
				return nil
			})
		}
	}
	if initial != 1<<20 || connWindow != 1<<20 {
		t.Fatalf("announced %d per stream and %d per connection, want 1 MiB", initial, connWindow)
	}
	if status != "200" || initial+streamRaise != relayCarrierWindow || connWindow+connRaise != relayCarrierWindow {
		t.Fatalf("status %s, raised to %d per stream and %d per connection", status, initial+streamRaise, connWindow+connRaise)
	}
}
