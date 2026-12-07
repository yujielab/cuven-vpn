package carrierdial

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestDialWindow: the relay-to-relay carrier announces cuventransport.HostTCPWindow (8 MiB) per stream and per
// connection, not the iOS extension's TCPCarrierWindow (lead's decision on R2's finding).
func TestDialWindow(t *testing.T) {
	conf, pin := selfSigned(t)
	conf.NextProtos = []string{"h2"}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	type announced struct{ stream, conn uint32 }
	seen := make(chan announced, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, preface); err != nil {
			return
		}
		framer := http2.NewFramer(conn, conn)
		var got announced
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if v, ok := f.Value(http2.SettingInitialWindowSize); ok {
					got.stream = v
				}
			case *http2.WindowUpdateFrame:
				if f.StreamID == 0 {
					got.conn = f.Increment
					seen <- got
					return
				}
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{7}, cuventransport.KeySize)
	go Dial(ctx, Target{Addr: listener.Addr().(*net.TCPAddr).AddrPort(), Pin: pin, RelayKey: key}) // ends with ctx
	select {
	case got := <-seen:
		if got.stream != cuventransport.HostTCPWindow || got.conn != cuventransport.HostTCPWindow {
			t.Fatalf("announced stream window %d, connection increment %d; want %d each", got.stream, got.conn,
				cuventransport.HostTCPWindow)
		}
	case <-ctx.Done():
		t.Fatal("no SETTINGS and WINDOW_UPDATE from the carrier")
	}
}
