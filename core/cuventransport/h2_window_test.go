package cuventransport

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// relayWindows connects to the relay's TCP port and returns the stream window
// (SETTINGS_INITIAL_WINDOW_SIZE) and the connection window the relay grants.
func relayWindows(t *testing.T, f *tcpRelayFixture) (stream, connection uint32) {
	t.Helper()
	conn, err := tls.Dial("tcp4", f.tcp, f.cert.client("h2"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	framer := http2.NewFramer(conn, conn)
	if err := framer.WriteSettings(); err != nil {
		t.Fatal(err)
	}
	stream, connection = 65535, 65535 // RFC 9113 §6.9.2.
	var settings, update bool
	for !settings || !update {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatalf("no SETTINGS and WINDOW_UPDATE from the relay: %v", err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			if value, ok := f.Value(http2.SettingInitialWindowSize); ok {
				stream = value
			}
			settings = true
		case *http2.WindowUpdateFrame:
			if f.StreamID == 0 {
				connection += f.Increment
				update = true
			}
		}
	}
	return stream, connection
}

// With the TCP carrier the relay grants relayCarrierWindow per stream and per
// connection; a decoy-only TCP port keeps Go's defaults.
func TestTCPCarrierWindowSettings(t *testing.T) {
	if os.Getenv("CUVEN_H2LITE_RELAY") == "1" {
		t.Skip("h2lite's relay announces 1 MiB and raises after authorization (TestH2liteRelayAnnounceThenRaise)")
	}
	key := bytes.Repeat([]byte{7}, KeySize)
	f := tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{})
	if stream, connection := relayWindows(t, f); stream != relayCarrierWindow || connection != relayCarrierWindow {
		t.Fatalf("carrier relay grants %d per stream and %d per connection, want %d", stream, connection, relayCarrierWindow)
	}
	f = tcpStartRelay(t, RelayConfig{Key: key}, HTTPS3Options{DisableTCPCarrier: true})
	if stream, connection := relayWindows(t, f); stream != 1<<20 || connection != 1<<20 {
		t.Fatalf("decoy-only relay grants %d per stream and %d per connection, want Go's 1 MiB", stream, connection)
	}
}

// One stream can have far more than 1 MiB in flight towards the relay: an
// upload of almost relayCarrierWindow completes while the handler reads
// nothing. With the old 1 MiB window, 2 MiB cannot.
func TestTCPCarrierWindowHoldsUpload(t *testing.T) {
	for _, tc := range []struct {
		carrier bool
		size    int
		fits    bool
	}{
		{carrier: true, size: relayCarrierWindow - 512<<10, fits: true},
		{carrier: false, size: 2 << 20, fits: false},
	} {
		release := make(chan struct{})
		received := make(chan int64, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-release
			n, _ := io.Copy(io.Discard, r.Body)
			received <- n
		}))
		server.EnableHTTP2 = true
		server.Config.HTTP2 = tcpHTTP2Config(tc.carrier, false)
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.StartTLS()
		conn, err := tls.Dial("tcp4", server.Listener.Addr().String(), &tls.Config{
			RootCAs: server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs, ServerName: "example.com",
			NextProtos: []string{"h2"},
		})
		if err != nil {
			t.Fatal(err)
		}
		client, err := (&http2.Transport{}).NewClientConn(conn)
		if err != nil {
			t.Fatal(err)
		}
		body, writer := io.Pipe()
		request := &http.Request{
			Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
			Host: "example.com", Header: http.Header{}, Body: body, ContentLength: -1,
		}
		go func() {
			if response, err := client.RoundTrip(request.WithContext(t.Context())); err == nil {
				response.Body.Close()
			}
		}()
		wrote := make(chan error, 1)
		go func() {
			_, err := writer.Write(make([]byte, tc.size))
			wrote <- err
		}()
		wait := 5 * time.Second
		if !tc.fits {
			wait = 500 * time.Millisecond
		}
		select {
		case err := <-wrote:
			if err != nil || !tc.fits {
				t.Fatalf("carrier %v: %d bytes left the client before the handler read any (error %v)", tc.carrier, tc.size, err)
			}
		case <-time.After(wait):
			if tc.fits {
				t.Fatalf("carrier %v: %d bytes did not fit the relay's window", tc.carrier, tc.size)
			}
		}
		close(release)
		if tc.fits {
			writer.Close()
			select {
			case n := <-received:
				if n != int64(tc.size) {
					t.Fatalf("handler read %d bytes, want %d", n, tc.size)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not finish")
			}
		}
		writer.CloseWithError(io.ErrClosedPipe)
		client.Close()
		conn.Close()
		server.Close()
	}
}
