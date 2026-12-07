package quicpatch

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// stdTLSDriver runs crypto/tls's own QUIC client as a patch 7 driver. It is a stand-in for a uTLS driver: crypto/tls
// emits QUICStoreSession natively, and its QUICConn.StoreSession puts the state in the tls.Config's
// ClientSessionCache under crypto/tls's key, which is what a SessionStoringDriver must do.
type stdTLSDriver struct{ q *tls.QUICConn }

func (d stdTLSDriver) Start(ctx context.Context) error { return d.q.Start(ctx) }
func (d stdTLSDriver) NextEvent() tls.QUICEvent        { return d.q.NextEvent() }
func (d stdTLSDriver) HandleData(level tls.QUICEncryptionLevel, data []byte) error {
	return d.q.HandleData(level, data)
}
func (d stdTLSDriver) SetTransportParameters(p []byte)      { d.q.SetTransportParameters(p) }
func (d stdTLSDriver) ConnectionState() tls.ConnectionState { return d.q.ConnectionState() }
func (d stdTLSDriver) ExportKeyingMaterial(label string, context []byte, length int) ([]byte, error) {
	cs := d.q.ConnectionState()
	return cs.ExportKeyingMaterial(label, context, length)
}
func (d stdTLSDriver) Close() error { return d.q.Close() }

// storingDriver is stdTLSDriver as a ClientSessionStoringDriver.
type storingDriver struct{ stdTLSDriver }

func (d storingDriver) StoreSession(state *tls.SessionState) error { return d.q.StoreSession(state) }

// TestDriverStoresSessionForStockResume checks patch 7's extension (PROBE-1): a ClientSessionStoringDriver's ticket
// lands in crypto/tls's cache with quic-go's Extra, so the next dial with crypto/tls itself (no driver) resumes from
// it with 0-RTT accepted. A plain driver that emits QUICStoreSession still fails the handshake.
func TestDriverStoresSessionForStockResume(t *testing.T) {
	stls := serverTLS(t)
	ln, err := quic.ListenAddrEarly("127.0.0.1:0", stls, &quic.Config{Allow0RTT: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				str, err := c.AcceptStream(context.Background())
				if err == nil {
					buf := make([]byte, 5)
					n, _ := str.Read(buf)
					_, _ = str.Write(buf[:n])
					_ = str.Close()
				}
				<-c.Context().Done()
			}()
		}
	}()
	cache := tls.NewLRUClientSessionCache(4)
	dial := func(driver func(*tls.Config) (quic.ClientTLSDriver, error)) (*quic.Conn, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conf := clientTLS()
		conf.ServerName = "store.test"
		conf.ClientSessionCache = cache
		return quic.DialAddrEarly(ctx, ln.Addr().String(), conf, &quic.Config{ClientTLSDriver: driver})
	}
	newDriver := func(storing bool) func(*tls.Config) (quic.ClientTLSDriver, error) {
		return func(conf *tls.Config) (quic.ClientTLSDriver, error) {
			c := conf.Clone()
			q := tls.QUICClient(&tls.QUICConfig{TLSConfig: c, EnableSessionEvents: true})
			if storing {
				return storingDriver{stdTLSDriver{q}}, nil
			}
			return stdTLSDriver{q}, nil
		}
	}
	waitTicket := func(c *quic.Conn) {
		// The ticket arrives after the handshake: one round trip on a stream lets it in.
		str, err := c.OpenStreamSync(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = str.Write([]byte("hello"))
		_ = str.Close()
		buf := make([]byte, 5)
		_, _ = str.Read(buf)
		time.Sleep(100 * time.Millisecond)
	}

	// A plain driver: its QUICStoreSession is refused, the connection fails (as before the extension).
	if c, err := dial(newDriver(false)); err == nil {
		str, err := c.OpenStreamSync(t.Context())
		if err == nil {
			_, _ = str.Write([]byte("hello"))
			_ = str.Close()
			buf := make([]byte, 5)
			_, _ = str.Read(buf)
		}
		select {
		case <-c.Context().Done():
		case <-time.After(2 * time.Second):
			t.Fatal("a plain driver's session event did not fail the connection")
		}
	}
	if _, ok := cache.Get("store.test"); ok {
		t.Fatal("a plain driver's session reached the cache")
	}

	// A storing driver: its ticket reaches crypto/tls's cache.
	c, err := dial(newDriver(true))
	if err != nil {
		t.Fatal(err)
	}
	waitTicket(c)
	c.CloseWithError(0, "")
	if _, ok := cache.Get("store.test"); !ok {
		t.Fatal("the storing driver's ticket is not in crypto/tls's cache")
	}

	// The next dial without a driver resumes from it, with 0-RTT.
	c, err = dial(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(0, "")
	select {
	case <-c.HandshakeComplete():
	case <-time.After(5 * time.Second):
		t.Fatal("no handshake")
	}
	state := c.ConnectionState()
	if !state.TLS.DidResume || !state.Used0RTT {
		t.Fatalf("stock dial after the driver's ticket: resumed %v, 0-RTT %v", state.TLS.DidResume, state.Used0RTT)
	}
}
