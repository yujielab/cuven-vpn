package chrometls

import (
	"time"

	"bytes"
	"context"
	"crypto/tls"
	"github.com/quic-go/quic-go"
	"testing"
)

// TestStockQUICHelloShape: the driver's hello is crypto/tls's QUIC hello with the random, the key shares and the
// transport parameters changed only: the same length and every other byte equal.
func TestStockQUICHelloShape(t *testing.T) {
	conf := &tls.Config{ServerName: "relay.example", MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}}
	stock, err := StockQUICHello(conf)
	if err != nil {
		t.Fatal(err)
	}
	random := bytes.Repeat([]byte{0xAB}, 32)
	var seen []byte
	factory := StockQUICDriver(QUICOptions{ClientRandom: func(tr []byte) ([]byte, error) { seen = tr; return random, nil }})
	d, err := factory(conf)
	if err != nil {
		t.Fatal(err)
	}
	d.SetTransportParameters(stockTPProbe)
	if err := d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for {
		ev := d.NextEvent()
		if ev.Kind == tls.QUICNoEvent {
			break
		}
		if ev.Kind == tls.QUICWriteData && ev.Level == tls.QUICEncryptionLevelInitial {
			got = append(got, ev.Data...)
		}
	}
	if len(got) != len(stock) {
		t.Fatalf("hello length %d, stock %d\nstock %x\ngot   %x", len(got), len(stock), stock, got)
	}
	if !bytes.Equal(got[6:38], random) || seen == nil {
		t.Fatal("client_random not from the hook")
	}
	diff := 0
	for i := range got {
		if (i < 6 || i >= 38) && got[i] != stock[i] {
			diff++
		}
	}
	// The key shares (X25519 32 B, X25519MLKEM768 1216 B) differ; everything else must not.
	if diff > 1300 {
		t.Fatalf("%d bytes differ outside the random\nstock %x\ngot   %x", diff, stock, got)
	}
	// crypto/tls reuses one X25519 key in X25519MLKEM768 and X25519 (the hybrid share ends with it); a driver that
	// did not would be told apart by comparing the two shares.
	if !sharesReuseX25519(stock) {
		t.Fatal("test premise: crypto/tls's hello does not reuse the X25519 key")
	}
	if !sharesReuseX25519(got) {
		t.Fatal("the driver's key shares do not reuse the X25519 key as crypto/tls's do")
	}
	t.Logf("hello %d B, %d bytes differ outside the random (key shares)", len(got), diff)
}

// sharesReuseX25519 reports whether hello's X25519MLKEM768 share ends with its X25519 share.
func sharesReuseX25519(hello []byte) bool {
	i := bytes.Index(hello, []byte{0x11, 0xec, 0x04, 0xc0})
	j := bytes.Index(hello, []byte{0x00, 0x1d, 0x00, 0x20})
	if i < 0 || j < 0 || i+4+1216 > len(hello) || j+4+32 > len(hello) {
		return false
	}
	return bytes.Equal(hello[i+4+1184:i+4+1216], hello[j+4:j+4+32])
}

// TestStockQUICDriverHandshake: the stock-shaped driver completes a QUIC handshake (pin, exporter) against a
// server that picks the hybrid group and one that picks X25519 (the reused key), with the Mirage-style random.
func TestStockQUICDriverHandshake(t *testing.T) {
	for _, curves := range [][]tls.CurveID{nil, {tls.X25519}} {
		config, _, pin := newServerTLS(t)
		config.CurvePreferences = curves
		addr := quicServer(t, config)
		random := bytes.Repeat([]byte{7}, 32)
		qc := &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: 3 * time.Second,
			ClientTLSDriver: StockQUICDriver(QUICOptions{Pin: pin, ClientRandom: func([]byte) ([]byte, error) { return random, nil }})}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{ServerName: "relay.test", NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}, qc)
		cancel()
		if err != nil {
			t.Fatalf("curves %v: %v", curves, err)
		}
		exporterMatches(t, conn)
		conn.CloseWithError(0, "")
	}
}
