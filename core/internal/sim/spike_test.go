//go:build sim

package sim

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math"
	"math/big"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
)

// testTLS returns a server and a client config with a fresh self-signed certificate, valid across the bubble's
// virtual epoch (synctest starts its clock at 2000-01-01).
func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"relay.sim"},
		NotBefore: time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"sim"}}
	client := &tls.Config{RootCAs: pool, ServerName: "relay.sim", NextProtos: []string{"sim"}}
	return server, client
}

// quicBulk runs a QUIC handshake and a bulk download of size bytes over path, inside the caller's bubble, and
// returns the virtual handshake time and transfer time.
func quicBulk(t *testing.T, path *Path, size int64) (handshake, transfer time.Duration) {
	t.Helper()
	serverTLS, clientTLS := testTLS(t)
	ln, err := quic.Listen(path.Endpoint(1), serverTLS, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer func() {
		// Everything the bubble started must end before it does.
		_ = ln.Close()
		<-done
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
	}()
	go func() {
		defer close(done)
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		var one [1]byte
		if _, err := io.ReadFull(stream, one[:]); err != nil {
			return
		}
		buf := make([]byte, 32<<10)
		for sent := int64(0); sent < size; {
			n := min(int64(len(buf)), size-sent)
			if _, err := stream.Write(buf[:n]); err != nil {
				return
			}
			sent += n
		}
		_ = stream.Close()
		<-conn.Context().Done()
		_ = conn.CloseWithError(0, "")
	}()
	start := time.Now()
	conn, err := quic.Dial(context.Background(), path.Endpoint(0), path.Endpoint(0).RemoteAddr(), clientTLS, &quic.Config{})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	handshake = time.Since(start)
	stream, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	n, err := io.Copy(io.Discard, stream)
	if err != nil || n != size {
		t.Fatalf("received %d of %d: %v", n, size, err)
	}
	transfer = time.Since(start)
	_ = conn.CloseWithError(0, "")
	return handshake, transfer
}

// TestSpikeQUICBulk is the spike's QUIC half: a handshake and a 20 MB download through a 20 Mbit/s, 40 ms RTT path
// in virtual time. The virtual goodput must be a plausible fraction of the bottleneck (no virtual-time artefact
// makes it exceed the link), and the run must beat real time.
func TestSpikeQUICBulk(t *testing.T) {
	const size = 20 << 20
	imp := Impairment{RateBps: 20e6, Delay: 20 * time.Millisecond}
	var handshake, transfer time.Duration
	var down Stats
	wall := time.Now()
	synctest.Test(t, func(t *testing.T) {
		path := NewPath(Impairment{Delay: imp.Delay, RateBps: imp.RateBps}, imp, 1)
		handshake, transfer = quicBulk(t, path, size)
		_, down = path.Stats()
	})
	elapsed := time.Since(wall)
	goodput := float64(size*8) / transfer.Seconds()
	t.Logf("handshake %v virtual; %d MiB in %v virtual (%.2f Mbit/s goodput); wall %v; speed-up %.1fx; downstream %+v",
		handshake, size>>20, transfer, goodput/1e6, elapsed, transfer.Seconds()/elapsed.Seconds(), down)
	if handshake < 40*time.Millisecond || handshake > 200*time.Millisecond {
		t.Errorf("handshake %v is not about one or two RTTs", handshake)
	}
	if goodput > 20e6 || goodput < 0.7*20e6 {
		t.Errorf("goodput %.2f Mbit/s against a 20 Mbit/s bottleneck", goodput/1e6)
	}
}

// tcpCell runs the TCP model over one impairment (both directions alike, except loss and policing downstream only).
func tcpCell(t *testing.T, down Impairment, cc CC, size int64) TCPResult {
	t.Helper()
	var result TCPResult
	synctest.Test(t, func(t *testing.T) {
		up := Impairment{RateBps: down.RateBps, Delay: down.Delay}
		path := NewPath(up, down, 7)
		result = TCPDownload(path, TCPOptions{Bytes: size, CC: cc})
		_ = path.Endpoint(0).Close()
		_ = path.Endpoint(1).Close()
		synctest.Wait()
	})
	return result
}

// TestTCPModel checks the TCP model against the textbook figures it must reproduce: a clean bottleneck is filled,
// random loss follows the Mathis et al. bound (rate ≈ MSS/RTT · 1.22/√p for Reno), and a policer caps the rate.
func TestTCPModel(t *testing.T) {
	const size = 8 << 20
	clean := Impairment{RateBps: 20e6, Delay: 20 * time.Millisecond}
	for _, cc := range []CC{Reno, Cubic} {
		r := tcpCell(t, clean, cc, size)
		t.Logf("cc %d clean: %.2f Mbit/s, %d retransmits, %d timeouts, %v", cc, r.Goodput()/1e6, r.Retransmits, r.Timeouts, r.Duration)
		if r.Goodput() < 0.75*20e6 || r.Goodput() > 20e6 {
			t.Errorf("cc %d: clean goodput %.2f Mbit/s against 20", cc, r.Goodput()/1e6)
		}
	}
	lossy := clean
	lossy.Loss = 0.01
	r := tcpCell(t, lossy, Reno, size)
	mathis := 1400 * 8 / 0.040 * 1.22 / math.Sqrt(0.01)
	t.Logf("reno 1%% loss: %.2f Mbit/s (Mathis %.2f), %d retransmits, %d timeouts", r.Goodput()/1e6, mathis/1e6, r.Retransmits, r.Timeouts)
	if r.Goodput() < 0.4*mathis || r.Goodput() > 1.6*mathis {
		t.Errorf("1%% loss goodput %.2f Mbit/s, Mathis %.2f", r.Goodput()/1e6, mathis/1e6)
	}
	policed := clean
	policed.PolicerBps, policed.PolicerBurst = 2e6, 64<<10
	r = tcpCell(t, policed, Cubic, 2<<20)
	t.Logf("cubic policed at 2 Mbit/s: %.2f Mbit/s, %d retransmits, %d timeouts", r.Goodput()/1e6, r.Retransmits, r.Timeouts)
	if r.Goodput() > 2e6*1.05 || r.Goodput() < 0.5*2e6 {
		t.Errorf("policed goodput %.2f Mbit/s against a 2 Mbit/s policer", r.Goodput()/1e6)
	}
}
