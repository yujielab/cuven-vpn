//go:build cuvenstageb

package chrometls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yujielab/cuven-vpn/core/third_party/cuventls"
)

// cuvenServerConfig is a cuventls server configuration with a fresh
// self-signed P-256 certificate, and its pin.
func cuvenServerConfig(t *testing.T) (*cuventls.Config, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(der)
	return &cuventls.Config{
		Certificates: []cuventls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}, pin[:]
}

// cuvenQUICServer runs a quic-go server whose TLS is cuventls (patch 16) and
// answers the first stream with its exporter value.
func cuvenQUICServer(t *testing.T, config *cuventls.Config, viaTap bool) net.Addr {
	t.Helper()
	qc := &quic.Config{}
	drivers := ServerQUICDrivers(config)
	if viaTap {
		qc.ServerHelloTap = func(*quic.ClientInfo, []byte) (quic.ServerHelloDecision, error) {
			return quic.ServerHelloDecision{Driver: drivers()}, nil
		}
	} else {
		qc.ServerTLSDriver = func(*quic.ClientInfo) (quic.ServerTLSDriver, error) { return drivers(), nil }
	}
	// The listener's crypto/tls configuration is never used.
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{}, qc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				state := conn.ConnectionState()
				ekm, _ := state.ExportKeyingMaterial(testLabel, nil, 32)
				stream.Write(ekm)
				stream.Close()
			}()
		}
	}()
	return ln.Addr()
}

func TestServerQUICDriver(t *testing.T) {
	for _, viaTap := range []bool{false, true} {
		config, pin := cuvenServerConfig(t)
		addr := cuvenQUICServer(t, config, viaTap)
		// quic-go's own client (crypto/tls), resuming the second time.
		cache := tls.NewLRUClientSessionCache(4)
		for i := range 2 {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			conn, err := quic.DialAddr(ctx, addr.String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, ClientSessionCache: cache}, &quic.Config{})
			cancel()
			if err != nil {
				t.Fatalf("tap %v, crypto/tls client %d: %v", viaTap, i, err)
			}
			exporterMatches(t, conn)
			if i == 1 && !conn.ConnectionState().TLS.DidResume {
				t.Fatalf("tap %v: crypto/tls client did not resume", viaTap)
			}
			time.Sleep(30 * time.Millisecond)
			conn.CloseWithError(0, "")
		}
		// The persona on cuventls, end to end on Cuven's own TLS.
		conn, err := dialStageB(t, addr, QUICOptions{Pin: pin})
		if err != nil {
			t.Fatalf("tap %v, stage B client: %v", viaTap, err)
		}
		exporterMatches(t, conn)
		conn.CloseWithError(0, "")
		wrong := bytes.Clone(pin)
		wrong[0] ^= 1
		if c, err := dialStageB(t, addr, QUICOptions{Pin: wrong}); err == nil {
			c.CloseWithError(0, "")
			t.Fatal("pin mismatch accepted")
		}
	}
}
