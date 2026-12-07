package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

// Cuven: patch 28's wiring. Config.AckDecimation is copied by populateConfig and turns decimation on in the
// connection's received packet handler; a side without it keeps quic-go's ACK policy. Both ends of a loopback
// connection are checked.
func TestCuvenAckDecimationWiring(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"t"}}
	client := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}
	for _, serverSide := range []bool{true, false} {
		ln, err := ListenAddr("127.0.0.1:0", server, &Config{AckDecimation: serverSide})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		c, err := DialAddr(ctx, ln.Addr().(*net.UDPAddr).String(), client, &Config{AckDecimation: !serverSide})
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if s.receivedPacketHandler.Decimating() != serverSide || c.receivedPacketHandler.Decimating() != !serverSide {
			t.Errorf("AckDecimation on the server %v: server decimating %v, client decimating %v",
				serverSide, s.receivedPacketHandler.Decimating(), c.receivedPacketHandler.Decimating())
		}
		c.CloseWithError(0, "")
		ln.Close()
		cancel()
	}
}
