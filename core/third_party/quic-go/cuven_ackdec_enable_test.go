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

// Cuven: patch 36. EnableAckDecimation turns decimation on for one connection of a listener whose Config leaves it
// off; the listener's other connections keep quic-go's ACK policy.
func TestCuvenEnableAckDecimation(t *testing.T) {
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
	ln, err := ListenAddr("127.0.0.1:0", server, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var accepted [2]*Conn
	for i := range accepted {
		c, err := DialAddr(ctx, ln.Addr().(*net.UDPAddr).String(), client, &Config{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseWithError(0, "")
		if accepted[i], err = ln.Accept(ctx); err != nil {
			t.Fatal(err)
		}
	}
	accepted[0].EnableAckDecimation()
	accepted[0].EnableAckDecimation() // again: no harm
	for accepted[0].ackDecimateReq.Load() {
		if ctx.Err() != nil {
			t.Fatal("the run loop did not take the request")
		}
		time.Sleep(time.Millisecond)
	}
	if !accepted[0].receivedPacketHandler.Decimating() {
		t.Error("the connection asked does not decimate its ACKs")
	}
	if accepted[1].receivedPacketHandler.Decimating() {
		t.Error("the listener's other connection decimates its ACKs")
	}
}
