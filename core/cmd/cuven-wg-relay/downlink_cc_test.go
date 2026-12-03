package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestDownlinkSwitch runs the relay's switch on a real, confirmed QUIC connection: tcc installs NewReno through
// patch 19; bb3 is refused (no adapter yet), as is an unknown position, and each refusal leaves the connection
// working.
func TestDownlinkSwitch(t *testing.T) {
	template, err := certificateTemplate([]string{"127.0.0.1"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	accepted := make(chan *quic.Conn, 1)
	go func() {
		conn, err := listener.Accept(ctx)
		if err == nil {
			accepted <- conn
		}
	}()
	client, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server := <-accepted
	select {
	case <-server.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("no handshake")
	}
	// The server's handshake is confirmed once it completes; give the run loop a moment to process it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err = downlinkSwitch(server, cuventransport.NegTCC)
		if err == nil || !errors.Is(err, quic.ErrHandshakeNotConfirmed) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("tcc: %v", err)
	}
	if err := downlinkSwitch(server, cuventransport.NegBB3); !errors.Is(err, errBBR3NotInstallable) {
		t.Fatalf("bb3: %v", err)
	}
	if err := downlinkSwitch(server, cuventransport.NegHop); err == nil {
		t.Fatal("a position that is no controller was accepted")
	}
	// Each refusal left the connection up.
	if server.Context().Err() != nil {
		t.Fatal("the connection closed")
	}
}
