package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func testLeaf(t *testing.T) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	template, err := certificateTemplate([]string{"127.0.0.1"}, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func TestPadChainExactLength(t *testing.T) {
	leaf, _ := testLeaf(t)
	for _, target := range []int{900, 1500, 2345, 2346, 4096, 9000} {
		pads, err := padChain(leaf, target)
		if err != nil {
			t.Fatalf("%d: %v", target, err)
		}
		total := len(leaf)
		for _, pad := range pads {
			total += len(pad)
			if _, err := x509.ParseCertificate(pad); err != nil {
				t.Fatalf("%d: padding certificate does not parse: %v", target, err)
			}
		}
		if total != target {
			t.Fatalf("chain of %d bytes, want %d", total, target)
		}
	}
	if _, err := padChain(leaf, len(leaf)+10); err == nil {
		t.Fatal("a target shorter than any padding certificate was accepted")
	}
	if pads, err := padChain(leaf, 0); err != nil || pads != nil {
		t.Fatal("-pad-chain 0 is not off")
	}
}

// TestPadChainKeepsThePin: a client that pins the leaf, as Cuven's do, still connects, and the leaf it sees is the
// pinned one byte for byte.
func TestPadChainKeepsThePin(t *testing.T) {
	leaf, key := testLeaf(t)
	pads, err := padChain(leaf, 2400)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: append([][]byte{leaf}, pads...), PrivateKey: key}}}
	listener, err := tls.Listen("tcp4", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.(*tls.Conn).Handshake()
			conn.Close()
		}
	}()
	conn, err := tls.Dial("tcp4", listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if !bytes.Equal(raw[0], leaf) || len(raw) != 2 {
				t.Errorf("leaf changed or chain of %d", len(raw))
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	_ = net.IPv4len
}

func TestPadChainFlag(t *testing.T) {
	for _, test := range []struct {
		pad  int
		acme string
		ok   bool
	}{{0, "", true}, {3000, "", true}, {3000, "relay.example", false}, {-1, "", false}, {maxPadChain + 1, "", false}} {
		p := personaOptions{padChain: test.pad}
		if err := p.check(test.acme); (err == nil) != test.ok {
			t.Errorf("%+v: %v", test, err)
		}
	}
}
