package cuventransport

import (
	"bytes"
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// hs's point on -quic-datagram-mark: a carrier Q client without QUIC DATAGRAM (none offered by either side) keeps its
// UDP flows, in DATAGRAM capsules on the session stream both ways, as romeclient falls back to.
func TestRomeUDPWithoutQUICDatagrams(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	udpEcho := echoUDP(t)
	config := f.cert.client(http3.NextProtoH3)
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, f.udp.String(), config, &quic.Config{EnableDatagrams: false})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{}).NewClientConn(conn)
	<-client.ReceivedSettings()
	c := &romeQClient{conn: conn, client: client}
	session, capsules, _, _, _ := openSessionQ(t, c, u)
	if _, err := session.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 1, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	if typ, value := readCapsule(t, capsules); typ != rome.CapsuleUDPStatus {
		t.Fatalf("capsule %#x %x", typ, value)
	}
	if _, err := session.Write(rome.AppendCapsule(nil, rome.CapsuleDatagram, rome.AppendDatagramPayload(nil, 1, []byte("dns")))); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules)
	id, payload, err := rome.ParseDatagramPayload(value)
	if typ != rome.CapsuleDatagram || err != nil || id != 1 || string(payload) != "echo:dns" {
		t.Fatalf("udp echo: capsule %#x, flow %d, %q, %v", typ, id, payload, err)
	}
}

// The other side of it: a -quic-datagram-mark relay offers an unmarked hello no DATAGRAM (fork patch 32), though the
// client offers it. Rome's UDP then goes in DATAGRAM capsules, not in HTTP Datagrams the relay never offered.
func TestRomeUDPOnUnmarkedConnection(t *testing.T) {
	u := newRomeUserKey(t)
	key := bytes.Repeat([]byte{7}, KeySize)
	f := startRomeRelayWith(t, RomeOptions{AllowPrivate: true}, u.line(""), RelayConfig{Key: key},
		HTTPS3Options{DatagramMark: true})
	udpEcho := echoUDP(t)
	config := f.cert.client(http3.NextProtoH3)
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, f.udp.String(), config, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	if conn.ConnectionState().SupportsDatagrams.Remote {
		t.Fatal("the relay offered DATAGRAM to an unmarked hello")
	}
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	<-client.ReceivedSettings()
	c := &romeQClient{conn: conn, client: client}
	session, capsules, _, _, _ := openSessionQ(t, c, u)
	if _, err := session.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 1, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	if typ, value := readCapsule(t, capsules); typ != rome.CapsuleUDPStatus {
		t.Fatalf("capsule %#x %x", typ, value)
	}
	if _, err := session.Write(rome.AppendCapsule(nil, rome.CapsuleDatagram, rome.AppendDatagramPayload(nil, 1, []byte("dns")))); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules)
	id, payload, err := rome.ParseDatagramPayload(value)
	if typ != rome.CapsuleDatagram || err != nil || id != 1 || string(payload) != "echo:dns" {
		t.Fatalf("udp echo: capsule %#x, flow %d, %q, %v", typ, id, payload, err)
	}
}
