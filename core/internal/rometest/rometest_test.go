package rometest

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// The harness end to end: a user's link logs in over carrier Q, a TCP flow and a UDP flow echo, the TCP port
// answers TLS on the same port, and Cut closes the session's connection.
func TestRelay(t *testing.T) {
	r := Start(t, Options{Resume: true})
	l := r.NewUser(t, "")
	if _, err := l.Encode(); err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(l.Hosts[0].String(), strconv.Itoa(int(l.Port)))
	tc := &tls.Config{ServerName: l.SNI, RootCAs: r.Roots, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, tc, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	<-client.ReceivedSettings()
	qs := conn.ConnectionState()
	a, err := rome.KeyAuthorization(l.PrivateKey(), l.KeyID, qs.ExportKeyingMaterial, strings.ToLower(qs.TLS.ServerName))
	if err != nil {
		t.Fatal(err)
	}
	request := func(req *http.Request) (*http3.RequestStream, *http.Response) {
		t.Helper()
		str, err := client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := str.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		rsp, err := str.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		return str, rsp
	}
	session, rsp := request(&http.Request{Method: http.MethodConnect, Proto: "rome",
		URL: &url.URL{Scheme: "https", Host: ServerName + ":443", Path: "/"}, Header: http.Header{"Authorization": {a.String()}}})
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("session status %d", rsp.StatusCode)
	}

	target := EchoTCP(t)
	flow, rsp := request(&http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target},
		Header: http.Header{"Authorization": {a.String()}}})
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow status %d", rsp.StatusCode)
	}
	if _, err := flow.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	flow.Close()
	if got, err := io.ReadAll(flow); err != nil || string(got) != "hello" {
		t.Fatalf("tcp echo %q %v", got, err)
	}

	if _, err := session.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 1, Authority: EchoUDP(t)})); err != nil {
		t.Fatal(err)
	}
	if err := session.SendDatagram(rome.AppendDatagramPayload(nil, 1, []byte("dns"))); err != nil {
		t.Fatal(err)
	}
	dg, err := session.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id, payload, err := rome.ParseDatagramPayload(dg); err != nil || id != 1 || string(payload) != "echo:dns" {
		t.Fatalf("udp echo %d %q %v", id, payload, err)
	}

	tcp, err := tls.Dial("tcp", addr, &tls.Config{ServerName: l.SNI, RootCAs: r.Roots, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatalf("carrier T on the same port: %v", err)
	}
	tcp.Close()

	if n := r.Cut(); n != 1 {
		t.Fatalf("Cut closed %d connections, want 1", n)
	}
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the connection outlived Cut")
	}
}
