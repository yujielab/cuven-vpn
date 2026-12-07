package rometest

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// pathMTU1280 is the largest UDP payload an IPv4 path with a 1280-byte MTU carries (20-byte IP and 8-byte UDP
// headers): the owner's 5G (464XLAT) field bug.
const pathMTU1280 = 1280 - 28

// mtuProxy relays UDP between one client and the relay, dropping datagrams larger than limit in either direction, as
// the path does. dropped counts the long-header ones (the handshake's); a short-header one over the limit is a PMTUD
// probe once the handshake is confirmed, which the path drops by design and which may come at any time, so it is not
// counted (the fix-check flake, 2/20 under -race).
func mtuProxy(t *testing.T, relay string, limit int) (addr string, dropped *atomic.Int64) {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp4", relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close(); back.Close() })
	dropped = &atomic.Int64{}
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			if n > limit {
				if buf[0]&0x80 != 0 {
					dropped.Add(1)
				}
				continue
			}
			_, _ = back.Write(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, err := back.Read(buf)
			if err != nil {
				return
			}
			if n > limit {
				if buf[0]&0x80 != 0 {
					dropped.Add(1)
				}
				continue
			}
			if c := client.Load(); c != nil {
				_, _ = front.WriteToUDP(buf[:n], c)
			}
		}
	}()
	return front.LocalAddr().String(), dropped
}

// A Rome login on carrier Q crosses a 1280-byte path MTU: the relay's listener (persona on, as deployed) sends
// Initials of 1200 bytes, and so does a client that follows ROME-v1's 1200 (the lab client and the Solomon client
// do). No handshake (long-header) datagram larger than the path takes is sent, and the session request is served
// across it; PMTUD probes after the handshake are larger by design, and the path drops them.
func TestRomeLoginCrossesMTU1280(t *testing.T) {
	r := Start(t, Options{})
	l := r.NewUser(t, "")
	proxy, dropped := mtuProxy(t, net.JoinHostPort(l.Hosts[0].String(), strconv.Itoa(int(l.Port))), pathMTU1280)
	tc := &tls.Config{ServerName: l.SNI, RootCAs: r.Roots, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, proxy, tc, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1200})
	if err != nil {
		t.Fatalf("handshake across a 1280-byte MTU: %v (%d datagrams dropped)", err, dropped.Load())
	}
	defer conn.CloseWithError(0, "")
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	<-client.ReceivedSettings()
	qs := conn.ConnectionState()
	a, err := rome.KeyAuthorization(l.PrivateKey(), l.KeyID, qs.ExportKeyingMaterial, strings.ToLower(qs.TLS.ServerName))
	if err != nil {
		t.Fatal(err)
	}
	str, err := client.OpenRequestStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := str.SendRequestHeader(&http.Request{Method: http.MethodConnect, Proto: "rome",
		URL: &url.URL{Scheme: "https", Host: ServerName + ":443", Path: "/"}, Header: http.Header{"Authorization": {a.String()}}}); err != nil {
		t.Fatal(err)
	}
	rsp, err := str.ReadResponse()
	if err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("session across a 1280-byte MTU: %v %v", rsp, err)
	}
	if n := dropped.Load(); n != 0 {
		t.Fatalf("%d handshake datagrams over %d bytes were sent", n, pathMTU1280)
	}
}
