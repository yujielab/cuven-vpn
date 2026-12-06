package cuventransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yujielab/cuven-vpn/core/rome"
	"golang.org/x/net/http2"
)

// romeUserKey is one test user.
type romeUserKey struct {
	id  rome.KeyID
	key ed25519.PrivateKey
}

func newRomeUserKey(t *testing.T) romeUserKey {
	t.Helper()
	var u romeUserKey
	if _, err := rand.Read(u.id[:]); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u.key = key
	return u
}

func (u romeUserKey) line(options string) string {
	return base64.RawURLEncoding.EncodeToString(u.id[:]) + " " +
		base64.RawURLEncoding.EncodeToString(u.key.Public().(ed25519.PublicKey)) + " " + options + "\n"
}

type romeFixture struct {
	cert   testCertificate
	udp    *net.UDPAddr
	tcp    string
	server *RomeServer
}

// startRomeRelay serves a relay with Rome only (no Solomon key) on loopback UDP and TCP.
func startRomeRelay(t *testing.T, opts RomeOptions, users string) *romeFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rome-users")
	if err := os.WriteFile(path, []byte(users), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.UsersFile = path
	server, err := NewRomeServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	f := &romeFixture{cert: newTestCertificate(t), server: server}
	udp := localSocket(t)
	f.udp = udp.LocalAddr().(*net.UDPAddr)
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.tcp = tcp.Addr().String()
	upstream := localSocket(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- ServeHTTPSRelay(ctx, udp, tcp, f.cert.server, f.cert.server, RelayConfig{Upstream: socketAddr(upstream)},
			HTTPS3Options{Rome: server})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("relay did not stop")
		}
	})
	return f
}

// echoTCP serves TCP connections that echo until the client half-closes, then close.
func echoTCP(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// echoUDP answers every datagram with "echo:" and the datagram.
func echoUDP(t *testing.T) string {
	t.Helper()
	c := localSocket(t)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	return c.LocalAddr().String()
}

// romeQClient is a carrier Q test client.
type romeQClient struct {
	conn   *quic.Conn
	client *http3.ClientConn
}

func (f *romeFixture) dialQ(t *testing.T, curves ...tls.CurveID) *romeQClient {
	t.Helper()
	config := f.cert.client(http3.NextProtoH3)
	config.CurvePreferences = curves
	if len(curves) == 0 {
		config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, f.udp.String(), config, &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	select {
	case <-client.ReceivedSettings():
	case <-time.After(5 * time.Second):
		t.Fatal("no SETTINGS")
	}
	return &romeQClient{conn: conn, client: client}
}

func keyValue(t *testing.T, state tls.ConnectionState, u romeUserKey) string {
	t.Helper()
	a, err := rome.KeyAuthorization(u.key, u.id, state.ExportKeyingMaterial, strings.ToLower(state.ServerName))
	if err != nil {
		t.Fatal(err)
	}
	return a.String()
}

// request sends a request on a new stream and returns the stream and the response.
func (c *romeQClient) request(t *testing.T, req *http.Request) (*http3.RequestStream, *http.Response) {
	t.Helper()
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("User-Agent", "")
	str, err := c.client.OpenRequestStream(t.Context())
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

func sessionRequest(auth string) *http.Request {
	return &http.Request{Method: http.MethodConnect, Proto: romeProtocol,
		URL:    &url.URL{Scheme: "https", Host: "relay.test:443", Path: "/"},
		Header: http.Header{"Authorization": {auth}}}
}

func flowRequest(target, auth string) *http.Request {
	h := http.Header{}
	if auth != "" {
		h.Set("Authorization", auth)
	}
	return &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: h}
}

// readCapsule reads one capsule, skipping PADDING.
func readCapsule(t *testing.T, r *rome.CapsuleReader) (uint64, []byte) {
	t.Helper()
	for {
		typ, value, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if typ != rome.CapsulePadding {
			return typ, append([]byte(nil), value...)
		}
	}
}

// openSessionQ opens a session with a type 1 authorization and returns its stream, capsule reader, value and ticket.
func openSessionQ(t *testing.T, c *romeQClient, u romeUserKey) (*http3.RequestStream, *rome.CapsuleReader, string, rome.TicketCapsule, rome.Settings) {
	t.Helper()
	auth := keyValue(t, c.conn.ConnectionState().TLS, u)
	str, rsp := c.request(t, sessionRequest(auth))
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("session status %d", rsp.StatusCode)
	}
	if len(rsp.Header.Get(rome.HeaderPad)) > 64 {
		t.Fatal("rome-pad too long")
	}
	capsules := rome.NewCapsuleReader(str)
	typ, value := readCapsule(t, capsules)
	if typ != rome.CapsuleSettings {
		t.Fatalf("first capsule %#x", typ)
	}
	settings, err := rome.ParseSettings(value)
	if err != nil {
		t.Fatal(err)
	}
	typ, value = readCapsule(t, capsules)
	if typ != rome.CapsuleTicket {
		t.Fatalf("second capsule %#x", typ)
	}
	ticket, err := rome.ParseTicket(value)
	if err != nil {
		t.Fatal(err)
	}
	return str, capsules, auth, ticket, settings
}

func TestRomeQUIC(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, TurboMaxRate: 10 << 20}, u.line("turbo=2000000"))
	tcpEcho, udpEcho := echoTCP(t), echoUDP(t)
	c := f.dialQ(t)
	session, capsules, auth, ticket, settings := openSessionQ(t, c, u)
	if settings.Get(rome.SettingMaxFlows, 0) != rome.DefaultMaxFlows || settings.Get(rome.SettingTurboMaxRate, 0) != 2000000 {
		t.Fatalf("settings %v", settings)
	}
	if ticket.Lifetime != uint64(romeTicketLifetime/time.Second) || len(ticket.Ticket) != rome.SealedTicketSize {
		t.Fatalf("ticket %d bytes, lifetime %d", len(ticket.Ticket), ticket.Lifetime)
	}

	// A TCP flow, with the client's half-close carried to the destination.
	flow, rsp := c.request(t, flowRequest(tcpEcho, auth))
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow status %d %s", rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
	}
	if _, err := flow.Write([]byte("hello over rome")); err != nil {
		t.Fatal(err)
	}
	if err := flow.Close(); err != nil { // FIN: the echo server closes after echoing
		t.Fatal(err)
	}
	got, err := io.ReadAll(flow)
	if err != nil || string(got) != "hello over rome" {
		t.Fatalf("echo %q %v", got, err)
	}

	// A refused destination: 502 connection_refused.
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().String()
	closed.Close()
	_, rsp = c.request(t, flowRequest(refused, auth))
	if rsp.StatusCode != http.StatusBadGateway || rome.ProxyStatusError(rsp.Header.Get("Proxy-Status")) != rome.ErrRefused {
		t.Fatalf("refused: %d %q", rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
	}

	// A UDP flow inside the session.
	if _, err := session.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 7, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules)
	status, err := rome.ParseUDPStatus(value)
	if typ != rome.CapsuleUDPStatus || err != nil || status.FlowID != 7 || status.Status != 200 {
		t.Fatalf("udp status %#x %+v %v", typ, status, err)
	}
	if err := session.SendDatagram(rome.AppendDatagramPayload(nil, 7, []byte("ping"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dg, err := session.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	id, payload, err := rome.ParseDatagramPayload(dg)
	if err != nil || id != 7 || string(payload) != "echo:ping" {
		t.Fatalf("udp echo %d %q %v", id, payload, err)
	}

	// PING gets a PONG with the same id.
	if _, err := session.Write(rome.AppendPing(nil, rome.CapsulePing, 99, nil)); err != nil {
		t.Fatal(err)
	}
	typ, value = readCapsule(t, capsules)
	if pid, err := rome.ParsePing(value); typ != rome.CapsulePong || err != nil || pid != 99 {
		t.Fatalf("pong %#x %d %v", typ, pid, err)
	}

	// Turbo: granted at the user's cap below the server's.
	if _, err := session.Write(rome.AppendCC(nil, rome.CC{Mode: rome.ModeTurbo, Rate: 5_000_000})); err != nil {
		t.Fatal(err)
	}
	typ, value = readCapsule(t, capsules)
	cc, err := rome.ParseCC(value)
	if typ != rome.CapsuleCC || err != nil || cc.Mode != rome.ModeTurbo || cc.Rate != 2_000_000 || cc.Reason != rome.CCCapped {
		t.Fatalf("turbo %#x %+v %v", typ, cc, err)
	}

	// A second connection logs in with the ticket once; the same ticket again is refused (the website answers).
	login := func() int {
		c2 := f.dialQ(t)
		state := c2.conn.ConnectionState().TLS
		a, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], false, state.ExportKeyingMaterial, strings.ToLower(state.ServerName))
		if err != nil {
			t.Fatal(err)
		}
		_, rsp := c2.request(t, sessionRequest(a.String()))
		return rsp.StatusCode
	}
	if s := login(); s != http.StatusOK {
		t.Fatalf("ticket login %d", s)
	}
	if s := login(); s == http.StatusOK {
		t.Fatal("a ticket was accepted twice")
	}
}

func TestRomeProbeParity(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	other := newRomeUserKey(t) // not in the users file
	answer := func(c *romeQClient, req *http.Request) string {
		_, rsp := c.request(t, req)
		body, _ := io.ReadAll(io.LimitReader(rsp.Body, 4096))
		var keys []string
		for k := range rsp.Header {
			if k != "Date" {
				keys = append(keys, k+"="+strings.Join(rsp.Header[k], ","))
			}
		}
		slices.Sort(keys)
		return fmt.Sprintf("%d %v %q", rsp.StatusCode, keys, body)
	}
	c := f.dialQ(t)
	state := c.conn.ConnectionState().TLS
	bare := answer(c, sessionRequest(""))
	cases := map[string]*http.Request{
		"unknown key":  sessionRequest(keyValue(t, state, other)),
		"garbage":      sessionRequest("Bearer AAAA"),
		"flow, no key": flowRequest("example.com:443", keyValue(t, state, other)),
	}
	for name, req := range cases {
		got := answer(f.dialQ(t), req)
		want := bare
		if strings.HasPrefix(name, "flow") {
			want = answer(f.dialQ(t), flowRequest("example.com:443", ""))
		}
		if got != want {
			t.Errorf("%s: %s, want the website's %s", name, got, want)
		}
	}
	// Without the hybrid group no session opens, even with the right key.
	classic := f.dialQ(t, tls.X25519)
	if got := answer(classic, sessionRequest(keyValue(t, classic.conn.ConnectionState().TLS, u))); got != bare {
		t.Errorf("X25519 only: %s, want the website's %s", got, bare)
	}
}

func TestRomeEgressPolicy(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{}, u.line(""))
	echo := echoTCP(t)
	c := f.dialQ(t)
	_, _, auth, _, _ := openSessionQ(t, c, u)
	_, rsp := c.request(t, flowRequest(echo, auth))
	if rsp.StatusCode != http.StatusForbidden || rome.ProxyStatusError(rsp.Header.Get("Proxy-Status")) != rome.ErrProhibited {
		t.Fatalf("loopback destination: %d %q", rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
	}
	_, rsp = c.request(t, flowRequest("[::1]:25", auth))
	if rsp.StatusCode != http.StatusForbidden {
		t.Fatalf("IPv6 loopback SMTP: %d", rsp.StatusCode)
	}
}

// TestRomeTCPCarrier runs a session, a TCP flow and a UDP flow over HTTP/2.
func TestRomeTCPCarrier(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	tcpEcho, udpEcho := echoTCP(t), echoUDP(t)
	config := f.cert.client("h2")
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	conn, err := tls.Dial("tcp", f.tcp, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	auth := keyValue(t, conn.ConnectionState(), u)

	sessionBody, sessionWriter := io.Pipe()
	req := flowRequest("relay.test:443", auth)
	req.Header.Set(rome.HeaderSession, "?1")
	req.Body = sessionBody
	rsp, err := cc.RoundTrip(req)
	if err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("session %v %v", rsp, err)
	}
	capsules := rome.NewCapsuleReader(rsp.Body)
	if typ, _ := readCapsule(t, capsules); typ != rome.CapsuleSettings {
		t.Fatalf("first capsule %#x", typ)
	}
	if typ, _ := readCapsule(t, capsules); typ != rome.CapsuleTicket {
		t.Fatalf("second capsule %#x", typ)
	}

	flowBody, flowWriter := io.Pipe()
	flow := flowRequest(tcpEcho, auth)
	flow.Body = flowBody
	frsp, err := cc.RoundTrip(flow)
	if err != nil || frsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %v %v", frsp, err)
	}
	go func() {
		_, _ = flowWriter.Write([]byte("hello over h2"))
		_ = flowWriter.Close()
	}()
	got, err := io.ReadAll(frsp.Body)
	if err != nil || string(got) != "hello over h2" {
		t.Fatalf("echo %q %v", got, err)
	}

	go func() {
		_, _ = sessionWriter.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 3, Authority: udpEcho}))
		_, _ = sessionWriter.Write(rome.AppendCapsule(nil, rome.CapsuleDatagram, rome.AppendDatagramPayload(nil, 3, []byte("dns"))))
	}()
	typ, value := readCapsule(t, capsules)
	if status, err := rome.ParseUDPStatus(value); typ != rome.CapsuleUDPStatus || err != nil || status.Status != 200 {
		t.Fatalf("udp status %#x %+v %v", typ, status, err)
	}
	typ, value = readCapsule(t, capsules)
	id, payload, err := rome.ParseDatagramPayload(value)
	if typ != rome.CapsuleDatagram || err != nil || id != 3 || !bytes.Equal(payload, []byte("echo:dns")) {
		t.Fatalf("udp echo %#x %d %q %v", typ, id, payload, err)
	}
	_ = sessionWriter.Close()
}
