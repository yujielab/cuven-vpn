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
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/congestion"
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
	return startRomeRelayWith(t, opts, users, RelayConfig{}, HTTPS3Options{})
}

// startRomeRelayWith is startRomeRelay with the relay's own configuration and options (Rome and Upstream are set).
func startRomeRelayWith(t *testing.T, opts RomeOptions, users string, cfg RelayConfig, h3 HTTPS3Options) *romeFixture {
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
		cfg.Upstream, h3.Rome = socketAddr(upstream), server
		done <- ServeHTTPSRelay(ctx, udp, tcp, f.cert.server, f.cert.server, cfg, h3)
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

// readCapsule reads one capsule, skipping PADDING and the server's periodic ROME_FLOW_ACK.
func readCapsule(t *testing.T, r *rome.CapsuleReader) (uint64, []byte) {
	t.Helper()
	for {
		typ, value, err := r.Next()
		if err != nil {
			t.Fatal(err)
		}
		if typ != rome.CapsulePadding && typ != rome.CapsuleFlowAck {
			return typ, append([]byte(nil), value...)
		}
	}
}

// openSessionQ opens a session with a type 1 authorization and returns its stream, capsule reader, value and ticket.
func openSessionQ(t *testing.T, c *romeQClient, u romeUserKey) (*http3.RequestStream, *rome.CapsuleReader, string, rome.TicketCapsule, rome.Settings) {
	t.Helper()
	qs := c.conn.ConnectionState() // its exporter works for every TLS stack (quic-go patch 7)
	a, err := rome.KeyAuthorization(u.key, u.id, qs.ExportKeyingMaterial, strings.ToLower(qs.TLS.ServerName))
	if err != nil {
		t.Fatal(err)
	}
	auth := a.String()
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

// dialT opens a carrier T connection (HTTP/2 over TLS over TCP) with the given key exchange groups (default: the
// hybrid group only).
func (f *romeFixture) dialT(t *testing.T, curves ...tls.CurveID) (*http2.ClientConn, tls.ConnectionState) {
	t.Helper()
	config := f.cert.client("h2")
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	if len(curves) > 0 {
		config.CurvePreferences = curves
	}
	conn, err := tls.Dial("tcp", f.tcp, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	return cc, conn.ConnectionState()
}

// On carrier T too, a Rome request that fails authorization gets the website's answer to the same request without
// authorization and rome-* fields (spec §10.1).
func TestRomeProbeParityTCP(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	other := newRomeUserKey(t) // not in the users file
	answer := func(cc *http2.ClientConn, req *http.Request) string {
		t.Helper()
		rsp, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer rsp.Body.Close()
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
	session := func(auth string) *http.Request {
		req := flowRequest("relay.test:443", auth)
		req.Header.Set(rome.HeaderSession, "?1")
		return req
	}
	cc, _ := f.dialT(t)
	bareSession := answer(cc, flowRequest("relay.test:443", ""))
	cc, _ = f.dialT(t)
	bareFlow := answer(cc, flowRequest("example.com:443", ""))
	cc, state := f.dialT(t)
	if got := answer(cc, session(keyValue(t, state, other))); got != bareSession {
		t.Errorf("session, unknown key: %s, want the website's %s", got, bareSession)
	}
	cc, _ = f.dialT(t)
	if got := answer(cc, session("Bearer AAAA")); got != bareSession {
		t.Errorf("session, garbage: %s, want the website's %s", got, bareSession)
	}
	cc, _ = f.dialT(t)
	if got := answer(cc, session("")); got != bareSession {
		t.Errorf("session, no authorization: %s, want the website's %s", got, bareSession)
	}
	cc, state = f.dialT(t)
	if got := answer(cc, flowRequest("example.com:443", keyValue(t, state, other))); got != bareFlow {
		t.Errorf("flow, unknown key: %s, want the website's %s", got, bareFlow)
	}
	// Without the hybrid group no session opens, even with the right key.
	cc, state = f.dialT(t, tls.X25519)
	if got := answer(cc, session(keyValue(t, state, u))); got != bareSession {
		t.Errorf("X25519 only: %s, want the website's %s", got, bareSession)
	}
	// The right key on the hybrid group opens the session: the comparisons above were not vacuous.
	cc, state = f.dialT(t)
	body, writer := io.Pipe()
	defer writer.Close()
	req := session(keyValue(t, state, u))
	req.Body = body
	rsp, err := cc.RoundTrip(req)
	if err != nil || rsp.StatusCode != http.StatusOK {
		t.Fatalf("the user's session: %v %v", rsp, err)
	}
	rsp.Body.Close()
}

// nextRaw reads the next capsule, padding included.
func nextRaw(t *testing.T, r *rome.CapsuleReader) (uint64, []byte) {
	t.Helper()
	typ, value, err := r.Next()
	if err != nil {
		t.Fatal(err)
	}
	return typ, value
}

// Padding (spec §10.5): the first write of every session ends with ROME_PADDING; from level 1 every control write
// does; at level 2 the session also pads idle gaps, within 12 % of its real downlink bytes.
func TestRomePadding(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true}, u.line(""))
	ping := func(session io.Writer, id uint64) {
		t.Helper()
		if _, err := session.Write(rome.AppendPing(nil, rome.CapsulePing, id, nil)); err != nil {
			t.Fatal(err)
		}
	}

	// Level 0: the first write's padding only.
	session, capsules, _, _, _ := openSessionQ(t, f.dialQ(t), u)
	if typ, _ := nextRaw(t, capsules); typ != rome.CapsulePadding {
		t.Fatalf("after the ticket %#x, want ROME_PADDING", typ)
	}
	ping(session, 1)
	ping(session, 2)
	for _, want := range []uint64{1, 2} {
		typ, value := nextRaw(t, capsules)
		if id, err := rome.ParsePing(value); typ != rome.CapsulePong || err != nil || id != want {
			t.Fatalf("level 0: %#x %d %v, want PONG %d", typ, id, err, want)
		}
	}

	// Level 1: a ROME_PADDING capsule after every control write, PONGs padded inside too.
	session, capsules, _, _, _ = openSessionQ(t, f.dialQ(t), u)
	nextRaw(t, capsules) // the first write's padding
	if _, err := session.Write(rome.AppendSettings(nil, rome.Settings{rome.SettingPadding: 1})); err != nil {
		t.Fatal(err)
	}
	lengths := map[int]bool{}
	for id := uint64(1); id <= 8; id++ {
		ping(session, id)
		typ, value := nextRaw(t, capsules)
		if pid, err := rome.ParsePing(value); typ != rome.CapsulePong || err != nil || pid != id {
			t.Fatalf("level 1: %#x %d %v, want PONG %d", typ, pid, err, id)
		}
		pad, padding := nextRaw(t, capsules)
		if pad != rome.CapsulePadding || len(padding) > romeCapsulePadMax {
			t.Fatalf("level 1: after the PONG %#x with %d bytes, want ROME_PADDING", pad, len(padding))
		}
		lengths[len(value)+len(padding)] = true
	}
	if len(lengths) < 2 {
		t.Fatalf("level 1: eight PONGs with padding all had the same length")
	}

	// Level 2: idle gaps are padded, within the budget of the real bytes.
	f = startRomeRelay(t, RomeOptions{AllowPrivate: true, idlePadEvery: [2]time.Duration{20 * time.Millisecond,
		40 * time.Millisecond}}, u.line(""))
	c := f.dialQ(t)
	session, capsules, auth, _, _ := openSessionQ(t, c, u)
	var padBytes, controlBytes atomic.Int64
	go func() {
		for {
			typ, value, err := capsules.Next()
			if err != nil {
				return
			}
			size := int64(len(rome.AppendCapsule(nil, typ, value)))
			if typ == rome.CapsulePadding {
				padBytes.Add(size)
			} else {
				controlBytes.Add(size)
			}
		}
	}()
	if _, err := session.Write(rome.AppendSettings(nil, rome.Settings{rome.SettingPadding: 2})); err != nil {
		t.Fatal(err)
	}
	// Before any flow the real bytes (settings and ticket) leave no budget for idle padding: only the first write's
	// ROME_PADDING, at most 259 bytes on the wire (a 2-byte type, a 2-byte length and romeFirstPadMax).
	firstPadMax := int64(len(appendPaddingCapsule(nil, romeFirstPadMax)))
	time.Sleep(300 * time.Millisecond)
	if n := padBytes.Load(); n > firstPadMax {
		t.Fatalf("%d padding bytes before any flow", n)
	}
	flow, rsp := c.request(t, flowRequest(echoTCP(t), auth))
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	const size = 200 << 10
	go func() {
		_, _ = flow.Write(bytes.Repeat([]byte{'r'}, size))
		_ = flow.Close()
	}()
	if got, err := io.ReadAll(flow); err != nil || len(got) != size {
		t.Fatalf("echo: %d bytes, %v", len(got), err)
	}
	before := padBytes.Load()
	time.Sleep(500 * time.Millisecond) // idle
	after := padBytes.Load()
	if after <= before {
		t.Fatal("no padding in the idle gap")
	}
	realBytes := size + controlBytes.Load()
	if limit := int64(romeIdlePadBudget*float64(realBytes)) + firstPadMax; after > limit {
		t.Fatalf("%d padding bytes for %d real bytes, more than the budget %d", after, realBytes, limit)
	}
}

// delayedEchoTCP echoes each chunk after delay and closes after the client's FIN once everything went back.
func delayedEchoTCP(t *testing.T, delay time.Duration) string {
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
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						chunk := append([]byte(nil), buf[:n]...)
						time.Sleep(delay)
						if _, werr := c.Write(chunk); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func readFull(t *testing.T, r io.Reader, n int) string {
	t.Helper()
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("reading %d bytes: %v", n, err)
	}
	return string(buf)
}

func ticketValue(t *testing.T, c *romeQClient, ticket rome.TicketCapsule) string {
	t.Helper()
	state := c.conn.ConnectionState().TLS
	a, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], false, state.ExportKeyingMaterial, strings.ToLower(state.ServerName))
	if err != nil {
		t.Fatal(err)
	}
	return a.String()
}

// TestRomeResume loses a connection with a TCP flow and a UDP flow open, then resumes the session on a new
// connection: the destination's bytes that arrived meanwhile are resent, nothing is delivered twice, and the UDP
// flow keeps its socket.
func TestRomeResume(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second}, u.line(""))
	tcpEcho, udpEcho := delayedEchoTCP(t, 300*time.Millisecond), echoUDP(t)

	c1 := f.dialQ(t)
	session1, capsules1, auth1, ticket, settings := openSessionQ(t, c1, u)
	if settings.Get(rome.SettingResumeGraceMS, 0) != 5000 || settings.Get(rome.SettingResumeBuffer, 0) == 0 {
		t.Fatalf("settings %v", settings)
	}
	req := flowRequest(tcpEcho, auth1)
	req.Header.Set(rome.HeaderFlow, "5")
	flow1, rsp := c1.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	if _, err := session1.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 9, Flags: rome.UDPResumable, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	if typ, value := readCapsule(t, capsules1); typ != rome.CapsuleUDPStatus {
		t.Fatalf("udp status %#x %x", typ, value)
	}
	if _, err := flow1.Write([]byte("part1")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the relay forwards part1; its echo comes back after the connection is gone
	_ = c1.conn.CloseWithError(0x1, "lost")

	time.Sleep(100 * time.Millisecond)
	c2 := f.dialQ(t)
	auth2 := ticketValue(t, c2, ticket)
	session2, rsp := c2.request(t, sessionRequest(auth2))
	if rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "?1" {
		t.Fatalf("resume: %d resumed=%q", rsp.StatusCode, rsp.Header.Get(rome.HeaderResumed))
	}
	capsules2 := rome.NewCapsuleReader(session2)
	if typ, _ := readCapsule(t, capsules2); typ != rome.CapsuleSettings {
		t.Fatal("no settings after resume")
	}
	if typ, _ := readCapsule(t, capsules2); typ != rome.CapsuleTicket {
		t.Fatal("no ticket after resume")
	}
	// The flow resumes from downlink offset 0: the client got nothing back before the loss.
	req = flowRequest(tcpEcho, auth2)
	req.Header.Set(rome.HeaderFlow, "5; o=0")
	flow2, rsp := c2.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow resume %d %q", rsp.StatusCode, rsp.Header.Get("Proxy-Status"))
	}
	if fh, err := rome.ParseFlowHeader(rsp.Header.Get(rome.HeaderFlow)); err != nil || !fh.Resume || fh.Offset != 5 {
		t.Fatalf("server's uplink offset %q", rsp.Header.Get(rome.HeaderFlow))
	}
	if got := readFull(t, flow2, 5); got != "part1" {
		t.Fatalf("resent %q", got)
	}
	if _, err := flow2.Write([]byte("part2")); err != nil {
		t.Fatal(err)
	}
	if got := readFull(t, flow2, 5); got != "part2" {
		t.Fatalf("after resume %q", got)
	}
	// The UDP flow resumes on its kept socket.
	if _, err := session2.Write(rome.AppendUDPOpen(nil, rome.UDPOpen{FlowID: 9, Flags: rome.UDPResume, Authority: udpEcho})); err != nil {
		t.Fatal(err)
	}
	typ, value := readCapsule(t, capsules2)
	if status, err := rome.ParseUDPStatus(value); typ != rome.CapsuleUDPStatus || err != nil || status.Status != 200 {
		t.Fatalf("udp resume %#x %+v %v", typ, status, err)
	}
	if err := session2.SendDatagram(rome.AppendDatagramPayload(nil, 9, []byte("again"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dg, err := session2.ReceiveDatagram(ctx)
	if id, payload, perr := rome.ParseDatagramPayload(dg); err != nil || perr != nil || id != 9 || string(payload) != "echo:again" {
		t.Fatalf("udp after resume %d %q %v", id, payload, err)
	}
}

// TestRomeResumeGraceExpires checks that a session not resumed within the grace ends: the ticket then starts a new
// session and the old flow is gone.
func TestRomeResumeGraceExpires(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 300 * time.Millisecond}, u.line(""))
	echo := echoTCP(t)
	c1 := f.dialQ(t)
	_, _, auth1, ticket, _ := openSessionQ(t, c1, u)
	req := flowRequest(echo, auth1)
	req.Header.Set(rome.HeaderFlow, "5")
	if _, rsp := c1.request(t, req); rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	_ = c1.conn.CloseWithError(0x1, "lost")
	time.Sleep(time.Second)
	c2 := f.dialQ(t)
	auth2 := ticketValue(t, c2, ticket)
	_, rsp := c2.request(t, sessionRequest(auth2))
	if rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "" {
		t.Fatalf("after the grace: %d resumed=%q", rsp.StatusCode, rsp.Header.Get(rome.HeaderResumed))
	}
	req = flowRequest(echo, auth2)
	req.Header.Set(rome.HeaderFlow, "5; o=0")
	if _, rsp := c2.request(t, req); rsp.StatusCode != http.StatusGone {
		t.Fatalf("old flow: %d", rsp.StatusCode)
	}
}

type fixedRTT time.Duration

func (r fixedRTT) SmoothedRTT() time.Duration { return time.Duration(r) }
func (r fixedRTT) MinRTT() time.Duration      { return time.Duration(r) }
func (r fixedRTT) LatestRTT() time.Duration   { return time.Duration(r) }

// TestRomeTurboController checks §9.2: loss compensation up to 20 %, halving after three bad periods, and the end
// after 10 s of severe loss.
func TestRomeTurboController(t *testing.T) {
	type event struct {
		rate float64
		end  bool
	}
	var events []event
	turbo := newRomeTurbo(1<<20, func(rate float64, end bool) { events = append(events, event{rate, end}) })
	now := time.Unix(1_800_000_000, 0)
	turbo.Start(congestion.State{Now: now, RTT: fixedRTT(50 * time.Millisecond), MaxDatagramSize: 1200})
	period := func(ack float64) {
		now = now.Add(time.Second)
		acked := int(ack * 100_000)
		turbo.OnRTTUpdated() // the ACK frame's RTT sample, as the connection reports it
		turbo.OnAckEvent(congestion.AckEvent{Time: now, Acked: []congestion.AckedPacket{{Bytes: acked}},
			Lost: []congestion.LostPacket{{Bytes: 100_000 - acked}}})
	}
	period(0.9)
	if got, want := turbo.PacingRate(), float64(1<<20)/0.9; got < want*0.999 || got > want*1.001 {
		t.Fatalf("pacing at 10 %% loss %.0f, want %.0f", got, want)
	}
	period(0.7)
	if got := turbo.PacingRate(); got != float64(1<<20)/turboMinAck {
		t.Fatalf("compensation not capped at 20 %%: %.0f", got)
	}
	if w := turbo.Window(); w < turboMinWindowPackets*1200 {
		t.Fatalf("window %d below 32 packets", w)
	}
	period(0.4)
	period(0.4)
	if len(events) != 0 {
		t.Fatalf("halved too early: %v", events)
	}
	period(0.4)
	if len(events) != 1 || events[0].end || events[0].rate != 1<<19 {
		t.Fatalf("no halving after three bad periods: %v", events)
	}
	for range 12 {
		period(0.1)
	}
	if last := events[len(events)-1]; !last.end {
		t.Fatalf("turbo did not end after 10 s of severe loss: %v", events)
	}
	for _, e := range events {
		if !e.end && e.rate < turboFloor {
			t.Fatalf("rate halved below the floor: %v", events)
		}
	}
}

// TestRomeEarlyData logs in with a ticket in QUIC 0-RTT data: a flow request with optimistic bytes is served, and
// the same ticket replayed in another 0-RTT flight is refused.
func TestRomeEarlyData(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, EarlyData: true}, u.line(""))
	echo := echoTCP(t)
	config := f.cert.client(http3.NextProtoH3)
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	quicConfig := &quic.Config{EnableDatagrams: true}

	conn1, err := quic.DialAddr(t.Context(), f.udp.String(), config, quicConfig)
	if err != nil {
		t.Fatal(err)
	}
	c1 := &romeQClient{conn: conn1, client: (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn1)}
	<-c1.client.ReceivedSettings()
	_, _, _, ticket, settings := openSessionQ(t, c1, u)
	if settings.Get(rome.SettingEarlyData, 0) != 1 {
		t.Fatal("the server does not offer 0-RTT")
	}
	time.Sleep(100 * time.Millisecond) // the TLS session ticket arrives after the handshake
	_ = conn1.CloseWithError(0, "")

	early := func() (int, bool) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddrEarly(ctx, f.udp.String(), config, quicConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		a, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], true, nil, "relay.test")
		if err != nil {
			t.Fatal(err)
		}
		client := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
		str, err := client.OpenRequestStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		req := flowRequest(echo, a.String())
		req.Header.Set("User-Agent", "")
		if err := str.SendRequestHeader(req); err != nil {
			t.Fatal(err)
		}
		if _, err := str.Write([]byte("early bytes")); err != nil {
			t.Fatal(err)
		}
		rsp, err := str.ReadResponse()
		if err != nil {
			t.Fatal(err)
		}
		if rsp.StatusCode == http.StatusOK {
			if got := readFull(t, str, len("early bytes")); got != "early bytes" {
				t.Fatalf("echo %q", got)
			}
		}
		<-conn.HandshakeComplete()
		return rsp.StatusCode, conn.ConnectionState().Used0RTT
	}
	status, used := early()
	if !used {
		t.Skip("the client did not use 0-RTT (no session ticket allowing early data)")
	}
	if status != http.StatusOK {
		t.Fatalf("0-RTT ticket login: %d", status)
	}
	if status, _ := early(); status == http.StatusOK {
		t.Fatal("a replayed 0-RTT ticket was accepted")
	}
}
