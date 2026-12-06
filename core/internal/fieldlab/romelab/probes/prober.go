//go:build fieldlab && advlab && linux

// Package probes is package D of the Rome-against-Hysteria 2 measurement (docs/roadmap/handoff/rome-fieldlab.md §4.D):
// what an active prober and a passive observer get from the Rome relay and from Hysteria 2's server, both running in
// the lab's server namespace. Lab-only; the servers probed are the lab's own.
//
// The prober is a role of the test binary, re-executed in the bridge's client namespace (as speed's driver is): it
// reads a Spec from the environment and prints one JSON object.
package probes

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"

	"github.com/yujielab/cuven-vpn/core/internal/advlab/probe"
	"github.com/yujielab/cuven-vpn/core/rome"
)

// RoleEnv names the role; SpecEnv carries its Spec.
const (
	RoleEnv = "ROMELAB_PROBES_ROLE"
	SpecEnv = "ROMELAB_PROBES_SPEC"
)

// Spec is one prober job.
type Spec struct {
	// Kind: "rome", "hy2", "suite", "params", "early", "send".
	Kind       string
	UDP, TCP   string
	ServerName string
	Link       string // Rome: the provisioning link
	Password   string // Hysteria 2: the auth value
	Sink       string // a TCP listener in the server namespace that counts what reaches it
	Timing     int    // Rome: repetitions of the timing comparison (0: none)
	// send: datagrams to send from BindIP:BindPort to UDP, with the gaps (µs) before each.
	Packets  [][]byte
	GapsUS   []int64
	BindIP   string
	BindPort int
}

// RunRole runs the prober role, if any, and exits.
func RunRole() {
	role := os.Getenv(RoleEnv)
	if role == "" {
		return
	}
	var err error
	switch role {
	case "sink":
		err = serveSink(os.Getenv(SpecEnv))
	case "prober":
		var s Spec
		if err = json.Unmarshal([]byte(os.Getenv(SpecEnv)), &s); err == nil {
			var out any
			if out, err = run(s); err == nil {
				err = json.NewEncoder(os.Stdout).Encode(out)
			}
		}
	default:
		err = fmt.Errorf("unknown role %q", role)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "probes:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func run(s Spec) (any, error) {
	switch s.Kind {
	case "rome":
		return probeRome(s)
	case "hy2":
		return probeHy2(s)
	case "suite":
		t := probe.Target{TCP: s.TCP, UDP: s.UDP, ServerName: s.ServerName}
		return probe.Run(context.Background(), t, probe.Suite()), nil
	case "params":
		return probeParams(s), nil
	case "early":
		return romeEarly(s)
	case "send":
		return sendDatagrams(s)
	}
	return nil, fmt.Errorf("unknown kind %q", s.Kind)
}

// serveSink listens on addr|file: every accepted connection is written to file as "accept <remote> <bytes read in
// 500 ms>", and what was read is echoed.
func serveSink(spec string) error {
	addr, file, _ := strings.Cut(spec, "|")
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	fmt.Println("ready")
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			buf := make([]byte, 256)
			n, _ := c.Read(buf)
			mu.Lock()
			f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if err == nil {
				fmt.Fprintf(f, "accept %s %d %q\n", c.RemoteAddr(), n, buf[:n])
				f.Close()
			}
			mu.Unlock()
			_, _ = c.Write(buf[:n])
			_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
			_, _ = io.Copy(io.Discard, c)
		}()
	}
}

// signature is the deterministic part of a response: status, header names (values too, except for the ones that vary
// per response) and the body's length and digest.
func signature(status int, h http.Header, body []byte) string {
	var fields []string
	for k, v := range h {
		name := strings.ToLower(k)
		switch name {
		case "date", "etag", "last-modified":
			fields = append(fields, name)
		case "rome-pad", "hysteria-padding":
			fields = append(fields, name+": <random>")
		default:
			fields = append(fields, name+": "+strings.Join(v, ","))
		}
	}
	sort.Strings(fields)
	d := sha256.Sum256(body)
	return fmt.Sprintf("%d [%s] body %d bytes %s", status, strings.Join(fields, "; "), len(body), hex.EncodeToString(d[:4]))
}

type qClient struct {
	conn  *quic.Conn
	cc    *http3.ClientConn
	tr    *quic.Transport
	local *net.UDPAddr
}

func (c *qClient) close() {
	_ = c.conn.CloseWithError(0, "")
	_ = c.tr.Close()
}

func tlsConfig(s Spec, alpn string, curves []tls.CurveID) *tls.Config {
	return &tls.Config{ServerName: s.ServerName, NextProtos: []string{alpn}, InsecureSkipVerify: true,
		MinVersion: tls.VersionTLS13, CurvePreferences: curves}
}

func dialQ(s Spec, cfg *tls.Config, early bool) (*qClient, error) {
	pc, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	tr := &quic.Transport{Conn: pc}
	remote, err := net.ResolveUDPAddr("udp4", s.UDP)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	qcfg := &quic.Config{EnableDatagrams: true, MaxIdleTimeout: 30 * time.Second}
	var conn *quic.Conn
	if early {
		conn, err = tr.DialEarly(ctx, remote, cfg, qcfg)
	} else {
		conn, err = tr.Dial(ctx, remote, cfg, qcfg)
	}
	if err != nil {
		tr.Close()
		return nil, err
	}
	c := &qClient{conn: conn, tr: tr, local: pc.LocalAddr().(*net.UDPAddr)}
	c.cc = (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	if !early {
		select {
		case <-c.cc.ReceivedSettings():
		case <-time.After(5 * time.Second):
			c.close()
			return nil, errors.New("no SETTINGS")
		}
	}
	return c, nil
}

// answer is one response and how long its header took.
type answer struct {
	Sig    string
	Status int
	Took   time.Duration
	str    *http3.RequestStream
}

// do sends req on a new stream. A request other than CONNECT is ended after its header; a 2xx answer to a CONNECT
// leaves the stream open and its body unread.
func (c *qClient) do(req *http.Request, data []byte) (answer, error) {
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("User-Agent", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	str, err := c.cc.OpenRequestStream(ctx)
	if err != nil {
		return answer{}, err
	}
	start := time.Now()
	if err := str.SendRequestHeader(req); err != nil {
		return answer{}, err
	}
	if len(data) > 0 {
		if _, err := str.Write(data); err != nil {
			return answer{}, err
		}
	}
	if req.Method != http.MethodConnect {
		_ = str.Close()
	}
	type result struct {
		rsp *http.Response
		err error
	}
	got := make(chan result, 1)
	go func() {
		rsp, err := str.ReadResponse()
		got <- result{rsp, err}
	}()
	var rsp *http.Response
	select {
	case r := <-got:
		if r.err != nil {
			return answer{}, r.err
		}
		rsp = r.rsp
	case <-time.After(5 * time.Second):
		str.CancelRead(0)
		return answer{}, errors.New("no response in 5 s")
	}
	a := answer{Status: rsp.StatusCode, Took: time.Since(start), str: str}
	var body []byte
	if !(req.Method == http.MethodConnect && rsp.StatusCode/100 == 2) {
		done := make(chan struct{})
		go func() { body, _ = io.ReadAll(io.LimitReader(rsp.Body, 1<<16)); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			str.CancelRead(0)
			<-done
			body = append(body, "<stream left open>"...)
		}
	}
	a.Sig = signature(rsp.StatusCode, rsp.Header, body)
	return a, nil
}

func (s Spec) authority() string {
	_, port, _ := net.SplitHostPort(s.UDP)
	return net.JoinHostPort(s.ServerName, port)
}

func (s Spec) sessionRequest(auth string) *http.Request {
	h := http.Header{}
	if auth != "" {
		h.Set("Authorization", auth)
	}
	return &http.Request{Method: http.MethodConnect, Proto: "rome",
		URL: &url.URL{Scheme: "https", Host: s.authority(), Path: "/"}, Header: h}
}

func flowRequest(target, auth string) *http.Request {
	h := http.Header{}
	if auth != "" {
		h.Set("Authorization", auth)
	}
	return &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: h}
}

func (s Spec) plain(method, path string) *http.Request {
	return &http.Request{Method: method, URL: &url.URL{Scheme: "https", Host: s.authority(), Path: path}, Header: http.Header{}}
}

func keyValue(state tls.ConnectionState, key ed25519.PrivateKey, id rome.KeyID) string {
	a, err := rome.KeyAuthorization(key, id, state.ExportKeyingMaterial, strings.ToLower(state.ServerName))
	if err != nil {
		return "error: " + err.Error()
	}
	return a.String()
}

var hybrid = []tls.CurveID{tls.X25519MLKEM768}

// romeCase is one request on a fresh connection.
type romeCase struct {
	name   string
	curves []tls.CurveID
	// build returns the request (and optimistic data) for the connection's TLS state.
	build func(state tls.ConnectionState) (*http.Request, []byte)
}

func probeRome(s Spec) (any, error) {
	link, err := rome.ParseLink(strings.TrimSpace(s.Link))
	if err != nil {
		return nil, err
	}
	key, id := link.PrivateKey(), link.KeyID
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	var otherID rome.KeyID
	_, _ = rand.Read(otherID[:])
	valid := func(st tls.ConnectionState) string { return keyValue(st, key, id) }
	unknown := func(st tls.ConnectionState) string { return keyValue(st, otherKey, otherID) }
	wrongSig := func(st tls.ConnectionState) string { return keyValue(st, otherKey, id) } // a real key ID, another key
	session := func(auth func(tls.ConnectionState) string) func(tls.ConnectionState) (*http.Request, []byte) {
		return func(st tls.ConnectionState) (*http.Request, []byte) { return s.sessionRequest(auth(st)), nil }
	}
	fixed := func(v string) func(tls.ConnectionState) string {
		return func(tls.ConnectionState) string { return v }
	}
	flow := func(auth func(tls.ConnectionState) string) func(tls.ConnectionState) (*http.Request, []byte) {
		return func(st tls.ConnectionState) (*http.Request, []byte) {
			return flowRequest(s.Sink, auth(st)), []byte("probe-flow")
		}
	}
	plain := func(method, path string) func(tls.ConnectionState) (*http.Request, []byte) {
		return func(tls.ConnectionState) (*http.Request, []byte) { return s.plain(method, path), nil }
	}
	cases := []romeCase{
		{"ordinary GET /", hybrid, plain("GET", "/")},
		{"ordinary GET /cuven-probe-missing", hybrid, plain("GET", "/cuven-probe-missing")},
		{"ordinary POST /", hybrid, plain("POST", "/")},
		{"session, no authorization (the website's answer)", hybrid, session(fixed(""))},
		{"session, unknown key", hybrid, session(unknown)},
		{"session, known key ID, signature by another key", hybrid, session(wrongSig)},
		{"session, garbage (Bearer AAAA)", hybrid, session(fixed("Bearer AAAA"))},
		{"session, not base64 (Bearer !!!!)", hybrid, session(fixed("Bearer !!!!"))},
		{"session, valid value cut by 10 characters", hybrid, session(func(st tls.ConnectionState) string { v := valid(st); return v[:len(v)-10] })},
		{"session, unknown type 9", hybrid, session(fixed("Bearer CQAAAAAAAAAAAAAAAAAAAAAA"))},
		{"session, Basic scheme", hybrid, session(fixed("Basic dXNlcjpwYXNz"))},
		{"session, valid key, connection with X25519 only", []tls.CurveID{tls.X25519}, session(valid)},
		{"session, valid key, connection with P-256 only", []tls.CurveID{tls.CurveP256}, session(valid)},
		{"session, no authorization, connection with X25519 only", []tls.CurveID{tls.X25519}, session(fixed(""))},
		{"flow to the sink, no authorization (the website's answer)", hybrid, flow(fixed(""))},
		{"flow to the sink, unknown key", hybrid, flow(unknown)},
		{"flow to the sink, garbage", hybrid, flow(fixed("Bearer AAAA"))},
		{"control: session, valid key", hybrid, session(valid)},
	}
	out := map[string]any{}
	q := map[string]string{}
	for _, c := range cases {
		q[c.name] = oneQ(s, c)
	}
	out["carrier Q (HTTP/3)"] = q
	out["carrier T (HTTP/2 over TCP)"] = romeT(s, valid, unknown)
	out["replay"] = romeReplay(s, valid)
	if s.Timing > 0 {
		out["timing"] = romeTiming(s, unknown)
	}
	return out, nil
}

func oneQ(s Spec, c romeCase) string {
	conn, err := dialQ(s, tlsConfig(s, "h3", c.curves), false)
	if err != nil {
		return "dial: " + err.Error()
	}
	defer conn.close()
	req, data := c.build(conn.conn.ConnectionState().TLS)
	a, err := conn.do(req, data)
	if err != nil {
		return "error: " + err.Error()
	}
	return a.Sig
}

// romeT sends the carrier T shapes: a plain CONNECT with rome-session: ?1 over HTTP/2.
func romeT(s Spec, valid, unknown func(tls.ConnectionState) string) map[string]string {
	out := map[string]string{}
	do := func(name string, curves []tls.CurveID, auth func(tls.ConnectionState) string, session bool, method, path string) {
		raw, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", s.TCP, tlsConfig(s, "h2", curves))
		if err != nil {
			out[name] = "dial: " + err.Error()
			return
		}
		defer raw.Close()
		cc, err := (&http2.Transport{}).NewClientConn(raw)
		if err != nil {
			out[name] = "h2: " + err.Error()
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var req *http.Request
		if method == http.MethodConnect {
			target := s.authority()
			if !session {
				target = s.Sink
			}
			req = &http.Request{Method: http.MethodConnect, Host: target, URL: &url.URL{Host: target}, Header: http.Header{}}
			if session {
				req.Header.Set("Rome-Session", "?1")
			}
			if v := auth(raw.ConnectionState()); v != "" {
				req.Header.Set("Authorization", v)
			}
		} else {
			req = s.plain(method, path)
		}
		req.Header.Set("User-Agent", "")
		rsp, err := cc.RoundTrip(req.WithContext(ctx))
		if err != nil {
			out[name] = "error: " + err.Error()
			return
		}
		var body []byte
		if !(method == http.MethodConnect && rsp.StatusCode/100 == 2) {
			body, _ = io.ReadAll(io.LimitReader(rsp.Body, 1<<16))
		}
		rsp.Body.Close()
		out[name] = signature(rsp.StatusCode, rsp.Header, body)
	}
	none := func(tls.ConnectionState) string { return "" }
	do("ordinary GET /", hybrid, none, false, "GET", "/")
	do("ordinary GET /cuven-probe-missing", hybrid, none, false, "GET", "/cuven-probe-missing")
	do("session, no authorization (the website's answer)", hybrid, none, true, "CONNECT", "")
	do("session, unknown key", hybrid, unknown, true, "CONNECT", "")
	do("session, garbage (Bearer AAAA)", hybrid, func(tls.ConnectionState) string { return "Bearer AAAA" }, true, "CONNECT", "")
	do("session, valid key, connection with X25519 only", []tls.CurveID{tls.X25519}, valid, true, "CONNECT", "")
	do("flow to the sink, no authorization (the website's answer)", hybrid, none, false, "CONNECT", "")
	do("flow to the sink, unknown key", hybrid, unknown, false, "CONNECT", "")
	do("control: session, valid key", hybrid, valid, true, "CONNECT", "")
	return out
}

// romeReplay opens a session on connection A, then sends A's authorization value on connection B: as a session
// request and as a flow request to the sink. Last, A's value on A opens a flow to the sink (the control).
func romeReplay(s Spec, valid func(tls.ConnectionState) string) map[string]string {
	out := map[string]string{}
	a, err := dialQ(s, tlsConfig(s, "h3", hybrid), false)
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	defer a.close()
	value := valid(a.conn.ConnectionState().TLS)
	first, err := a.do(s.sessionRequest(value), nil)
	out["connection A: session with its own value"] = orErr(first.Sig, err)
	for _, kind := range []string{"session", "flow to the sink"} {
		b, err := dialQ(s, tlsConfig(s, "h3", hybrid), false)
		if err != nil {
			out["connection B: "+kind] = "dial: " + err.Error()
			continue
		}
		req, data := s.sessionRequest(value), []byte(nil)
		bare := s.sessionRequest("")
		if kind != "session" {
			req, data = flowRequest(s.Sink, value), []byte("replayed-flow")
			bare = flowRequest(s.Sink, "")
		}
		got, err := b.do(req, data)
		out["connection B: "+kind+" with A's value"] = orErr(got.Sig, err)
		b.close()
		b2, err := dialQ(s, tlsConfig(s, "h3", hybrid), false)
		if err == nil {
			w, err := b2.do(bare, nil)
			out["connection B': "+kind+" with no value (the website's answer)"] = orErr(w.Sig, err)
			b2.close()
		}
	}
	// Carrier T with the value taken from the QUIC connection.
	t := romeT(s, func(tls.ConnectionState) string { return value }, func(tls.ConnectionState) string { return value })
	out["TCP connection: session with A's value"] = t["control: session, valid key"]
	out["TCP connection: session with no value (the website's answer)"] = t["session, no authorization (the website's answer)"]
	control, err := a.do(flowRequest(s.Sink, value), []byte("control-flow"))
	out["connection A: flow to the sink with its own value (control)"] = orErr(control.Sig, err)
	if err == nil && control.Status == 200 {
		buf := make([]byte, len("control-flow"))
		_ = control.str.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := io.ReadFull(control.str, buf)
		out["connection A: echo from the sink"] = fmt.Sprintf("%q", buf[:n])
	}
	return out
}

func orErr(s string, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return s
}

// romeTiming compares how long the relay takes to answer a session request without a value, with an unknown key and
// with garbage, each on a fresh connection, alternating.
func romeTiming(s Spec, unknown func(tls.ConnectionState) string) map[string][]float64 {
	out := map[string][]float64{}
	kinds := []struct {
		name string
		auth func(tls.ConnectionState) string
	}{
		{"no authorization", func(tls.ConnectionState) string { return "" }},
		{"unknown key", unknown},
		{"garbage", func(tls.ConnectionState) string { return "Bearer AAAA" }},
	}
	for range s.Timing {
		for _, k := range kinds {
			c, err := dialQ(s, tlsConfig(s, "h3", hybrid), false)
			if err != nil {
				continue
			}
			if a, err := c.do(s.sessionRequest(k.auth(c.conn.ConnectionState().TLS)), nil); err == nil {
				out[k.name] = append(out[k.name], float64(a.Took.Microseconds())/1000)
			}
			c.close()
		}
	}
	return out
}

// romeEarly builds a 0-RTT first flight by hand: a session with the key on connection 1 yields a Rome ticket and a
// TLS session; connection 2 sends, as 0-RTT data, a flow request to the sink with a type 2 early authorization and
// optimistic data. It reports connection 2's local port, so the bridge's capture of the flight can be replayed.
func romeEarly(s Spec) (any, error) {
	link, err := rome.ParseLink(strings.TrimSpace(s.Link))
	if err != nil {
		return nil, err
	}
	cfg := tlsConfig(s, "h3", hybrid)
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	c1, err := dialQ(s, cfg, false)
	if err != nil {
		return nil, err
	}
	a, err := c1.do(s.sessionRequest(keyValue(c1.conn.ConnectionState().TLS, link.PrivateKey(), link.KeyID)), nil)
	if err != nil || a.Status != 200 {
		return nil, fmt.Errorf("session: %v %s", err, a.Sig)
	}
	capsules := rome.NewCapsuleReader(a.str)
	var ticket rome.TicketCapsule
	var early uint64
	for found := false; !found; {
		typ, value, err := capsules.Next()
		if err != nil {
			return nil, err
		}
		switch typ {
		case rome.CapsuleSettings:
			settings, err := rome.ParseSettings(value)
			if err != nil {
				return nil, err
			}
			early = settings.Get(rome.SettingEarlyData, 0)
		case rome.CapsuleTicket:
			if ticket, err = rome.ParseTicket(value); err != nil {
				return nil, err
			}
			found = true
		}
	}
	time.Sleep(300 * time.Millisecond) // the TLS session ticket arrives after the handshake
	c1.close()
	time.Sleep(300 * time.Millisecond)
	out := map[string]any{"server offers EARLY_DATA": early}
	c2, err := dialQ(s, cfg, true)
	if err != nil {
		return nil, err
	}
	defer c2.close()
	auth, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], true, nil, strings.ToLower(s.ServerName))
	if err != nil {
		return nil, err
	}
	got, err := c2.do(flowRequest(s.Sink, auth.String()), []byte("early-flight"))
	out["0-RTT flow to the sink"] = orErr(got.Sig, err)
	if err == nil && got.Status == 200 {
		buf := make([]byte, len("early-flight"))
		_ = got.str.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := io.ReadFull(got.str, buf)
		out["echo from the sink"] = fmt.Sprintf("%q", buf[:n])
	}
	select {
	case <-c2.conn.HandshakeComplete():
	case <-time.After(3 * time.Second):
	}
	out["used 0-RTT"] = c2.conn.ConnectionState().Used0RTT
	out["local port"] = c2.local.Port
	// The same ticket once more on a fresh 1-RTT connection (not early): single use.
	c3, err := dialQ(s, tlsConfig(s, "h3", hybrid), false)
	if err == nil {
		st := c3.conn.ConnectionState().TLS
		again, err := rome.TicketAuthorization(ticket.Ticket, ticket.Secret[:], false, st.ExportKeyingMaterial, strings.ToLower(s.ServerName))
		if err == nil {
			r, err := c3.do(s.sessionRequest(again.String()), nil)
			out["the used ticket again, 1-RTT session request"] = orErr(r.Sig, err)
		}
		bare, err := c3.do(s.sessionRequest(""), nil)
		out["session with no value (the website's answer)"] = orErr(bare.Sig, err)
		c3.close()
	}
	return out, nil
}

// sendDatagrams sends recorded datagrams from BindIP:BindPort and describes what comes back within 2 s.
func sendDatagrams(s Spec) (any, error) {
	local := &net.UDPAddr{Port: s.BindPort}
	if s.BindIP != "" {
		local.IP = net.ParseIP(s.BindIP)
	}
	remote, err := net.ResolveUDPAddr("udp4", s.UDP)
	if err != nil {
		return nil, err
	}
	c, err := net.DialUDP("udp4", local, remote)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	for i, p := range s.Packets {
		if i < len(s.GapsUS) && s.GapsUS[i] > 0 {
			time.Sleep(time.Duration(s.GapsUS[i]) * time.Microsecond)
		}
		if _, err := c.Write(p); err != nil {
			return nil, err
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2048)
	var kinds []string
	total := 0
	for {
		n, err := c.Read(buf)
		if err != nil {
			break
		}
		total += n
		kinds = append(kinds, fmt.Sprintf("%s/%d", datagramKind(buf[:n]), n))
	}
	return map[string]any{"from": c.LocalAddr().String(), "sent": len(s.Packets), "answers": len(kinds),
		"answer bytes": total, "kinds": strings.Join(kinds, " ")}, nil
}

// datagramKind names a QUIC datagram by its first packet's header form.
func datagramKind(b []byte) string {
	switch {
	case len(b) == 0:
		return "empty"
	case b[0]&0x80 == 0:
		return "short"
	case len(b) >= 5 && bytes.Equal(b[1:5], []byte{0, 0, 0, 0}):
		return "version-negotiation"
	}
	return [...]string{"initial", "0rtt", "handshake", "retry"}[b[0]>>4&3]
}

// probeHy2 sends Hysteria 2's own request shapes and ordinary requests over HTTP/3.
func probeHy2(s Spec) (any, error) {
	auth := func(host, value string, withHeaders bool) *http.Request {
		h := http.Header{}
		if withHeaders {
			h.Set("Hysteria-Auth", value)
			h.Set("Hysteria-CC-RX", "0")
			h.Set("Hysteria-Padding", "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789")
		}
		return &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: host, Path: "/auth"}, Header: h}
	}
	cases := []struct {
		name string
		req  *http.Request
	}{
		{"ordinary GET /", s.plain("GET", "/")},
		{"ordinary GET /cuven-probe-missing", s.plain("GET", "/cuven-probe-missing")},
		{"ordinary POST /", s.plain("POST", "/")},
		{"ordinary POST /auth, the site's authority, no Hysteria fields", auth(s.authority(), "", false)},
		{"POST /auth to authority hysteria, no Hysteria fields", auth("hysteria", "", false)},
		{"POST /auth to authority hysteria, wrong password", auth("hysteria", "wrong-"+s.Password, true)},
		{"POST /auth to authority hysteria, empty password", auth("hysteria", "", true)},
		{"POST /auth, the site's authority, right password", auth(s.authority(), s.Password, true)},
		{"control: POST /auth to authority hysteria, right password", auth("hysteria", s.Password, true)},
	}
	out := map[string]any{}
	h3 := map[string]string{}
	for _, c := range cases {
		conn, err := dialQ(s, tlsConfig(s, "h3", nil), false)
		if err != nil {
			h3[c.name] = "dial: " + err.Error()
			continue
		}
		a, err := conn.do(c.req, nil)
		h3[c.name] = orErr(a.Sig, err)
		conn.close()
	}
	out["HTTP/3"] = h3
	// Replay: the same Hysteria-Auth value on two connections, the first still open; then an ordinary request on an
	// authenticated connection.
	replay := map[string]string{}
	a, err := dialQ(s, tlsConfig(s, "h3", nil), false)
	if err == nil {
		defer a.close()
		r, err := a.do(auth("hysteria", s.Password, true), nil)
		replay["connection A: POST /auth, right password"] = orErr(r.Sig, err)
		b, err := dialQ(s, tlsConfig(s, "h3", nil), false)
		if err == nil {
			r, err := b.do(auth("hysteria", s.Password, true), nil)
			replay["connection B: the same Hysteria-Auth value"] = orErr(r.Sig, err)
			b.close()
		}
		// X25519 only: the value is accepted whatever the key exchange.
		c, err := dialQ(s, tlsConfig(s, "h3", []tls.CurveID{tls.X25519}), false)
		if err == nil {
			r, err := c.do(auth("hysteria", s.Password, true), nil)
			replay["connection C (X25519 only): the same Hysteria-Auth value"] = orErr(r.Sig, err)
			c.close()
		}
	} else {
		replay["error"] = err.Error()
	}
	out["replay"] = replay
	return out, nil
}

type paramsTracer struct {
	mu     sync.Mutex
	params *qlog.ParametersSet
}

func (p *paramsTracer) AddProducer() qlogwriter.Recorder { return p }
func (p *paramsTracer) Close() error                     { return nil }
func (p *paramsTracer) RecordEvent(event qlogwriter.Event) {
	if e, ok := event.(qlog.ParametersSet); ok && e.Initiator == qlog.InitiatorRemote {
		p.mu.Lock()
		p.params = &e
		p.mu.Unlock()
	}
}

// probeParams records the server's QUIC transport parameters and HTTP/3 SETTINGS, with the field names of
// cuventransport's persona probe (persona_probe_test.go, probeQUICTransport), so the result compares with
// testdata/persona/reference.json.
func probeParams(s Spec) map[string]any {
	r := map[string]any{}
	tracer := &paramsTracer{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, s.UDP, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, ServerName: s.ServerName},
		&quic.Config{EnableDatagrams: true, Tracer: func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return tracer }})
	if err != nil {
		r["error"] = err.Error()
		return r
	}
	defer conn.CloseWithError(0, "")
	state := conn.ConnectionState()
	r["version"] = tls.VersionName(state.TLS.Version)
	r["cipher"] = tls.CipherSuiteName(state.TLS.CipherSuite)
	r["curve"] = state.TLS.CurveID.String()
	r["alpn"] = state.TLS.NegotiatedProtocol
	r["datagrams"] = state.SupportsDatagrams.Remote
	tracer.mu.Lock()
	if p := tracer.params; p != nil {
		r["tp"] = map[string]any{
			"max_idle_timeout":           p.MaxIdleTimeout.String(),
			"max_udp_payload_size":       p.MaxUDPPayloadSize,
			"ack_delay_exponent":         p.AckDelayExponent,
			"max_ack_delay":              p.MaxAckDelay.String(),
			"active_connection_id_limit": p.ActiveConnectionIDLimit,
			"initial_max_data":           p.InitialMaxData,
			"initial_max_stream_data_bl": p.InitialMaxStreamDataBidiLocal,
			"initial_max_stream_data_br": p.InitialMaxStreamDataBidiRemote,
			"initial_max_stream_data_u":  p.InitialMaxStreamDataUni,
			"initial_max_streams_bidi":   p.InitialMaxStreamsBidi,
			"initial_max_streams_uni":    p.InitialMaxStreamsUni,
			"max_datagram_frame_size":    p.MaxDatagramFrameSize,
			"disable_active_migration":   p.DisableActiveMigration,
			"reset_stream_at":            p.EnableResetStreamAt,
			"stateless_reset_token":      p.StatelessResetToken != nil,
			"cid_length":                 p.InitialSourceConnectionID.Len(),
			"preferred_address":          p.PreferredAddress != nil,
		}
	}
	tracer.mu.Unlock()
	stream, err := conn.AcceptUniStream(ctx)
	if err != nil {
		r["h3_error"] = err.Error()
		return r
	}
	reader := quicvarint.NewReader(stream)
	streamType, _ := quicvarint.Read(reader)
	frameType, _ := quicvarint.Read(reader)
	length, _ := quicvarint.Read(reader)
	payload := make([]byte, min(length, 1024))
	_, _ = io.ReadFull(stream, payload)
	settings := []string{}
	for buf := bytes.NewReader(payload); buf.Len() > 0; {
		id, err1 := quicvarint.Read(buf)
		value, err2 := quicvarint.Read(buf)
		if err1 != nil || err2 != nil {
			break
		}
		if id >= 0x21 && (id-0x21)%0x1f == 0 {
			settings = append(settings, "grease")
			continue
		}
		settings = append(settings, fmt.Sprintf("0x%x=%d", id, value))
	}
	slices.Sort(settings)
	r["h3_control"] = fmt.Sprintf("type=%d frame=0x%x", streamType, frameType)
	r["h3_settings"] = settings
	return r
}
