package cuventransport

// D14-P4b's probe (X5): what a prober that completes handshakes sees of a server's stack, field by field, so the
// relay can be compared with a reference server built with the same Go (a Caddy build, learned from, never linked).
// Only deterministic fields are recorded: never dates, ETags, certificates or other per-host values.
//
//	CUVEN_PROBE_ADDR=127.0.0.1:8443 CUVEN_PROBE_OUT=/tmp/x.json go test -run TestPersonaProbe -count=1 ./cuventransport
//
// TestPersonaDiff compares two such files (CUVEN_PROBE_A, CUVEN_PROBE_B) and fails on any differing field.
// TestServerPersona (persona_test.go) probes an in-process relay and compares it with testdata/persona/reference.json.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// probeHello is one TLS ClientHello variant (a JARM-like matrix built from crypto/tls's knobs).
type probeHello struct {
	name       string
	minVersion uint16
	maxVersion uint16
	alpn       []string
	curves     []tls.CurveID
	suites     []uint16 // TLS 1.2 suites
}

var probeHellos = []probeHello{
	{name: "tls13-h2", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"h2", "http/1.1"}},
	{name: "tls13-noalpn", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13},
	{name: "tls13-http11", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"http/1.1"}},
	{name: "tls13-unknown-alpn", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"spdy/3"}},
	{name: "tls13-p256", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"h2"}, curves: []tls.CurveID{tls.CurveP256}},
	{name: "tls13-p384", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"h2"}, curves: []tls.CurveID{tls.CurveP384}},
	{name: "tls13-x25519", minVersion: tls.VersionTLS13, maxVersion: tls.VersionTLS13, alpn: []string{"h2"}, curves: []tls.CurveID{tls.X25519}},
	{name: "tls12-h2", minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12, alpn: []string{"h2", "http/1.1"}},
	{name: "tls12-cbc", minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12, suites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}},
	{name: "tls12-chacha", minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12, suites: []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256}},
	{name: "tls12-p256", minVersion: tls.VersionTLS12, maxVersion: tls.VersionTLS12, curves: []tls.CurveID{tls.CurveP256}},
	{name: "tls11", minVersion: tls.VersionTLS10, maxVersion: tls.VersionTLS11},
}

type probeResult map[string]any

// probeAuthority is the request authority: the probed address, as a client of a bare-IP relay uses it. probeUDP is
// the probed UDP address, whose port Alt-Svc names.
var probeAuthority, probeUDP string

// probeSNI is CUVEN_PROBE_SNI, empty by default: the bare-IP QR sends no server name.
func probeSNI() string { return os.Getenv("CUVEN_PROBE_SNI") }

// normalizePort replaces the probed port in a header value, so two servers on different ports compare equal.
func normalizePort(value string) string {
	for _, addr := range []string{probeAuthority, probeUDP} {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			value = strings.ReplaceAll(value, `":`+port+`"`, `":PORT"`)
		}
	}
	return value
}

type ticketCounter struct {
	mu sync.Mutex
	n  int
}

func (c *ticketCounter) Get(string) (*tls.ClientSessionState, bool) { return nil, false }
func (c *ticketCounter) Put(_ string, cs *tls.ClientSessionState) {
	if cs != nil {
		c.mu.Lock()
		c.n++
		c.mu.Unlock()
	}
}

func probeErr(err error) string {
	if err == nil {
		return ""
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return "alert:" + alert.Error()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, io.EOF) {
		return "eof"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection reset"):
		return "reset"
	case strings.Contains(s, "protocol version"):
		return "alert:protocol version"
	case strings.Contains(s, "handshake failure"):
		return "alert:handshake failure"
	case strings.Contains(s, "no application protocol"):
		return "alert:no application protocol"
	}
	return "error"
}

func probeTLS(addr string, hello probeHello) probeResult {
	r := probeResult{}
	tickets := &ticketCounter{}
	config := &tls.Config{
		InsecureSkipVerify: true, MinVersion: hello.minVersion, MaxVersion: hello.maxVersion,
		NextProtos: hello.alpn, CurvePreferences: hello.curves, CipherSuites: hello.suites,
		ClientSessionCache: tickets, ServerName: probeSNI(),
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, config)
	if err != nil {
		r["error"] = probeErr(err)
		return r
	}
	defer conn.Close()
	state := conn.ConnectionState()
	r["version"] = tls.VersionName(state.Version)
	r["cipher"] = tls.CipherSuiteName(state.CipherSuite)
	r["curve"] = state.CurveID.String()
	r["alpn"] = state.NegotiatedProtocol
	r["chain_length"] = len(state.PeerCertificates)
	// Tickets arrive after the handshake; a request makes the client read them.
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if state.NegotiatedProtocol == "h2" {
		_, _ = conn.Write([]byte(http2.ClientPreface))
		framer := http2.NewFramer(conn, conn)
		_ = framer.WriteSettings()
		_, _ = framer.ReadFrame()
	} else {
		_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+probeAuthority+"\r\n\r\n")
		_, _ = bufio.NewReader(conn).ReadString('\n')
	}
	tickets.mu.Lock()
	r["session_tickets"] = tickets.n
	tickets.mu.Unlock()
	return r
}

// stableHeaders lists a response's header names in order and the values of those that do not vary per host or
// request.
func stableHeaders(fields []hpack.HeaderField) []string {
	var out []string
	for _, f := range fields {
		name := strings.ToLower(f.Name)
		switch name {
		case ":status", "alt-svc", "server", "content-type", "content-length", "accept-ranges", "vary",
			"allow", "cache-control", "x-content-type-options", "connection":
			out = append(out, name+": "+normalizePort(f.Value))
		default:
			out = append(out, name)
		}
	}
	return out
}

func probeH2(addr, path, method string) probeResult {
	r := probeResult{}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"h2"}, ServerName: probeSNI(), MinVersion: tls.VersionTLS13,
	})
	if err != nil {
		r["error"] = probeErr(err)
		return r
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = conn.Write([]byte(http2.ClientPreface))
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	_ = framer.WriteSettings()
	var headerBlock bytes.Buffer
	encoder := hpack.NewEncoder(&headerBlock)
	for _, f := range []hpack.HeaderField{{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: probeAuthority}, {Name: ":path", Value: path}} {
		_ = encoder.WriteField(f)
	}
	_ = framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: headerBlock.Bytes(), EndHeaders: true, EndStream: true})
	var frames []string
	for range 16 {
		frame, err := framer.ReadFrame()
		if err != nil {
			r["read_error"] = probeErr(err)
			break
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue // its position relative to WINDOW_UPDATE depends on timing
			}
			var settings []string
			_ = f.ForeachSetting(func(s http2.Setting) error {
				settings = append(settings, fmt.Sprintf("%s=%d", s.ID, s.Val))
				return nil
			})
			frames = append(frames, "SETTINGS "+strings.Join(settings, ","))
			_ = framer.WriteSettingsAck()
		case *http2.WindowUpdateFrame:
			frames = append(frames, fmt.Sprintf("WINDOW_UPDATE stream=%d increment=%d", f.StreamID, f.Increment))
		case *http2.MetaHeadersFrame:
			frames = append(frames, "HEADERS")
			r["headers"] = stableHeaders(f.Fields)
		case *http2.DataFrame:
			frames = append(frames, fmt.Sprintf("DATA end=%v", f.StreamEnded()))
			if f.StreamEnded() {
				r["frames"] = frames
				return r
			}
		case *http2.GoAwayFrame:
			frames = append(frames, fmt.Sprintf("GOAWAY %s", f.ErrCode))
		default:
			frames = append(frames, fmt.Sprintf("%T", frame))
		}
		if h, ok := frame.(*http2.MetaHeadersFrame); ok && h.StreamEnded() {
			break
		}
	}
	r["frames"] = frames
	return r
}

func probeHTTP1(addr, request string) probeResult {
	r := probeResult{}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}, ServerName: probeSNI(),
	})
	if err != nil {
		r["error"] = probeErr(err)
		return r
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, request)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		r["error"] = probeErr(err)
		return r
	}
	defer response.Body.Close()
	r["status"] = response.Status
	r["proto"] = response.Proto
	var names []string
	for name, values := range response.Header {
		switch strings.ToLower(name) {
		case "date", "last-modified", "etag":
			names = append(names, strings.ToLower(name))
		default:
			names = append(names, strings.ToLower(name)+": "+normalizePort(strings.Join(values, ",")))
		}
	}
	sort.Strings(names)
	r["headers"] = names
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	r["body_length"] = len(body)
	r["close"] = response.Close
	return r
}

// probeIdle measures after how long an idle TLS connection is closed by the server, up to limit.
func probeIdle(addr string, alpn string, limit time.Duration) string {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true, NextProtos: []string{alpn}, ServerName: probeSNI(),
	})
	if err != nil {
		return probeErr(err)
	}
	defer conn.Close()
	start := time.Now()
	_ = conn.SetReadDeadline(start.Add(limit))
	if alpn == "h2" {
		_, _ = conn.Write([]byte(http2.ClientPreface))
		framer := http2.NewFramer(conn, conn)
		_ = framer.WriteSettings()
		for {
			if _, err := framer.ReadFrame(); err != nil {
				break
			}
		}
	} else {
		_, _ = io.Copy(io.Discard, conn)
	}
	elapsed := time.Since(start)
	if elapsed >= limit-50*time.Millisecond {
		return fmt.Sprintf(">%s", limit)
	}
	return (elapsed / time.Second * time.Second).String()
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

func probeQUIC(addr string) probeResult {
	r := probeQUICTransport(addr)
	for _, path := range []string{"/", "/cuven-probe-missing", "/sub"} {
		r["h3/GET "+path] = probeH3(addr, path)
	}
	return r
}

// probeH3 sends one HTTP/3 GET and records the response's status and stable headers.
func probeH3(addr, path string) probeResult {
	r := probeResult{}
	transport := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: probeSNI()}}
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
	response, err := transport.RoundTripOpt(request, http3.RoundTripOpt{OnlyCachedConn: false})
	if err != nil {
		r["error"] = "error"
		return r
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	var fields []hpack.HeaderField
	fields = append(fields, hpack.HeaderField{Name: ":status", Value: strconv.Itoa(response.StatusCode)})
	names := slices.Sorted(maps.Keys(response.Header))
	for _, name := range names {
		fields = append(fields, hpack.HeaderField{Name: name, Value: strings.Join(response.Header[name], ",")})
	}
	r["headers"] = stableHeaders(fields)
	r["body_length"] = len(body)
	return r
}

func probeQUICTransport(addr string) probeResult {
	r := probeResult{}
	tracer := &paramsTracer{}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}, ServerName: probeSNI()},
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
	// The server's HTTP/3 control stream: stream type, then SETTINGS.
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
	var settings []string
	for buf := bytes.NewReader(payload); buf.Len() > 0; {
		id, err1 := quicvarint.Read(buf)
		value, err2 := quicvarint.Read(buf)
		if err1 != nil || err2 != nil {
			break
		}
		if id >= 0x21 && (id-0x21)%0x1f == 0 { // reserved (GREASE) identifiers, RFC 9114 §7.2.4.1
			settings = append(settings, "grease")
			continue
		}
		settings = append(settings, fmt.Sprintf("0x%x=%d", id, value))
	}
	r["h3_control"] = fmt.Sprintf("type=%d frame=0x%x", streamType, frameType)
	r["h3_settings"] = settings
	return r
}

// probeAll probes a server's TCP port at addr and its UDP port at udpAddr (the same port for most servers).
func probeAll(addr, udpAddr string) probeResult {
	probeAuthority, probeUDP = addr, udpAddr
	all := probeResult{}
	for _, hello := range probeHellos {
		all["tls/"+hello.name] = probeTLS(addr, hello)
	}
	all["h2/GET /"] = probeH2(addr, "/", "GET")
	all["h2/GET /missing"] = probeH2(addr, "/cuven-probe-missing", "GET")
	all["h2/POST /"] = probeH2(addr, "/", "POST")
	all["h2/OPTIONS *"] = probeH2(addr, "*", "OPTIONS")
	all["h1/GET /"] = probeHTTP1(addr, "GET / HTTP/1.1\r\nHost: "+probeAuthority+"\r\n\r\n")
	all["h1/GET /missing"] = probeHTTP1(addr, "GET /cuven-probe-missing HTTP/1.1\r\nHost: "+probeAuthority+"\r\n\r\n")
	all["h1/no host"] = probeHTTP1(addr, "GET / HTTP/1.1\r\n\r\n")
	all["h1/garbage"] = probeHTTP1(addr, "GARBAGE\r\n\r\n")
	all["h1/HTTP/1.0"] = probeHTTP1(addr, "GET / HTTP/1.0\r\n\r\n")
	all["h1/CONNECT"] = probeHTTP1(addr, "CONNECT "+probeAuthority+" HTTP/1.1\r\nHost: "+probeAuthority+"\r\n\r\n")
	all["h2/GET /sub"] = probeH2(addr, "/sub", "GET")
	all["h2/GET /index.html"] = probeH2(addr, "/index.html", "GET")
	all["h2/GET /sub/"] = probeH2(addr, "/sub/", "GET")
	all["h2/GET /index.html/"] = probeH2(addr, "/index.html/", "GET")
	all["h1/GET /index.html/"] = probeHTTP1(addr, "GET /index.html/ HTTP/1.1\r\nHost: "+probeAuthority+"\r\n\r\n")
	all["quic"] = probeQUIC(udpAddr)
	if os.Getenv("CUVEN_PROBE_IDLE") != "" {
		all["idle/h2"] = probeIdle(addr, "h2", 70*time.Second)
		all["idle/http1.1"] = probeIdle(addr, "http/1.1", 70*time.Second)
	}
	return all
}

func TestPersonaProbe(t *testing.T) {
	addr := os.Getenv("CUVEN_PROBE_ADDR")
	if addr == "" {
		t.Skip("CUVEN_PROBE_ADDR is not set")
	}
	data, err := json.MarshalIndent(probeAll(addr, addr), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if out := os.Getenv("CUVEN_PROBE_OUT"); out != "" {
		if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Logf("%s", data)
}

// flatten turns a probe result into path → JSON value.
func flatten(prefix string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, value := range x {
			flatten(prefix+"/"+k, value, out)
		}
	default:
		data, _ := json.Marshal(x)
		out[prefix] = string(data)
	}
}

func TestPersonaDiff(t *testing.T) {
	a, b := os.Getenv("CUVEN_PROBE_A"), os.Getenv("CUVEN_PROBE_B")
	if a == "" || b == "" {
		t.Skip("CUVEN_PROBE_A and CUVEN_PROBE_B are not set")
	}
	load := func(path string) map[string]string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		flatten("", v, out)
		return out
	}
	left, right := load(a), load(b)
	keys := map[string]bool{}
	for k := range left {
		keys[k] = true
	}
	for k := range right {
		keys[k] = true
	}
	sorted := slices.Sorted(func(yield func(string) bool) {
		for k := range keys {
			if !yield(k) {
				return
			}
		}
	})
	differ := 0
	for _, k := range sorted {
		if left[k] != right[k] {
			differ++
			t.Errorf("%s:\n  A %s\n  B %s", k, left[k], right[k])
		}
	}
	t.Logf("%d of %d fields differ", differ, len(keys))
}
