//go:build advlab

package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// Suite returns the default probes (DESIGN14 P0's list, without the ones whose answer is a duration).
func Suite() []Probe {
	var s []Probe
	s = append(s, Probe{"tcp.idle", tcpIdle})
	for _, n := range []int{1, 7, 50, 517, 4096} {
		s = append(s, Probe{fmt.Sprintf("tcp.garbage.%d", n), garbage(n)})
	}
	s = append(s, Probe{"tcp.http-plain", plainHTTP})
	for _, h := range hellos {
		s = append(s, Probe{"tls." + h.name, helloProbe(h)})
	}
	s = append(s,
		Probe{"tls.replayed-hello", replayedHello},
		Probe{"tls.flipped-hello", flippedHello},
		Probe{"tls.truncated-hello", truncatedHello},
	)
	for _, r := range requests {
		s = append(s, Probe{"http1." + r.name, http1Probe(r)}, Probe{"h2." + r.name, h2Probe(r)}, Probe{"h3." + r.name, h3Probe(r)})
	}
	s = append(s,
		Probe{"quic.version-negotiation", quicVersionNegotiation},
		Probe{"quic.garbage", quicGarbage},
		Probe{"quic.short-header", quicShortHeader},
		Probe{"quic.replayed-initial", quicReplayedInitial},
		Probe{"quic.alpn-hq", quicALPN("hq-interop")},
		Probe{"quic.alpn-none", quicALPN("")},
		Probe{"quic.wrong-sni", quicWrongSNI},
	)
	return s
}

func tcpIdle(ctx context.Context, t Target) Transcript {
	c, err := net.Dial("tcp", t.TCP)
	if err != nil {
		return Transcript{"connect": ending(err)}
	}
	defer c.Close()
	b, err := readAnswer(c, t.timeout())
	return Transcript{"answer": answer(b, err)}
}

// garbage sends n bytes of fixed pseudo-random data (Alice et al. 2020's random-length payloads).
func garbage(n int) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		c, err := net.Dial("tcp", t.TCP)
		if err != nil {
			return Transcript{"connect": ending(err)}
		}
		defer c.Close()
		data := make([]byte, n)
		rng := rand.New(rand.NewPCG(uint64(n), 1))
		for i := range data {
			data[i] = byte(rng.Uint32())
		}
		if data[0] == 0x16 {
			data[0] = 0x17 // never a valid handshake record by chance
		}
		_, _ = c.Write(data)
		b, err := readAnswer(c, t.timeout())
		return Transcript{"answer": answer(b, err)}
	}
}

// plainHTTP speaks HTTP/1.1 without TLS to the TLS port.
func plainHTTP(ctx context.Context, t Target) Transcript {
	c, err := net.Dial("tcp", t.TCP)
	if err != nil {
		return Transcript{"connect": ending(err)}
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", t.ServerName)
	b, err := readAnswer(c, t.timeout())
	return Transcript{"answer": answer(b, err)}
}

// hello is one shape of TLS ClientHello (JARM-style: versions, suites, ALPN and SNI varied).
type hello struct {
	name     string
	min, max uint16
	alpn     []string
	sni      string // "" = the target's name; "-" = none
	suites   []uint16
	curves   []tls.CurveID
}

var hellos = []hello{
	{name: "tls13-h2", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"h2", "http/1.1"}},
	{name: "tls13-http11", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"http/1.1"}},
	{name: "tls13-no-alpn", min: tls.VersionTLS13, max: tls.VersionTLS13},
	{name: "tls13-alpn-unknown", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"cuven-x"}},
	{name: "tls13-no-sni", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"h2"}, sni: "-"},
	{name: "tls13-wrong-sni", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"h2"}, sni: "other.test"},
	{name: "tls13-p256-only", min: tls.VersionTLS13, max: tls.VersionTLS13, alpn: []string{"h2"}, curves: []tls.CurveID{tls.CurveP256}},
	{name: "tls12-ecdhe-gcm", min: tls.VersionTLS12, max: tls.VersionTLS12, alpn: []string{"h2", "http/1.1"},
		suites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}},
	{name: "tls12-cbc", min: tls.VersionTLS12, max: tls.VersionTLS12,
		suites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}},
	{name: "tls10", min: tls.VersionTLS10, max: tls.VersionTLS10},
	{name: "tls12-13-h2", min: tls.VersionTLS12, max: tls.VersionTLS13, alpn: []string{"h2"}},
}

func (h hello) config(t Target) *tls.Config {
	c := &tls.Config{
		MinVersion: h.min, MaxVersion: h.max, NextProtos: h.alpn, CipherSuites: h.suites, CurvePreferences: h.curves,
		InsecureSkipVerify: true, ServerName: t.ServerName,
	}
	switch h.sni {
	case "-":
		c.ServerName = ""
	case "":
	default:
		c.ServerName = h.sni
	}
	return c
}

func helloProbe(h hello) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		raw, err := net.Dial("tcp", t.TCP)
		if err != nil {
			return Transcript{"connect": ending(err)}
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(dialBudget))
		c := tls.Client(raw, h.config(t))
		if err := c.Handshake(); err != nil {
			return Transcript{"handshake": tlsError(err)}
		}
		return tlsState(c.ConnectionState())
	}
}

// clientHello returns the TLS records of a ClientHello crypto/tls sends for t.
func clientHello(t Target) []byte {
	client, server := net.Pipe()
	go func() {
		c := tls.Client(client, &tls.Config{ServerName: t.ServerName, NextProtos: []string{"h2", "http/1.1"}, InsecureSkipVerify: true})
		_ = c.Handshake()
		client.Close()
	}()
	defer server.Close()
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(server, header); err != nil {
		return nil
	}
	body := make([]byte, int(header[3])<<8|int(header[4]))
	if _, err := io.ReadFull(server, body); err != nil {
		return nil
	}
	return append(header, body...)
}

// sendRecords sends raw bytes on a fresh connection and names the answer.
func sendRecords(t Target, data []byte) Transcript {
	c, err := net.Dial("tcp", t.TCP)
	if err != nil {
		return Transcript{"connect": ending(err)}
	}
	defer c.Close()
	_, _ = c.Write(data)
	b, err := readAnswer(c, t.timeout())
	return Transcript{"answer": answer(b, err)}
}

// replayedHello sends the same recorded ClientHello on two connections; a server that refuses the second
// (replay protection) answers differently.
func replayedHello(ctx context.Context, t Target) Transcript {
	h := clientHello(t)
	return Transcript{"first": sendRecords(t, h)["answer"], "second": sendRecords(t, h)["answer"]}
}

// flippedHello flips one byte inside the ClientHello's extensions.
func flippedHello(ctx context.Context, t Target) Transcript {
	h := clientHello(t)
	if len(h) < 120 {
		return Transcript{"hello": "none"}
	}
	h[len(h)-40] ^= 0xff
	return sendRecords(t, h)
}

// truncatedHello sends the first half of a ClientHello and waits.
func truncatedHello(ctx context.Context, t Target) Transcript {
	h := clientHello(t)
	return sendRecords(t, h[:len(h)/2])
}

var portPattern = regexp.MustCompile(`:[0-9]{2,5}\b`)

// request is an HTTP request a prober sends without credentials.
type request struct {
	name, method, path string
}

var requests = []request{
	{"get-root", "GET", "/"},
	{"get-missing", "GET", "/cuven-probe-missing"},
	{"head-root", "HEAD", "/"},
	{"options-star", "OPTIONS", "*"},
	{"post-root", "POST", "/"},
	{"masque-path", "GET", "/.well-known/masque/udp/192.0.2.1/443/"},
	{"connect", "CONNECT", "192.0.2.1:443"},
}

// response writes down an HTTP response's deterministic parts: status, header names and the values of the
// headers that do not vary per request, and a digest of the body.
func response(r *http.Response, err error) Transcript {
	if err != nil {
		return Transcript{"error": tlsError(err)}
	}
	defer r.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	tr := Transcript{"status": r.Status, "proto": fmt.Sprintf("%d", r.ProtoMajor), "body": digest(body),
		"length": fmt.Sprint(len(body))}
	var names []string
	for k, v := range r.Header {
		names = append(names, k)
		if k != "Date" && k != "Last-Modified" && k != "Etag" {
			// Ports differ between servers under test, not between products.
			tr["header."+k] = portPattern.ReplaceAllString(strings.Join(v, ", "), ":PORT")
		}
	}
	slices.Sort(names)
	tr["headers"] = strings.Join(names, " ")
	return tr
}

func http1Probe(r request) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		raw, err := tls.Dial("tcp", t.TCP, &tls.Config{ServerName: t.ServerName, NextProtos: []string{"http/1.1"}, InsecureSkipVerify: true})
		if err != nil {
			return Transcript{"error": tlsError(err)}
		}
		defer raw.Close()
		_ = raw.SetDeadline(time.Now().Add(dialBudget))
		target := r.path
		fmt.Fprintf(raw, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cuven-probe\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", r.method, target, t.ServerName)
		resp, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: r.method})
		return response(resp, err)
	}
}

func h2Probe(r request) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		if r.method == "CONNECT" || r.path == "*" {
			return Transcript{"skipped": "not an h2 request"}
		}
		tr := &http2.Transport{TLSClientConfig: &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: true},
			DialTLSContext: func(ctx context.Context, network, _ string, cfg *tls.Config) (net.Conn, error) {
				return tls.Dial(network, t.TCP, cfg)
			}}
		defer tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(ctx, dialBudget)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, r.method, "https://"+t.ServerName+r.path, nil)
		req.Header.Set("User-Agent", "cuven-probe")
		return response(tr.RoundTrip(req))
	}
}

func h3Probe(r request) func(context.Context, Target) Transcript {
	return func(ctx context.Context, t Target) Transcript {
		if r.method == "CONNECT" || r.path == "*" {
			return Transcript{"skipped": "not an h3 request"}
		}
		tr := &http3.Transport{TLSClientConfig: &tls.Config{ServerName: t.ServerName, InsecureSkipVerify: true},
			Dial: func(ctx context.Context, _ string, cfg *tls.Config, qc *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, t.UDP, cfg, qc)
			}}
		defer tr.Close()
		ctx, cancel := context.WithTimeout(ctx, dialBudget)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, r.method, "https://"+t.ServerName+r.path, nil)
		req.Header.Set("User-Agent", "cuven-probe")
		return response(tr.RoundTrip(req))
	}
}
