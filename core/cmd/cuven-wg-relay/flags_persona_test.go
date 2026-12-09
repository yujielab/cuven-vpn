package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

func TestServerPersonaFlag(t *testing.T) {
	for _, test := range []struct {
		args []string
		off  bool
	}{
		{nil, false},
		{[]string{"-server-persona"}, false},
		{[]string{"-server-persona=false"}, true},
		{[]string{"-server-persona=true"}, false},
	} {
		opts, err := parseFlags(append([]string{"-https3", "-tls-cert", "c.pem", "-tls-key", "k.pem", "-key-file", "keys"}, test.args...), io.Discard)
		if err != nil {
			t.Fatalf("%v: %v", test.args, err)
		}
		if opts.persona.off != test.off {
			t.Errorf("%v: off = %v, want %v", test.args, opts.persona.off, test.off)
		}
	}
	if _, err := parseFlags([]string{"-https3", "-tls-cert", "c.pem", "-tls-key", "k.pem", "-key-file", "keys", "-server-persona=maybe"}, io.Discard); err == nil {
		t.Error("-server-persona=maybe accepted")
	}
}

func TestMirageFlag(t *testing.T) {
	base := []string{"-https3", "-tls-cert", "c.pem", "-tls-key", "k.pem", "-key-file", "keys"}
	for value, want := range map[string]cuventransport.MirageMode{
		"off": cuventransport.MirageOff, "compat": cuventransport.MirageCompat, "strict": cuventransport.MirageStrict,
	} {
		opts, err := parseFlags(append(base, "-mirage", value), io.Discard)
		if err != nil || opts.mirage.mode != want {
			t.Errorf("-mirage %s: %v %v", value, opts.mirage.mode, err)
		}
	}
	if _, err := parseFlags(append(base, "-mirage", "on"), io.Discard); err == nil {
		t.Error("-mirage on accepted")
	}
	strict := mirageOptions{mode: cuventransport.MirageStrict}
	if strict.check(false) == nil || strict.check(true) != nil {
		t.Error("-mirage without the TCP decoy")
	}
	if opts, _ := parseFlags(base, io.Discard); opts.mirage.mode != cuventransport.MirageOff {
		t.Error("Mirage is not off by default")
	}
}

func TestTwinFlags(t *testing.T) {
	m := mirageOptions{twinOrigin: "origin.example:443"}
	if _, err := m.twin("relay.example", nil); err == nil {
		t.Error("-twin-origin without -twin-listen accepted")
	}
	m = mirageOptions{twinOrigin: "origin.example:443", twinListen: "127.0.0.1:0"}
	if _, err := m.twin("", nil); err == nil {
		t.Error("-twin-origin without -acme-domain accepted")
	}
	if _, err := (&mirageOptions{twinOrigin: "origin.example", twinListen: "127.0.0.1:0"}).twin("relay.example", nil); err == nil {
		t.Error("an origin without a port accepted")
	}
	if twin, err := (&mirageOptions{}).twin("relay.example", nil); twin != nil || err != nil {
		t.Error("no twin flags must mean no twin")
	}
	twin, err := m.twin("relay.example", nil)
	if err != nil || twin == nil || twin.Domain != "relay.example" {
		t.Fatalf("%+v %v", twin, err)
	}
	twin.Listener.Close()
}

func TestMirageOriginFlags(t *testing.T) {
	strict := cuventransport.MirageStrict
	if o, err := (&mirageOptions{mode: strict}).mirageOrigin("relay.example", nil); o != nil || err != nil {
		t.Error("no -mirage-origin must mean no origin")
	}
	// An origin alone selects compat (check), which counts tokens only: no splice, no error.
	alone := &mirageOptions{origin: "origin.example:443"}
	if err := alone.check(true); err != nil || alone.mode != cuventransport.MirageCompat {
		t.Errorf("-mirage-origin alone: mode %v, %v; want compat", alone.mode, err)
	}
	if o, err := alone.mirageOrigin("relay.example", nil); o != nil || err != nil {
		t.Errorf("-mirage-origin with compat spliced: %+v %v", o, err)
	}
	if _, err := (&mirageOptions{origin: "origin.example:443", mode: cuventransport.MirageOff, modeSet: true}).mirageOrigin("relay.example", nil); err == nil {
		t.Error("-mirage-origin with -mirage off accepted")
	}
	if _, err := (&mirageOptions{origin: "origin.example", mode: cuventransport.MirageCompat}).mirageOrigin("relay.example", nil); err == nil {
		t.Error("an origin without a port accepted in compat")
	}
	// -mirage-quic: compat by default with an origin, off without; strict needs an origin; bad values refused.
	if mode, _, err := alone.quicMode(); err != nil || mode != cuventransport.MirageCompat {
		t.Errorf("-mirage-quic default with an origin: %v %v", mode, err)
	}
	if mode, _, err := (&mirageOptions{}).quicMode(); err != nil || mode != cuventransport.MirageOff {
		t.Errorf("-mirage-quic default without an origin: %v %v", mode, err)
	}
	if _, _, err := (&mirageOptions{quic: strict, quicSet: true}).quicMode(); err == nil {
		t.Error("-mirage-quic strict without an origin accepted")
	}
	if _, origin, err := (&mirageOptions{origin: "origin.example:443", quic: strict, quicSet: true}).quicMode(); err != nil || origin != "origin.example:443" {
		t.Errorf("-mirage-quic strict: origin %q, %v", origin, err)
	}
	for _, bad := range []string{"", "on", "Strict"} {
		if _, err := parseMirageMode("-mirage-quic", bad); err == nil {
			t.Errorf("-mirage-quic %q accepted", bad)
		}
	}
	flags := flag.NewFlagSet("relay", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	(&mirageOptions{}).register(flags)
	if err := flags.Parse([]string{"-mirage-origin-cert", "sometimes"}); err == nil {
		t.Error("-mirage-origin-cert sometimes accepted")
	}
	if _, err := (&mirageOptions{origin: "origin.example", mode: strict}).mirageOrigin("relay.example", nil); err == nil {
		t.Error("an origin without a port accepted")
	}
	// The domain is -acme-domain, or else the certificate's first DNS name; an IP-only certificate has none.
	config := func(dnsNames []string, ips []string) *tls.Config {
		template, err := certificateTemplate(ips, dnsNames, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	}
	m := &mirageOptions{origin: "origin.example:443", mode: strict, twinProxy: true}
	if _, err := m.mirageOrigin("", config(nil, []string{"192.0.2.1"})); err == nil {
		t.Error("an IP-only relay accepted")
	}
	o, err := m.mirageOrigin("", config([]string{"relay.example", "www.relay.example"}, nil))
	if err != nil || o.Domain != "relay.example" || !o.ProxyProtocol || o.Listener != nil {
		t.Fatalf("%+v %v", o, err)
	}
	if o, err = m.mirageOrigin("acme.example", nil); err != nil || o.Domain != "acme.example" {
		t.Fatalf("%+v %v", o, err)
	}
}

// TestOperatorCounters: the endpoint is loopback only, serves the counters as sorted "name value" lines, and stops
// with its context; without the flag there are no counters.
func TestOperatorCounters(t *testing.T) {
	if c, err := (&operatorOptions{}).start(t.Context()); c != nil || err != nil {
		t.Fatal("counters without the flag")
	}
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.1:9471", "localhost:9471", "9471"} {
		if _, err := (&operatorOptions{counters: addr}).start(t.Context()); err == nil {
			t.Errorf("%s accepted", addr)
		}
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.Addr().String()
	probe.Close()
	ctx, cancel := context.WithCancel(t.Context())
	counters, err := (&operatorOptions{counters: addr}).start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	counters.DecoyRequests.Add(3)
	counters.MirageReplays.Add(1)
	response, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if !strings.Contains(string(body), "decoy_requests 3\n") || !strings.Contains(string(body), "mirage_replays 1\n") ||
		!strings.HasPrefix(string(body), "carrier_capsule_dropped 0\ncarrier_capsules_sent 0\ncarrier_cc_bbr1 0\ncarrier_cc_bbr3 0\n"+
			"carrier_downlink_bbr1 0\ncarrier_downlink_bbr3 0\ncarrier_downlink_breaker 0\ncarrier_downlink_withdrawn 0\ncarrier_refused 0\n"+
			"carrier_relayed 0\ncarrier_sendq_codel 0\ncarrier_sendq_overflow 0\ncarrier_sessions 0\n"+
			"carrier_split_incomplete 0\ncarrier_split_pieces_received 0\ncarrier_split_pieces_sent 0\n"+
			"carrier_tcp_dial_failed 0\ncarrier_tcp_refused 0\ncarrier_tcp_streams 0\n"+
			"carrier_too_early 0\ncarrier_udp_flows 0\ncarrier_udp_refused 0\ncarrier_window_budget_full 0\n") {
		t.Fatalf("counters:\n%s", body)
	}
	// Only GET and HEAD.
	if response, err := http.Post("http://"+addr+"/", "text/plain", strings.NewReader("x")); err != nil ||
		response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %v %v", response, err)
	}
	// operatorConnections at once: a fifth waits until one of four silent connections ends.
	var silent []net.Conn
	for range operatorConnections {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		silent = append(silent, c)
	}
	time.Sleep(100 * time.Millisecond)
	impatient := &http.Client{Timeout: 500 * time.Millisecond}
	if _, err := impatient.Get("http://" + addr + "/"); err == nil {
		t.Fatal("a fifth connection was served while four were open")
	}
	silent[0].Close()
	if response, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + addr + "/"); err != nil {
		t.Fatalf("after a slot freed: %v", err)
	} else {
		response.Body.Close()
	}
	for _, c := range silent[1:] {
		c.Close()
	}
	// A silent connection is closed by the 5 s read timeout.
	quiet, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	quiet.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(quiet); err != nil || time.Since(start) > 6*time.Second {
		t.Fatalf("a silent connection ended after %v (%v)", time.Since(start), err)
	}
	quiet.Close()
	// A header block past the limit (MaxHeaderBytes 4 KiB plus net/http's 4 KiB slack) gets 431.
	request, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	request.Header.Set("X-Filler", strings.Repeat("a", 9<<10))
	if response, err := http.DefaultClient.Do(request); err != nil || response.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("an oversized header: %v %v", response, err)
	} else {
		response.Body.Close()
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := http.Get("http://" + addr + "/"); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the endpoint outlived its context")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
