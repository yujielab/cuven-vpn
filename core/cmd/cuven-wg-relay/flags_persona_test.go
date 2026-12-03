package main

import (
	"context"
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
		!strings.HasPrefix(string(body), "carrier_sessions 0\n") {
		t.Fatalf("counters:\n%s", body)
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
