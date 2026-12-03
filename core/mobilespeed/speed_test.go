package mobilespeed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

var testKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// startRelay starts an HTTP/3 relay for testKey and returns its endpoint and
// certificate pin.
func startRelay(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	cfg := cuventransport.RelayConfig{Key: bytes.Repeat([]byte{7}, 32), Upstream: upstream.LocalAddr().(*net.UDPAddr).AddrPort()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- cuventransport.ServeHTTPS3Relay(ctx, socket, server, cfg, cuventransport.HTTPS3Options{SpeedTest: true})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	pin := sha256.Sum256(der)
	return socket.LocalAddr().String(), hex.EncodeToString(pin[:])
}

func paramsJSON(fields map[string]any) string {
	data, _ := json.Marshal(fields)
	return string(data)
}

func snapshot(t *testing.T, test *RelaySpeedTest) map[string]any {
	t.Helper()
	var s map[string]any
	if err := json.Unmarshal([]byte(test.Snapshot()), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSnapshotBeforeStart(t *testing.T) {
	for _, test := range []*RelaySpeedTest{NewRelaySpeedTest(), {}} {
		s := snapshot(t, test)
		if s["phase"] != "idle" || s["latencyMs"] != nil || s["progress"] != 0.0 {
			t.Fatalf("snapshot %v", s)
		}
		download, _ := s["download"].(map[string]any)
		if samples, ok := download["samples"].([]any); !ok || len(samples) != 0 || download["plannedDuration"] != 10.0 {
			t.Fatalf("download %v", download)
		}
		test.Stop()
	}
}

func TestStartRejectsInvalidParams(t *testing.T) {
	pin := strings.Repeat("ab", 32)
	good := map[string]any{"v": 1, "endpoint": "203.0.113.7:443", "relayKey": testKey, "carrier": "https3"}
	with := func(key string, value any) string {
		fields := map[string]any{}
		for k, v := range good {
			fields[k] = v
		}
		if value == nil {
			delete(fields, key)
		} else {
			fields[key] = value
		}
		return paramsJSON(fields)
	}
	for request, key := range map[string]string{
		"":                                "",
		"[]":                              "",
		"{}":                              "v",
		with("v", 2):                      "v",
		with("v", "1"):                    "v",
		with("endpoint", nil):             "endpoint",
		with("endpoint", "203.0.113.7"):   "endpoint",
		with("endpoint", "203.0.113.7:0"): "endpoint",
		with("endpoint", 443):             "endpoint",
		with("relayKey", nil):             "relayKey",
		with("relayKey", testKey[:43]):    "relayKey",
		with("relayKey", strings.Repeat("A", 43)+"="): "relayKey",
		with("carrier", "udp"):                        "carrier",
		with("carrier", nil):                          "carrier",
		with("sni", "a b"):                            "sni",
		with("pin", strings.ToUpper(pin)):             "pin",
		with("pin", pin[:62]):                         "pin",
		with("limited", "yes"):                        "limited",
		with("other", 1):                              "",
		paramsJSON(good) + " {}":                      "",
		strings.Replace(paramsJSON(good), `"v":1`, `"v":1,"v":1`, 1): "",
		strings.Replace(paramsJSON(good), "203", "２03", 1):           "",
	} {
		err := NewRelaySpeedTest().Start(request)
		if err == nil {
			t.Fatalf("accepted %s", request)
		}
		want := "mobilespeed: invalid params"
		if key != "" {
			want += ": " + key
		}
		if err.Error() != want {
			t.Fatalf("%s: %q, want %q", request, err, want)
		}
		if strings.Contains(err.Error(), testKey[:8]) {
			t.Fatal("the error names the key's value")
		}
	}
}

func TestStartAndStop(t *testing.T) {
	endpoint, pin := startRelay(t)
	test := NewRelaySpeedTest()
	params := paramsJSON(map[string]any{
		"v": 1, "endpoint": endpoint, "relayKey": testKey, "carrier": "https3", "pin": pin, "limited": true,
	})
	if err := test.Start(params); err != nil {
		t.Fatal(err)
	}
	if err := test.Start(params); err == nil || err.Error() != "mobilespeed: a test is running" {
		t.Fatalf("second start: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		s := snapshot(t, test)
		if s["phase"] == "download" {
			if s["limitedByDataMode"] != true || s["carrier"] != "https3" || s["latencyMs"] == nil {
				t.Fatalf("snapshot %v", s)
			}
			break
		}
		if s["phase"] == "failed" || time.Now().After(deadline) {
			t.Fatalf("snapshot %v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
	test.Stop()
	if s := snapshot(t, test); s["phase"] != "stopped" || s["error"] != nil {
		t.Fatalf("stopped: %v", s)
	}
	// A wrong pin fails with "pin" once the stopped test has ended.
	wrong := paramsJSON(map[string]any{
		"v": 1, "endpoint": endpoint, "relayKey": testKey, "carrier": "https3", "pin": strings.Repeat("0", 64),
	})
	deadline = time.Now().Add(5 * time.Second)
	for test.Start(wrong) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the stopped test did not end")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for {
		s := snapshot(t, test)
		if s["phase"] == "failed" {
			if s["error"] != "pin" {
				t.Fatalf("wrong pin: %v", s)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("wrong pin: %v", s)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
