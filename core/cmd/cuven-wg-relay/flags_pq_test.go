package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// TestPQRotationFlag: -pq-psk-rotation offers pqr and adds the rotation route, only with -https3; off by default.
func TestPQRotationFlag(t *testing.T) {
	opts, err := parseFlags([]string{"-https3"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := opts.extensions.apply(true); err != nil || !n.IsZero() {
		t.Fatalf("default offer %v, %v", n.Offer, err)
	}
	opts, err = parseFlags([]string{"-https3", "-pq-psk-rotation", "-pq-psk-socket", "/run/x.sock"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	n, err := opts.extensions.apply(true)
	if err != nil || n.Offer != cuventransport.NegSetOf(cuventransport.NegPQR) || len(n.Routes) != 1 {
		t.Fatalf("offer %v, routes %d, %v", n.Offer, len(n.Routes), err)
	}
	ring, err := cuventransport.NewKeyRing([][]byte{bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if n.WrapRoutes(ring, nil) == nil {
		t.Fatal("no rotation route")
	}
	opts, err = parseFlags([]string{"-pq-psk-rotation"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.extensions.apply(false); err == nil || !strings.Contains(err.Error(), "-https3") {
		t.Fatalf("raw UDP: %v", err)
	}
}

// TestEnrollHelperPQ: the helper answers a rotation line with a PQ answer: a WireGuard without pre-shared key
// access refuses with "unavailable", a malformed line with "format", and the journal names no key.
func TestEnrollHelperPQ(t *testing.T) {
	v := loadEnrollVectors(t)
	root := enrollRoot(t, v)
	env := helperTestEnv(root, &testWG{up: true})
	body := append([]byte{pqpsk.OpRevert}, bytes.Repeat([]byte{1}, pqpsk.RevertSize-1)...)
	line, err := pqpsk.EncodeHelperRequest(body, bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	answer, journal, err := helperExchange(t, env, line)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("unavailable") {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if !strings.Contains(journal, "revert refused: unavailable") || strings.Contains(journal, "AQEB") {
		t.Fatalf("journal %q", journal)
	}
	answer, _, _ = helperExchange(t, env, []byte(pqpsk.HelperFramePrefix+"zz\",\"ekm\":\"00\"}\n"))
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("format") {
		t.Fatalf("malformed: %q %v", answer, err)
	}
}
