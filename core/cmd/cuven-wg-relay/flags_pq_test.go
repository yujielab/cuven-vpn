package main

import (
	"bufio"
	"bytes"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// TestPQRotationFlag: -pq-psk-rotation offers pqr and adds the rotation route, only with -https3; off by default.
func TestPQRotationFlag(t *testing.T) {
	// -coalesced-handshake=false, -split-envelopes=false: cw and spl are offered by default (flags_open.go,
	// flags_split.go); this checks pq's own default.
	opts, err := parseFlags([]string{"-https3", "-coalesced-handshake=false", "-split-envelopes=false"}, io.Discard)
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
	if err != nil || n.Offer&^cuventransport.NegSetOf(cuventransport.NegCW, cuventransport.NegSpl) != cuventransport.NegSetOf(cuventransport.NegPQR, cuventransport.NegPQI) || len(n.Routes) != 1 {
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

// TestEnrollHelperPQ: the helper answers PQ lines with PQ answers: a device that is not a peer is refused before
// the lock with "unknown" (a full-size rotation line passes the 4096-byte frame), a malformed line gets "format",
// and the journal names no key.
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
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("unknown") {
		t.Fatalf("answer %q: %v", answer, err)
	}
	if !strings.Contains(journal, "revert refused: unknown") || strings.Contains(journal, "AQEB") {
		t.Fatalf("journal %q", journal)
	}
	rotation, err := pqpsk.NewRotation([32]byte{9}, bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	line, _ = pqpsk.EncodeHelperRequest(rotation.Body(), bytes.Repeat([]byte{2}, 32))
	if len(line) < 2500 {
		t.Fatalf("rotation line of %d bytes", len(line))
	}
	answer, journal, _ = helperExchange(t, env, line)
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("unknown") ||
		!strings.Contains(journal, "rotation refused: unknown") {
		t.Fatalf("full-size rotation: %q %v %q", answer, err, journal)
	}
	answer, _, _ = helperExchange(t, env, []byte(pqpsk.HelperFramePrefix+"zz\",\"ekm\":\"00\"}\n"))
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("format") {
		t.Fatalf("malformed: %q %v", answer, err)
	}
}

// TestPQRevertAllAtStartup: a relay without -pq-psk-rotation asks the helper to restore the configured keys; the
// helper answers that line.
func TestPQRevertAllAtStartup(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "helper.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		line, _ := bufio.NewReader(conn).ReadString('\n')
		_, _ = conn.Write(pqpsk.EncodeHelperResponse(nil, ""))
		got <- line
	}()
	revertAtStartup = true
	defer func() { revertAtStartup = false }()
	opts, err := parseFlags([]string{"-https3", "-pq-psk-socket", socket}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.extensions.apply(true); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-got:
		if line != pqpsk.RevertAllLine {
			t.Fatalf("line %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no revert request")
	}
	// The helper answers it: a WireGuard without key access refuses, which the relay ignores.
	v := loadEnrollVectors(t)
	answer, _, err := helperExchange(t, helperTestEnv(enrollRoot(t, v), &testWG{up: true}), []byte(pqpsk.RevertAllLine))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("unavailable") {
		t.Fatalf("answer %q: %v", answer, err)
	}
}

// TestPQRevertAllRetries: a helper that refuses (its lock is held) is asked again.
func TestPQRevertAllRetries(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "helper.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer func(a int, b time.Duration) { revertAllAttempts, revertAllBackoff = a, b }(revertAllAttempts, revertAllBackoff)
	revertAllAttempts, revertAllBackoff = 3, time.Millisecond
	served := make(chan int, 1)
	go func() {
		n := 0
		defer func() { served <- n }()
		for range 2 {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(conn).ReadString('\n')
			refusal := ""
			if n == 0 {
				refusal = "unavailable"
			}
			_, _ = conn.Write(pqpsk.EncodeHelperResponse(nil, refusal))
			conn.Close()
			n++
		}
	}()
	revertAllAtStartup(pqpsk.UnixHelper{Path: socket, Timeout: 5 * time.Second})
	if n := <-served; n != 2 {
		t.Fatalf("the helper was asked %d times, want 2", n)
	}
}

// TestPQRevertAllWithoutHelper: a relay with no helper socket (no installer) skips the startup revert at once.
func TestPQRevertAllWithoutHelper(t *testing.T) {
	defer func(a int, b time.Duration) { revertAllAttempts, revertAllBackoff = a, b }(revertAllAttempts, revertAllBackoff)
	revertAllAttempts, revertAllBackoff = 3, time.Hour
	done := make(chan struct{})
	go func() {
		revertAllAtStartup(pqpsk.UnixHelper{Path: filepath.Join(t.TempDir(), "missing.sock"), Timeout: time.Second})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the startup revert retried without a helper socket")
	}
}

// TestPQRevertAllLogs: a helper that answers a line it cannot read (the enrollment frame of a request it failed to
// read) or never answers is asked every attempt and logged once.
func TestPQRevertAllLogs(t *testing.T) {
	defer func(a int, b time.Duration) { revertAllAttempts, revertAllBackoff = a, b }(revertAllAttempts, revertAllBackoff)
	revertAllAttempts, revertAllBackoff = 3, time.Millisecond
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	for _, c := range []struct {
		name   string
		answer string // "" closes without answering
		asked  int
		logs   bool
	}{
		{"unreadable answer", `{"v":1,"ok":false,"error":"bad_request"}` + "\n", 3, true},
		{"silent helper", "", 3, true},
	} {
		logged.Reset()
		socket := filepath.Join(t.TempDir(), "helper.sock")
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		var asked atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				asked.Add(1)
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write([]byte(c.answer))
				conn.Close()
			}
		}()
		revertAllAtStartup(pqpsk.UnixHelper{Path: socket, Timeout: 2 * time.Second})
		ln.Close()
		if int(asked.Load()) != c.asked || strings.Contains(logged.String(), "restart wg-quick") != c.logs {
			t.Fatalf("%s: asked %d times, log %q", c.name, asked.Load(), logged.String())
		}
	}
}
