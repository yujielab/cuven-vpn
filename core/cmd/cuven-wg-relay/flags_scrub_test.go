package main

import (
	"bufio"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/pqpsk"
)

// TestPeerScrubFlag: off by default; with -peer-scrub the relay asks the helper on its socket at once and then every
// period; without -https3 or without a helper socket the flag is an error.
func TestPeerScrubFlag(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "helper.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var asked atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadString('\n')
			if line == pqpsk.PeerScrubLine {
				asked.Add(1)
			}
			_, _ = conn.Write(pqpsk.EncodeHelperResponse(nil, ""))
			conn.Close()
		}
	}()
	defer func(p time.Duration) { scrubEvery = p }(scrubEvery)
	scrubEvery = 20 * time.Millisecond
	opts, err := parseFlags([]string{"-https3", "-pq-psk-socket", socket}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.extensions.apply(true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if asked.Load() != 0 {
		t.Fatal("the relay scrubbed without -peer-scrub")
	}
	opts, err = parseFlags([]string{"-https3", "-pq-psk-socket", socket, "-peer-scrub"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.extensions.apply(true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for asked.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if asked.Load() < 3 {
		t.Fatalf("the helper was asked %d times", asked.Load())
	}
	for _, c := range []struct {
		args  []string
		https bool
		want  string
	}{
		{[]string{"-peer-scrub", "-pq-psk-socket", socket}, false, "requires -https3"},
		{[]string{"-https3", "-peer-scrub", "-pq-psk-socket", filepath.Join(t.TempDir(), "none.sock")}, true, "needs the enrollment helper"},
	} {
		opts, err := parseFlags(c.args, io.Discard)
		if err == nil {
			_, err = opts.extensions.apply(c.https)
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: %v", c.args, err)
		}
	}
}

// TestHelperPeerScrubFrame: the helper answers PeerScrubLine; a WireGuard that cannot remove peers refuses, and the
// helper writes nothing to its journal on success.
func TestHelperPeerScrubFrame(t *testing.T) {
	v := loadEnrollVectors(t)
	answer, journal, err := helperExchange(t, helperTestEnv(enrollRoot(t, v), &testWG{up: true}), []byte(pqpsk.PeerScrubLine))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pqpsk.ParseHelperResponse([]byte(answer)); err != pqpsk.Refusal("unavailable") {
		t.Fatalf("answer %q: %v", answer, err)
	}
	// The failure is logged at warning, so it passes --peer-scrub's LogLevelMax=notice (R1).
	if journal != journalWarning+"peer scrub failed\n" {
		t.Fatalf("journal %q", journal)
	}
}
