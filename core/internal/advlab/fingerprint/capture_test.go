//go:build advlab

package fingerprint

import (
	"context"
	"os"
	"strconv"
	"testing"
)

// TestCaptureChromiumQUIC records Chromium's first QUIC flights into the file
// CUVEN_CAPTURE names (count: CUVEN_CAPTURE_N, default 60). It runs only when
// asked: captures are made on purpose, from the container's Chromium, on
// loopback, to relay.test.
func TestCaptureChromiumQUIC(t *testing.T) {
	path := os.Getenv("CUVEN_CAPTURE")
	if path == "" {
		t.Skip("set CUVEN_CAPTURE to record")
	}
	n := 60
	if v, err := strconv.Atoi(os.Getenv("CUVEN_CAPTURE_N")); err == nil {
		n = v
	}
	binary := ChromiumBinary()
	version, err := ChromiumVersion(binary)
	if err != nil {
		t.Fatal(err)
	}
	var flights [][][]byte
	for i := 0; i < n; i++ {
		d, err := CaptureChromiumQUIC(context.Background(), binary)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		flights = append(flights, d)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	note := "first QUIC flights (client Initials only) of " + strconv.Itoa(n) + " fresh-profile headless runs to https://relay.test/ on loopback; nothing answered"
	if err := WriteCaptures(f, version, note, flights); err != nil {
		t.Fatal(err)
	}
}
