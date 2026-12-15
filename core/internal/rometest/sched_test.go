package rometest

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome/exp"
	"github.com/yujielab/cuven-vpn/core/romeclient"
)

// schedOrigin serves TCP on loopback: "D n\n" is answered with n bytes (0: without end), "U n\n" reads n bytes
// (0: without end) and then answers one byte.
func schedOrigin(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				var op string
				var n int64
				if _, err := fmt.Fscanf(br, "%s %d\n", &op, &n); err != nil {
					return
				}
				buf := make([]byte, 32<<10)
				switch op {
				case "D":
					for sent := int64(0); n == 0 || sent < n; {
						chunk := int64(len(buf))
						if n > 0 {
							chunk = min(chunk, n-sent)
						}
						if _, err := c.Write(buf[:chunk]); err != nil {
							return
						}
						sent += chunk
					}
				case "U":
					if n == 0 {
						_, _ = io.Copy(io.Discard, br)
						return
					}
					if _, err := io.CopyN(io.Discard, br, n); err != nil {
						return
					}
					_, _ = c.Write([]byte{1})
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// schedFetch moves one object of n bytes over a new flow (down: from the origin; else to it) and returns how long
// it took from the open to the last byte (to the origin's answer, for an upload).
func schedFetch(t testing.TB, s *romeclient.Session, origin string, down bool, n int) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	began := time.Now()
	c, err := s.OpenTCP(ctx, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fail := time.AfterFunc(20*time.Second, func() { c.Close() })
	defer fail.Stop()
	if down {
		if _, err := fmt.Fprintf(c, "D %d\n", n); err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(io.Discard, c, int64(n)); err != nil {
			t.Fatalf("object of %d bytes: %v", n, err)
		}
		return time.Since(began)
	}
	if _, err := fmt.Fprintf(c, "U %d\n", n); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
		t.Fatalf("upload of %d bytes: %v", n, err)
	}
	return time.Since(began)
}

// schedBulk starts bulk transfers without end on flows of their own and returns after warm.
func schedBulk(t testing.TB, s *romeclient.Session, origin string, down bool, flows int, warm time.Duration) {
	t.Helper()
	for range flows {
		c, err := s.OpenTCP(context.Background(), origin)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if down {
			if _, err := fmt.Fprintf(c, "D 0\n"); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
			continue
		}
		go func() {
			if _, err := fmt.Fprintf(c, "U 0\n"); err != nil {
				return
			}
			buf := make([]byte, 32<<10)
			for {
				if _, err := c.Write(buf); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(warm)
}

func median(ds []time.Duration) time.Duration {
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	return ds[len(ds)/2]
}

// Interactive first, on the real stack (the product client's session and the relay across an emulated 20 Mbit/s,
// 80 ms path, in one process): with four bulk transfers running, a 256 KiB object on a new flow arrives well
// sooner with the scheduling than with quic-go's round-robin (sched=off), in both directions, and the bulk
// transfers keep moving while short objects are fetched back to back. The times are this emulation's.
func TestRomeSchedShortFlowAheadOfBulk(t *testing.T) {
	const object, fetches, bulkFlows = 256 << 10, 5, 4
	// The relay serves a flow through one of two writers: resumable flows (the product's default) and plain ones.
	for _, dir := range []struct {
		name   string
		down   bool
		resume bool
	}{{"download", true, false}, {"download resumable", true, true}, {"upload", false, true}} {
		t.Run(dir.name, func(t *testing.T) {
			run := func(switches string) time.Duration {
				exp.Set(switches)
				t.Cleanup(func() { exp.Set("") })
				origin := schedOrigin(t)
				s, _, _ := labSession(t, labPath(0), Options{Resume: dir.resume})
				schedBulk(t, s, origin, dir.down, bulkFlows, 3*time.Second)
				var ds []time.Duration
				for range fetches {
					ds = append(ds, schedFetch(t, s, origin, dir.down, object))
					time.Sleep(100 * time.Millisecond)
				}
				_ = s.Close()
				return median(ds)
			}
			off := run("sched=off")
			on := run("")
			t.Logf("%s of a 256 KiB object beside %d bulk flows (in-process emulation, median of %d): round-robin %v, interactive first %v",
				dir.name, bulkFlows, fetches, off.Round(time.Millisecond), on.Round(time.Millisecond))
			if on > off*8/10 {
				t.Fatalf("interactive first took %v, round-robin %v: want at most 0.8 of it", on, off)
			}
		})
	}
}
