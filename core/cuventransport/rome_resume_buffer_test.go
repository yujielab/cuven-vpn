package cuventransport

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestRomeResumeBufferOption: a flow whose client has 3 MiB of the downlink unacknowledged when the connection is
// lost resumes with a resume buffer above that, as the default of 8 MiB is (every byte again, from the offset the
// client names), and cannot with 1 MiB, the default before the fieldlab's continuity cells 4a and 4b (a fast path, a
// slow reader) showed it too small.
func TestRomeResumeBufferOption(t *testing.T) {
	const size = 3 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i * 2654435761 >> 24)
	}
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
				_, _ = c.Write(content)
				_, _ = io.Copy(io.Discard, c) // open until the relay closes it
			}()
		}
	}()
	for _, tc := range []struct {
		name   string
		buffer int
		want   int
	}{
		{"1 MiB", 1 << 20, http.StatusGone},
		{"default 8 MiB", 0, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := newRomeUserKey(t)
			f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second, ResumeBuffer: tc.buffer}, u.line(""))
			c1 := f.dialQ(t)
			_, _, auth1, ticket, _ := openSessionQ(t, c1, u)
			req := flowRequest(ln.Addr().String(), auth1)
			req.Header.Set(rome.HeaderFlow, "7")
			flow1, rsp := c1.request(t, req)
			if rsp.StatusCode != http.StatusOK {
				t.Fatalf("flow %d", rsp.StatusCode)
			}
			// The client reads everything and acknowledges nothing (no ROME_FLOW_ACK), then loses the connection.
			if got := readFull(t, flow1, size); got != string(content) {
				t.Fatal("first download differs")
			}
			_ = c1.conn.CloseWithError(0x1, "lost")
			time.Sleep(100 * time.Millisecond)

			c2 := f.dialQ(t)
			auth2 := ticketValue(t, c2, ticket)
			if _, rsp := c2.request(t, sessionRequest(auth2)); rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "?1" {
				t.Fatalf("session resume: %d", rsp.StatusCode)
			}
			// As if the client had kept only the first 1000 bytes.
			req = flowRequest(ln.Addr().String(), auth2)
			req.Header.Set(rome.HeaderFlow, "7; o=1000")
			flow2, rsp := c2.request(t, req)
			if rsp.StatusCode != tc.want {
				t.Fatalf("flow resume: %d, want %d", rsp.StatusCode, tc.want)
			}
			if tc.want != http.StatusOK {
				return
			}
			rest := make([]byte, size-1000)
			if _, err := io.ReadFull(flow2, rest); err != nil || !bytes.Equal(rest, content[1000:]) {
				t.Fatalf("resent bytes differ (%v)", err)
			}
		})
	}
}
