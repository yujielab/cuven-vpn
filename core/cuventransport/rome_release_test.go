package cuventransport

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// helloSource accepts connections, sends "hello" and its FIN, and reads until the peer closes.
func helloSource(t *testing.T) string {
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
				_, _ = c.Write([]byte("hello"))
				_ = c.(*net.TCPConn).CloseWrite()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func resumableFlows(s *RomeServer) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, sess := range s.sessions {
		sess.mu.Lock()
		n += len(sess.tcp)
		sess.mu.Unlock()
	}
	return n
}

// TestRomeFinishedFlowReleasedWithoutLastAck: a resumable flow that ended both ways, whose client never sends its
// last ROME_FLOW_ACK, keeps its buffer for the linger and is then released (it held the destination connection, the
// buffer and a slot of the user's flow limit until the session ended).
func TestRomeFinishedFlowReleasedWithoutLastAck(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second, finishLinger: 600 * time.Millisecond}, u.line(""))
	c := f.dialQ(t)
	_, _, auth, _, _ := openSessionQ(t, c, u)
	req := flowRequest(helloSource(t), auth)
	req.Header.Set(rome.HeaderFlow, "3")
	flow, rsp := c.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	if got, err := io.ReadAll(flow); err != nil || string(got) != "hello" {
		t.Fatalf("downlink %q %v", got, err)
	}
	_ = flow.Close() // the client's FIN; no acknowledgement follows
	time.Sleep(200 * time.Millisecond)
	if n := resumableFlows(f.server); n != 1 {
		t.Fatalf("%d flows kept 200 ms after the end, want 1 (the linger is 600 ms)", n)
	}
	deadline := time.Now().Add(5 * time.Second)
	for resumableFlows(f.server) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the finished flow was not released")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
