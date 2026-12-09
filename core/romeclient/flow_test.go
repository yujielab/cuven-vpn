package romeclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// startSession starts a session on carrier c and returns it with its session stream (server side).
func startSession(t *testing.T, cfg Config, c *fakeCarrier) (*Session, *fakeStream) {
	t.Helper()
	withFakeDial(t, c)
	s := New(cfg)
	t.Cleanup(func() { _ = s.Close() })
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }() // the session stream's uplink (acks, pings)
	waitInstalled(t, s)
	return s, ctrl
}

// waitInstalled waits for the session's attachment: with pipelining (built in) Start returns once the session
// request is written, before the 200 installs it.
func waitInstalled(t *testing.T, s *Session) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; {
		s.mu.Lock()
		a := s.att
		s.mu.Unlock()
		if a != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("not installed")
		}
		time.Sleep(time.Millisecond)
	}
}

// R2: a flow carries bytes both ways with optimistic data, half-closes become FINs, and the flow is forgotten once
// both directions ended.
func TestFlowDataAndHalfClose(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	s, ctrl := startSession(t, Config{Link: link}, c)
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str := <-c.opened
	if str.req.Host != "198.51.100.9:443" || len(str.req.Header[rome.HeaderFlow]) == 0 ||
		str.req.Header.Get("Authorization") == "" {
		t.Fatalf("flow request %v %v", str.req.Host, str.req.Header)
	}
	if _, err := strconv.ParseUint(str.req.Header[rome.HeaderFlow][0], 10, 64); err != nil {
		t.Fatalf("rome-flow %q", str.req.Header[rome.HeaderFlow])
	}
	up := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(str.upR); up <- b }()
	if _, err := conn.Write([]byte("hello")); err != nil { // optimistic: before the 200
		t.Fatal(err)
	}
	answer(str, http.StatusOK)
	go func() { _, _ = str.downW.Write([]byte("world")); _ = str.downW.Close() }()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "world" {
		t.Fatalf("downlink %q %v", got, err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b := <-up; !bytes.Equal(b, []byte("hello")) {
		t.Fatalf("uplink %q", b)
	}
	// The flow ends once the server acknowledged the uplink (review O), as a server's ROME_FLOW_ACK does.
	fh, _ := strconv.ParseUint(str.req.Header[rome.HeaderFlow][0], 10, 64)
	if _, err := ctrl.downW.Write(rome.AppendFlowAcks(nil, []rome.FlowAck{{FlowID: fh, Received: 5}})); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.Stats().ActiveFlows != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := s.Stats().ActiveFlows; n != 0 {
		t.Fatalf("%d flows still active", n)
	}
}

// R2: with DialFirst a refusal is OpenTCP's error (the netstack resets the device's connection).
func TestFlowDialFirstRefused(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	s, _ := startSession(t, Config{Link: link, DialFirst: true}, c)
	errs := make(chan error, 1)
	go func() { _, err := s.OpenTCP(context.Background(), "198.51.100.9:25"); errs <- err }()
	str := <-c.opened
	str.response <- &http.Response{StatusCode: http.StatusForbidden,
		Header: http.Header{"Proxy-Status": {rome.ProxyStatus(rome.ErrProhibited)}}}
	start := time.Now()
	if err := <-errs; err == nil {
		t.Fatal("a refused flow opened")
	}
	// R3: a refusal on a live connection resets at once, without connLostGrace's wait.
	if d := time.Since(start); d > connLostGrace/5 {
		t.Fatalf("the refusal took %v", d)
	}
	if n := s.Stats().ActiveFlows; n != 0 {
		t.Fatalf("%d flows left", n)
	}
}

// R2 with the stub resume buffer (S1 pending): a lost connection resets the flow and counts it lost.
func TestFlowResetOnLossWithoutResumeBuffer(t *testing.T) {
	saved := newResumeBuffer // S1 installs the real buffer: pin the stub here
	newResumeBuffer = func(*Session) resumeBuffer { return &noResume{} }
	t.Cleanup(func() { newResumeBuffer = saved })
	link, _ := testLink(t)
	c, next := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, c, next)
	s := New(Config{Link: link})
	t.Cleanup(func() { _ = s.Close() })
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str := <-c.opened
	answer(str, http.StatusOK)
	_ = c.Close() // the connection is lost
	ctrl2 := <-next.opened
	resumed := http.Header{}
	resumed.Set(rome.HeaderResumed, "?1") // canonical, as a received response's header is
	ctrl2.response <- &http.Response{StatusCode: http.StatusOK, Header: resumed}
	go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
	if _, err := io.ReadAll(conn); err == nil {
		t.Fatal("the flow survived without a resume buffer")
	}
	deadline := time.Now().Add(2 * time.Second)
	for (s.Stats().FlowsLost == 0 || s.Stats().Resumed == 0) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if st := s.Stats(); st.FlowsLost != 1 || st.Resumed != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// Flow IDs above rome.MaxFlowID are reserved: the session ends instead of handing one out (R3 NIT).
func TestFlowIDsSpentEndSession(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	s, _ := startSession(t, Config{Link: link}, c)
	s.nextFlow.Store(rome.MaxFlowID)
	if _, err := s.OpenTCP(context.Background(), "198.51.100.9:443"); err == nil {
		t.Fatal("a flow opened past MaxFlowID")
	}
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("the session did not end")
	}
}
