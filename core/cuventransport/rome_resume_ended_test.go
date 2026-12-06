package cuventransport

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestRomeResumeAfterTheDestinationEnded: the destination's end went out on a stream the client never read (the
// connection was lost); the resumed stream carries the bytes again and the end after them.
func TestRomeResumeAfterTheDestinationEnded(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second}, u.line(""))
	source := helloSource(t)
	c1 := f.dialQ(t)
	_, _, auth1, ticket, _ := openSessionQ(t, c1, u)
	req := flowRequest(source, auth1)
	req.Header.Set(rome.HeaderFlow, "3")
	if _, rsp := c1.request(t, req); rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	time.Sleep(200 * time.Millisecond) // the relay has sent "hello" and the end
	_ = c1.conn.CloseWithError(0x1, "lost")
	time.Sleep(100 * time.Millisecond)

	c2 := f.dialQ(t)
	auth2 := ticketValue(t, c2, ticket)
	if _, rsp := c2.request(t, sessionRequest(auth2)); rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "?1" {
		t.Fatalf("session resume: %d", rsp.StatusCode)
	}
	req = flowRequest(source, auth2)
	req.Header.Set(rome.HeaderFlow, "3; o=0")
	flow2, rsp := c2.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow resume %d", rsp.StatusCode)
	}
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(flow2)
		done <- result{data, err}
	}()
	select {
	case r := <-done:
		if r.err != nil || string(r.data) != "hello" {
			t.Fatalf("resumed downlink %q %v", r.data, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the resumed stream did not carry the destination's end")
	}
}

// TestRomeResumeWithEveryByteButNotTheEnd: the client took every byte of a flow whose destination had ended, and lost
// the connection before the end reached it; resuming from the last byte gets 200 and the end.
func TestRomeResumeWithEveryByteButNotTheEnd(t *testing.T) {
	u := newRomeUserKey(t)
	f := startRomeRelay(t, RomeOptions{AllowPrivate: true, ResumeGrace: 5 * time.Second}, u.line(""))
	source := helloSource(t)
	c1 := f.dialQ(t)
	_, _, auth1, ticket, _ := openSessionQ(t, c1, u)
	req := flowRequest(source, auth1)
	req.Header.Set(rome.HeaderFlow, "3")
	flow1, rsp := c1.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow %d", rsp.StatusCode)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(flow1, got); err != nil || string(got) != "hello" {
		t.Fatalf("downlink %q %v", got, err)
	}
	_ = c1.conn.CloseWithError(0x1, "lost") // the end is not read
	time.Sleep(100 * time.Millisecond)

	c2 := f.dialQ(t)
	auth2 := ticketValue(t, c2, ticket)
	if _, rsp := c2.request(t, sessionRequest(auth2)); rsp.StatusCode != http.StatusOK || rsp.Header.Get(rome.HeaderResumed) != "?1" {
		t.Fatalf("session resume: %d", rsp.StatusCode)
	}
	req = flowRequest(source, auth2)
	req.Header.Set(rome.HeaderFlow, "3; o=5")
	flow2, rsp := c2.request(t, req)
	if rsp.StatusCode != http.StatusOK {
		t.Fatalf("flow resume from the last byte: %d", rsp.StatusCode)
	}
	done := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(flow2)
		done <- data
	}()
	select {
	case data := <-done:
		if len(data) != 0 {
			t.Fatalf("resumed downlink %q, want only the end", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the resumed stream did not carry the destination's end")
	}
}
