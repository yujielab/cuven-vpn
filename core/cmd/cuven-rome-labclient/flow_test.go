package main

import (
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// TestResumeWithASlowReader loses the connection while the downlink pump holds bytes the local reader has not taken
// (the fieldlab's continuity cell 4b: a reader slower than the path). The resume must name an offset that covers
// those bytes, and bytes the old stream still yields afterwards must not reach the reader: before the fix the flow
// asked for the held bytes again and the reader got them twice.
func TestResumeWithASlowReader(t *testing.T) {
	c := &client{opts: options{resume: true}, flows: map[uint64]*flow{}, ackNow: make(chan struct{}, 1)}
	c.cond = sync.NewCond(&c.mu)
	local, reader := net.Pipe() // unbuffered: a write blocks until the reader reads
	defer reader.Close()
	oldR, oldW := io.Pipe()
	old := &stream{r: oldR, w: nopWriteCloser{}, rsp: make(chan response, 1)}
	oldAtt := &attachment{c: &fakeConn{}, dead: make(chan struct{})}
	f := &flow{c: c, id: 4, target: "example.test:443", local: local, resumable: true, str: old, att: oldAtt, writable: true, active: true}
	f.cnd = sync.NewCond(&f.mu)
	c.flows[f.id] = f
	go f.pumpDown()

	if _, err := oldW.Write([]byte("0123456789")); err != nil { // returns once the pump has read it
		t.Fatal(err)
	}
	for range 500 { // until the pump has counted what it read
		f.mu.Lock()
		counted := f.recv == 10
		f.mu.Unlock()
		if counted {
			break
		}
		time.Sleep(time.Millisecond)
	}
	// The pump now blocks writing to the reader. The connection dies; the resume starts.
	oldAtt.kill()
	newR, newW := io.Pipe()
	offset := make(chan uint64, 1)
	next := &attachment{dead: make(chan struct{}), c: &fakeConn{openFn: func(req *http.Request) (*stream, error) {
		value := ""
		for name, v := range req.Header { // the client sets lower-case names, as HTTP/2 and HTTP/3 send them
			if http.CanonicalHeaderKey(name) == http.CanonicalHeaderKey(rome.HeaderFlow) {
				value = v[0]
			}
		}
		fh, err := rome.ParseFlowHeader(value)
		if err != nil || !fh.Resume {
			t.Errorf("resume request's rome-flow: %q", value)
		}
		offset <- fh.Offset
		s := &stream{r: newR, w: nopWriteCloser{}, rsp: make(chan response, 1)}
		h := http.Header{}
		h.Set(rome.HeaderFlow, rome.FlowHeader{ID: 4, Offset: 0, Resume: true}.String())
		s.rsp <- response{rsp: &http.Response{StatusCode: http.StatusOK, Header: h}}
		return s, nil
	}}}
	resumed := make(chan struct{})
	go func() { f.reattach(next, 2); close(resumed) }()
	select {
	case got := <-offset:
		if got != 10 {
			t.Fatalf("the resume names offset %d; the client holds 10 bytes", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no resume request")
	}
	<-resumed
	// The old stream yields more after the resume took its offset: the server sends these again on the new stream.
	go func() { _, _ = oldW.Write([]byte("STALE")); oldW.CloseWithError(io.ErrClosedPipe) }()
	go func() { _, _ = newW.Write([]byte("abcdef")); newW.Close() }()
	got := make([]byte, 16)
	_ = reader.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(reader, got); err != nil || string(got) != "0123456789abcdef" {
		t.Fatalf("the reader got %q (%v), want %q", got, err, "0123456789abcdef")
	}
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(b []byte) (int, error) { return len(b), nil }
func (nopWriteCloser) Close() error                { return nil }
