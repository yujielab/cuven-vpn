package romeclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

var errCut = errors.New("connection cut")

// S1: a flow carried across a lost connection is byte-exact both ways. The uplink is resent from the server's
// received offset out of the resume buffer, the downlink re-requested from the client's. Nothing is lost or
// duplicated. The cut falls mid-transfer in both directions, after a partial ROME_FLOW_ACK.
func TestFlowResumeByteExact(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3} {
		r := rand.New(rand.NewPCG(seed, 9))
		up, down := make([]byte, 200<<10), make([]byte, 150<<10)
		for i := range up {
			up[i] = byte(r.Uint32())
		}
		for i := range down {
			down[i] = byte(r.Uint32())
		}
		cutUp, cutDown := 40<<10+r.IntN(60<<10), 30<<10+r.IntN(60<<10)
		resumeByteExact(t, up, down, cutUp, cutDown)
	}
}

func resumeByteExact(t *testing.T, up, down []byte, cutUp, cutDown int) {
	link, _ := testLink(t)
	c, next := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, c, next)
	s := New(Config{Link: link})
	defer s.Close()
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
	fh, err := rome.ParseFlowHeader(str.req.Header[rome.HeaderFlow][0])
	if err != nil {
		t.Fatal(err)
	}
	answer(str, http.StatusOK)

	// The device: writes the whole uplink, then half-closes; reads the whole downlink.
	wrote := make(chan error, 1)
	go func() {
		for b := up; len(b) > 0; {
			n := min(len(b), 1+rand.IntN(8<<10))
			if _, err := conn.Write(b[:n]); err != nil {
				wrote <- err
				return
			}
			b = b[n:]
		}
		wrote <- conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	read := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(conn); read <- b }()

	// The server, first connection: a part of each direction, a partial ack, then the cut.
	got1 := make([]byte, cutUp)
	if _, err := io.ReadFull(str.upR, got1); err != nil {
		t.Fatal(err)
	}
	if _, err := str.downW.Write(down[:cutDown]); err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.downW.Write(rome.AppendFlowAcks(nil, []rome.FlowAck{{FlowID: fh.ID, Received: uint64(cutUp / 2)}})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // the ack reaches the flow before the cut
	_ = c.Close()
	str.upR.CloseWithError(errCut)
	str.downW.CloseWithError(errCut)
	ctrl.downW.CloseWithError(errCut)

	// Second connection: the resumed session, then the flow's resume request.
	ctrl2 := <-next.opened
	resumed := http.Header{}
	resumed.Set(rome.HeaderResumed, "?1")
	ctrl2.response <- &http.Response{StatusCode: http.StatusOK, Header: resumed}
	go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
	var str2 *fakeStream
	select {
	case str2 = <-next.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no resume request")
	}
	fh2, err := rome.ParseFlowHeader(str2.req.Header[rome.HeaderFlow][0])
	if err != nil || !fh2.Resume || fh2.ID != fh.ID {
		t.Fatalf("resume header %+v %v", fh2, err)
	}
	if fh2.Offset != uint64(cutDown) {
		t.Fatalf("client asks the downlink from %d, it received %d", fh2.Offset, cutDown)
	}
	h := http.Header{}
	h.Set(rome.HeaderFlow, rome.FlowHeader{ID: fh.ID, Offset: uint64(cutUp), Resume: true}.String()) // canonical, as received
	str2.response <- &http.Response{StatusCode: http.StatusOK, Header: h}
	go func() { _, _ = str2.downW.Write(down[fh2.Offset:]); _ = str2.downW.Close() }()
	rest, err := io.ReadAll(str2.upR)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatalf("device write: %v", err)
	}
	if all := append(got1, rest...); !bytes.Equal(all, up) {
		t.Fatalf("uplink: %d bytes arrived of %d, equal prefix %d", len(all), len(up), commonPrefix(all, up))
	}
	if b := <-read; !bytes.Equal(b, down) {
		t.Fatalf("downlink: %d bytes of %d, equal prefix %d", len(b), len(down), commonPrefix(b, down))
	}
	if st := s.Stats(); st.FlowsResumed != 1 || st.FlowsLost != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func commonPrefix(a, b []byte) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return n
}

// S1: a flow whose unacknowledged uplink exceeded its cap is not resumable. On a lost connection it is reset and
// counted lost, while the session itself resumes.
func TestFlowOverCapNotResumed(t *testing.T) {
	link, _ := testLink(t)
	c, next := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, c, next)
	s := New(Config{Link: link})
	defer s.Close()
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
	go func() { _, _ = io.Copy(io.Discard, str.upR) }() // the server reads but never acknowledges
	if _, err := conn.Write(make([]byte, maxSendBufferPerFlow+1)); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	str.upR.CloseWithError(errCut)
	str.downW.CloseWithError(errCut)
	ctrl.downW.CloseWithError(errCut)
	ctrl2 := <-next.opened
	resumed := http.Header{}
	resumed.Set(rome.HeaderResumed, "?1")
	ctrl2.response <- &http.Response{StatusCode: http.StatusOK, Header: resumed}
	go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
	if _, err := io.ReadAll(conn); err == nil {
		t.Fatal("a flow over its cap survived the cut")
	}
	deadline := time.Now().Add(2 * time.Second)
	for st := s.Stats(); (st.FlowsLost == 0 || st.Resumed == 0) && time.Now().Before(deadline); st = s.Stats() {
		time.Sleep(5 * time.Millisecond)
	}
	if st := s.Stats(); st.FlowsLost != 1 || st.Resumed != 1 || s.resumeBytes.Load() != 0 {
		t.Fatalf("stats %+v, kept bytes %d", st, s.resumeBytes.Load())
	}
}
