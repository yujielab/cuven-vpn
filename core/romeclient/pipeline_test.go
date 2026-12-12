package romeclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// withExp names the experiment switches for one test.
func withExp(t *testing.T, csv string) {
	t.Helper()
	exp.Set(csv)
	t.Cleanup(func() { exp.Set("") })
}

// tap reads a fake stream's uplink as the server would.
type tap struct {
	t   *testing.T
	ch  chan []byte
	buf []byte
}

func newTap(t *testing.T, s *fakeStream) *tap {
	p := &tap{t: t, ch: make(chan []byte, 64)}
	go func() {
		defer close(p.ch)
		for {
			b := make([]byte, 4096)
			n, err := s.upR.Read(b)
			if n > 0 {
				p.ch <- b[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	return p
}

// expect returns the next n uplink bytes.
func (p *tap) expect(n int) []byte {
	p.t.Helper()
	deadline := time.After(5 * time.Second)
	for len(p.buf) < n {
		select {
		case b, ok := <-p.ch:
			if !ok {
				p.t.Fatalf("the uplink ended after %d of %d bytes", len(p.buf), n)
			}
			p.buf = append(p.buf, b...)
		case <-deadline:
			p.t.Fatalf("the uplink has %d of %d bytes", len(p.buf), n)
		}
	}
	out := p.buf[:n]
	p.buf = p.buf[n:]
	return out
}

// quiet fails when an uplink byte arrives within d.
func (p *tap) quiet(d time.Duration) {
	p.t.Helper()
	if len(p.buf) > 0 {
		p.t.Fatalf("%d uplink bytes that should have waited", len(p.buf))
	}
	select {
	case b, ok := <-p.ch:
		if ok {
			p.t.Fatalf("%d uplink bytes that should have waited: %q", len(b), b)
		}
	case <-time.After(d):
	}
}

// fakeHello is a TLS record holding a ClientHello of 60 bytes.
func fakeHello() []byte {
	b := append([]byte{0x16, 3, 1, 0, 64, 0x01, 0, 0, 60}, make([]byte, 60)...)
	for i := 9; i < len(b); i++ {
		b[i] = byte(i)
	}
	return b
}

func nextStream(t *testing.T, c *fakeCarrier) *fakeStream {
	t.Helper()
	select {
	case s := <-c.opened:
		return s
	case <-time.After(5 * time.Second):
		t.Fatal("no request")
		return nil
	}
}

func readErr(t *testing.T, conn net.Conn) error {
	t.Helper()
	got := make(chan error, 1)
	go func() { _, err := conn.Read(make([]byte, 1)); got <- err }()
	select {
	case err := <-got:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("the flow's Read did not return")
		return nil
	}
}

// Built in (the safe subset of early flows), never in 高安全模式; with builtin=off Start waits for the 200 as before.
func TestPipelineSwitches(t *testing.T) {
	link, _ := testLink(t)
	if s := New(Config{Link: link, AllowEarly: true}); !s.pipeline || s.earlyFlows != earlySafe {
		t.Fatal("not built in")
	}
	withExp(t, "builtin=off")
	if s := New(Config{Link: link, AllowEarly: true}); s.pipeline || s.earlyFlows != earlyOff {
		t.Fatal("on with builtin=off")
	}
	withExp(t, "pipeline,early-flows")
	if s := New(Config{Link: link, AllowEarly: true}); !s.pipeline || s.earlyFlows != earlySafe {
		t.Fatal("off with the switches")
	}
	if s := New(Config{Link: link, AllowEarly: true, HighSecurity: true}); s.pipeline || s.earlyFlows != earlyOff {
		t.Fatal("on in 高安全模式")
	}
	if s := New(Config{Link: link}); s.earlyFlows != earlyOff {
		t.Fatal("early flows without AllowEarly")
	}
	exp.Set("early-flows=any")
	if s := New(Config{Link: link, AllowEarly: true}); !s.pipeline || s.earlyFlows != earlyAny {
		t.Fatal("early-flows=any")
	}
}

// pipeline: Start returns once the session request is written; a flow's request and first bytes follow it before the
// session's 200, and nothing the flow receives reaches the device before that 200.
func TestPipelineFlowFollowsSessionRequest(t *testing.T) {
	withExp(t, "pipeline")
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	defer s.Close()
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctrl := nextStream(t, c)
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:80")
	if err != nil {
		t.Fatal(err)
	}
	str := nextStream(t, c)
	if str.req.Header.Get("Authorization") != ctrl.req.Header.Get("Authorization") {
		t.Fatal("the flow request carries another authorization value than the session request")
	}
	up := newTap(t, str)
	go func() { _, _ = conn.Write([]byte("GET 1\n")) }()
	if got := up.expect(6); string(got) != "GET 1\n" {
		t.Fatalf("uplink %q", got)
	}
	answer(str, http.StatusOK)
	go func() { _, _ = str.downW.Write([]byte("x")) }()
	read := make(chan error, 1)
	go func() { _, err := io.ReadFull(conn, make([]byte, 1)); read <- err }()
	select {
	case <-read:
		t.Fatal("the flow was readable before the session's 200")
	case <-time.After(100 * time.Millisecond):
	}
	answer(ctrl, http.StatusOK)
	select {
	case err := <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the flow did not become readable after the session's 200")
	}
	if st := s.Stats(); st.Carrier != CarrierT || st.FlowsLost != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// pipeline: a refused session ends the session and fails the flows that followed its request.
func TestPipelineRefusedSessionFailsFlows(t *testing.T) {
	withExp(t, "pipeline")
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	defer s.Close()
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctrl := nextStream(t, c)
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str := nextStream(t, c)
	up := newTap(t, str)
	go func() { _, _ = conn.Write(fakeHello()) }()
	up.expect(len(fakeHello()))
	answer(str, http.StatusNotFound) // the website's answer, as the session request gets
	answer(ctrl, http.StatusNotFound)
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the refused session did not end")
	}
	if !errors.Is(s.Err(), ErrRefused) {
		t.Fatalf("session error %v", s.Err())
	}
	if err := readErr(t, conn); err == nil || err == io.EOF {
		t.Fatalf("the flow of a refused session read %v", err)
	}
	select {
	case <-c.Done():
	case <-time.After(time.Second):
		t.Fatal("the refused connection stayed open")
	}
}

// pipeline: a spent ticket's connection is given up for a key login. The flow that had sent only a TLS ClientHello
// is asked for again there with the same bytes; the flow that had sent anything else is reset, never sent twice.
func TestPipelineSpentTicketRestartsOnlyHello(t *testing.T) {
	withExp(t, "pipeline")
	link, _ := testLink(t)
	first, second := newFakeCarrier(), newFakeCarrier()
	withFakeDial(t, first, second)
	store := &recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("spent")}}
	s := New(Config{Link: link, Tickets: store})
	defer s.Close()
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctrl := nextStream(t, first)
	tlsFlow, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str1 := nextStream(t, first)
	plain, err := s.OpenTCP(context.Background(), "198.51.100.9:80")
	if err != nil {
		t.Fatal(err)
	}
	str2 := nextStream(t, first)
	up1, up2 := newTap(t, str1), newTap(t, str2)
	post := []byte("POST /pay HTTP/1.1\r\n\r\n")
	go func() { _, _ = tlsFlow.Write(fakeHello()) }()
	go func() { _, _ = plain.Write(post) }()
	up1.expect(len(fakeHello()))
	up2.expect(len(post))
	// The flows count what they wrote once their stream's Write returns: until then the plaintext flow looks as if
	// it had sent nothing (restartable). Wait for that before the refusal, or a loaded machine restarts it too.
	waitWrote(t, tlsFlow, len(fakeHello()))
	waitWrote(t, plain, len(post))
	answer(ctrl, http.StatusNotFound)

	ctrl2 := nextStream(t, second)
	if a, _ := rome.ParseAuthorization(ctrl2.req.Header.Get("Authorization")); a.Type != rome.AuthKey {
		t.Fatalf("retry login type %d, want the key", a.Type)
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
	answer(ctrl2, http.StatusOK)
	again := nextStream(t, second)
	if again.req.Host != "198.51.100.9:443" || again.req.Header.Get(rome.HeaderFlow) != str1.req.Header.Get(rome.HeaderFlow) {
		t.Fatalf("restarted request %q %q", again.req.Host, again.req.Header.Get(rome.HeaderFlow))
	}
	if got := newTap(t, again).expect(len(fakeHello())); !bytes.Equal(got, fakeHello()) {
		t.Fatal("the restarted flow did not send its ClientHello again")
	}
	answer(again, http.StatusOK)
	go func() { _, _ = again.downW.Write([]byte("s")) }()
	if _, err := io.ReadFull(tlsFlow, make([]byte, 1)); err != nil {
		t.Fatalf("the restarted flow: %v", err)
	}
	if err := readErr(t, plain); err == nil || err == io.EOF {
		t.Fatalf("the plaintext flow read %v", err)
	}
	select {
	case extra := <-second.opened:
		t.Fatalf("a second request on the new connection: %s", extra.req.Host)
	case <-time.After(200 * time.Millisecond):
	}
	if st := s.Stats(); st.FlowsLost != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// waitWrote waits until the flow c has written n bytes to its stream.
func waitWrote(t *testing.T, c net.Conn, n int) {
	t.Helper()
	f := c.(*flow)
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		wrote := f.wrote
		f.mu.Unlock()
		if wrote >= uint64(n) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the flow wrote %d of %d bytes", wrote, n)
		}
		time.Sleep(time.Millisecond)
	}
}

// earlySession starts a session whose session request goes in 0-RTT on c.
func earlySession(t *testing.T, c Carrier, more ...*fakeCarrier) *Session {
	t.Helper()
	link, _ := testLink(t)
	saved := dialRace
	first := true
	dialRace = func(context.Context, *Config, tls.ClientSessionCache, *EarlyState) (Carrier, error) {
		if first {
			first = false
			return c, nil
		}
		if len(more) == 0 {
			return nil, errors.New("no more carriers")
		}
		next := more[0]
		more = more[1:]
		return next, nil
	}
	t.Cleanup(func() { dialRace = saved })
	store := &earlyTickets{recordingTickets{pending: &rome.TicketCapsule{Ticket: []byte("t")}}}
	s := New(Config{Link: link, Tickets: store, AllowEarly: true})
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

// early-flows: in the 0-RTT flight a flow sends its CONNECT and a TLS ClientHello, nothing else. The bytes behind the
// hello and a plaintext flow's bytes wait for the verified handshake and the session's 200.
func TestEarlyFlowsSendOnlyHelloEarly(t *testing.T) {
	withExp(t, "early-flows")
	ec := &earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}
	s := earlySession(t, earlyQ{ec})
	ctrl := nextStream(t, ec.fakeCarrier)
	if a, _ := rome.ParseAuthorization(ctrl.req.Header.Get("Authorization")); !a.Early() {
		t.Fatal("the session request is not an early one")
	}
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	tlsFlow, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
	if err != nil {
		t.Fatal(err)
	}
	str1 := nextStream(t, ec.fakeCarrier)
	plain, err := s.OpenTCP(context.Background(), "198.51.100.9:80")
	if err != nil {
		t.Fatal(err)
	}
	str2 := nextStream(t, ec.fakeCarrier)
	up1, up2 := newTap(t, str1), newTap(t, str2)
	hello, innerEarly := fakeHello(), []byte{0x17, 3, 3, 0, 4, 9, 9, 9, 9}
	wrote := make(chan error, 2)
	go func() { _, err := tlsFlow.Write(hello[:30]); wrote <- err }()
	if got := up1.expect(30); !bytes.Equal(got, hello[:30]) {
		t.Fatal("the hello's first segment did not go early")
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := tlsFlow.Write(append(append([]byte(nil), hello[30:]...), innerEarly...))
		wrote <- err
	}()
	if got := up1.expect(len(hello) - 30); !bytes.Equal(got, hello[30:]) {
		t.Fatal("the rest of the hello did not go early")
	}
	go func() { _, _ = plain.Write([]byte("GET 1\n")) }()
	up1.quiet(150 * time.Millisecond)
	up2.quiet(50 * time.Millisecond)

	close(ec.verified)
	answer(ctrl, http.StatusOK)
	if got := up1.expect(len(innerEarly)); !bytes.Equal(got, innerEarly) {
		t.Fatalf("after the handshake: %x", got)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if got := up2.expect(6); string(got) != "GET 1\n" {
		t.Fatalf("after the handshake: %q", got)
	}
}

// early-flows=any (lab): any first bytes go in the 0-RTT flight, up to rome.MaxEarlyFlowData.
func TestEarlyFlowsAnySendsFirstBytes(t *testing.T) {
	withExp(t, "early-flows=any")
	ec := &earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}
	s := earlySession(t, earlyQ{ec})
	ctrl := nextStream(t, ec.fakeCarrier)
	go func() { _, _ = io.Copy(io.Discard, ctrl.upR) }()
	conn, err := s.OpenTCP(context.Background(), "198.51.100.9:80")
	if err != nil {
		t.Fatal(err)
	}
	up := newTap(t, nextStream(t, ec.fakeCarrier))
	big := make([]byte, rome.MaxEarlyFlowData+100)
	go func() { _, _ = conn.Write(big) }()
	up.expect(rome.MaxEarlyFlowData)
	up.quiet(100 * time.Millisecond)
	close(ec.verified)
	answer(ctrl, http.StatusOK)
	up.expect(100)
}

// early-flows: a 0-RTT flight that is refused (a spent ticket: the flight may have been replayed) is followed by a
// key login on a new connection. The flow that had sent only its ClientHello starts again there, with the bytes that
// were held behind it; a flow that sent other bytes early (early-flows=any) is reset.
func TestEarlyFlowsRefusedFlight(t *testing.T) {
	for _, mode := range []string{"early-flows", "early-flows=any"} {
		t.Run(mode, func(t *testing.T) {
			withExp(t, mode)
			ec := &earlyCarrier{fakeCarrier: newFakeCarrier(), verified: make(chan struct{})}
			second := newFakeCarrier()
			s := earlySession(t, earlyQ{ec}, second)
			ctrl := nextStream(t, ec.fakeCarrier)
			tlsFlow, err := s.OpenTCP(context.Background(), "198.51.100.9:443")
			if err != nil {
				t.Fatal(err)
			}
			up1 := newTap(t, nextStream(t, ec.fakeCarrier))
			plain, err := s.OpenTCP(context.Background(), "198.51.100.9:80")
			if err != nil {
				t.Fatal(err)
			}
			up2 := newTap(t, nextStream(t, ec.fakeCarrier))
			hello := fakeHello()
			go func() { _, _ = tlsFlow.Write(hello) }()
			go func() { _, _ = plain.Write([]byte("GET 1\n")) }()
			up1.expect(len(hello))
			waitWrote(t, tlsFlow, len(hello))
			if mode == "early-flows" {
				up2.quiet(100 * time.Millisecond)
			} else {
				up2.expect(6)
				waitWrote(t, plain, 6) // counted once Write returns: before that it would look restartable
			}
			close(ec.verified)
			answer(ctrl, http.StatusNotFound)

			ctrl2 := nextStream(t, second)
			go func() { _, _ = io.Copy(io.Discard, ctrl2.upR) }()
			answer(ctrl2, http.StatusOK)
			want := map[string][]byte{"198.51.100.9:443": hello}
			if mode == "early-flows" {
				want["198.51.100.9:80"] = []byte("GET 1\n") // never left the device before: sent once, now
			}
			for range want {
				str := nextStream(t, second)
				b, ok := want[str.req.Host]
				if !ok {
					t.Fatalf("unexpected request to %s on the new connection", str.req.Host)
				}
				if got := newTap(t, str).expect(len(b)); !bytes.Equal(got, b) {
					t.Fatalf("%s restarted with %q", str.req.Host, got)
				}
				delete(want, str.req.Host)
			}
			if mode != "early-flows" {
				if err := readErr(t, plain); err == nil || err == io.EOF {
					t.Fatalf("the flow whose plaintext went early read %v", err)
				}
				select {
				case extra := <-second.opened:
					t.Fatalf("plaintext that went early was requested again: %s", extra.req.Host)
				case <-time.After(200 * time.Millisecond):
				}
			}
		})
	}
}

// pipeline: the tunnel is open before the session's 200, so the device's first UDP payload (a DNS query) can come
// in that round trip. It is not dropped as detached: it waits for the installed attachment and goes then.
func TestPipelineUDPWaitsForInstall(t *testing.T) {
	withExp(t, "pipeline")
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	defer s.Close()
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctrl := nextStream(t, c)
	opens := make(chan struct{}, 4)
	go func() {
		r := rome.NewCapsuleReader(ctrl.upR)
		for {
			typ, _, err := r.Next()
			if err != nil {
				return
			}
			if typ == rome.CapsuleUDPOpen {
				opens <- struct{}{}
			}
		}
	}()
	u, err := s.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	go func() { sent <- u.Send([]byte("query"), "192.0.2.53:53") }()
	select {
	case <-opens:
		t.Fatal("a UDP flow opened before the session's 200")
	case <-sent:
		t.Fatal("the payload did not wait for the session's 200 (dropped)")
	case <-time.After(100 * time.Millisecond):
	}
	answer(ctrl, http.StatusOK)
	select {
	case <-opens:
	case <-time.After(5 * time.Second):
		t.Fatal("the UDP flow never opened")
	}
}

// install publishes s.att before it moves the flows and attaches UDP. A DNS
// query in that interval must still wait for ready, just like one before 200.
func TestPipelineUDPDuringInstall(t *testing.T) {
	withExp(t, "pipeline")
	link, _ := testLink(t)
	synctest.Test(t, func(t *testing.T) {
		s := New(Config{Link: link})
		defer s.Close()
		a := &attachment{s: s, c: newFakeCarrier(), ctrl: newFakeStream(nil),
			ready: make(chan struct{}), dead: make(chan struct{}), ctrlq: make(chan []byte, ctrlQueue)}
		defer a.kill()
		s.att = a // install cleared pre, but has not called udp.attach yet
		u, err := s.OpenUDP()
		if err != nil {
			t.Fatal(err)
		}
		sent := make(chan error, 1)
		go func() { sent <- u.Send([]byte("query"), "192.0.2.53:53") }()
		synctest.Wait()
		select {
		case <-sent:
			t.Fatal("first query dropped while UDP was still being installed")
		default:
		}
		s.udp.attach(a)
		close(a.ready)
		if err := <-sent; err != nil || len(a.ctrlq) != 2 {
			t.Fatalf("want OPEN and DATAGRAM after install, got %d capsules, err %v", len(a.ctrlq), err)
		}
	})
}
