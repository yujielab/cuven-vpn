package romeclient

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// fakeAttachment records what the UDP mux sends.
type fakeAttachment struct {
	kind    CarrierKind
	room    int
	resumed bool
	dgErr   error

	mu        sync.Mutex
	next      uint64
	capsules  []sent
	datagrams [][]byte
}

type sent struct {
	typ   uint64
	value []byte
}

func (a *fakeAttachment) Kind() CarrierKind { return a.kind }
func (a *fakeAttachment) SendCapsule(typ uint64, value []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.capsules = append(a.capsules, sent{typ, append([]byte(nil), value...)})
	return nil
}
func (a *fakeAttachment) PostCapsules(cs []Capsule) bool {
	for _, c := range cs {
		_ = a.SendCapsule(c.Type, c.Value)
	}
	return true
}
func (a *fakeAttachment) SendDatagram(p []byte) error {
	if a.kind != CarrierQ {
		return ErrNoDatagrams
	}
	if a.dgErr != nil {
		return a.dgErr
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.datagrams = append(a.datagrams, append([]byte(nil), p...))
	return nil
}
func (a *fakeAttachment) MaxDatagramPayload() int { return a.room }
func (a *fakeAttachment) NextFlowID() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.next++
	return a.next
}
func (a *fakeAttachment) Resumed() bool { return a.resumed }

// take returns and clears what was sent.
func (a *fakeAttachment) take() ([]sent, [][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, d := a.capsules, a.datagrams
	a.capsules, a.datagrams = nil, nil
	return c, d
}

func mustOpen(t *testing.T, a sent) rome.UDPOpen {
	t.Helper()
	if a.typ != rome.CapsuleUDPOpen {
		t.Fatalf("capsule type %#x, want ROME_UDP_OPEN", a.typ)
	}
	o, err := rome.ParseUDPOpen(a.value)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func mustPayload(t *testing.T, b []byte) (uint64, string) {
	t.Helper()
	id, p, err := rome.ParseDatagramPayload(b)
	if err != nil {
		t.Fatal(err)
	}
	return id, string(p)
}

// D1: the first payload to a destination opens a resumable flow and follows it at once (carrier T: in a DATAGRAM
// capsule); later payloads reuse the flow; each destination has its own flow; replies come back from the destination
// the netstack named, and payloads for unknown flows are dropped.
func TestUDPOpenPerDestination(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, err := m.open()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Send([]byte("q1"), "192.0.2.53:53"); err != nil {
		t.Fatal(err)
	}
	_ = u.Send([]byte("q2"), "192.0.2.53:53")
	_ = u.Send([]byte("v6"), "[2001:db8::1]:443")
	_ = u.Send([]byte("mapped"), "[::ffff:192.0.2.53]:53")
	caps, dgs := a.take()
	if len(dgs) != 0 || len(caps) != 6 {
		t.Fatalf("%d capsules, %d datagrams", len(caps), len(dgs))
	}
	o := mustOpen(t, caps[0])
	if o.Flags != rome.UDPResumable || o.Authority != "192.0.2.53:53" {
		t.Fatalf("open %+v", o)
	}
	for i, want := range []string{"q1", "q2"} {
		if caps[i+1].typ != rome.CapsuleDatagram {
			t.Fatalf("capsule %d type %#x", i+1, caps[i+1].typ)
		}
		if id, p := mustPayload(t, caps[i+1].value); id != o.FlowID || p != want {
			t.Fatalf("payload %d: flow %d %q", i, id, p)
		}
	}
	o6 := mustOpen(t, caps[3])
	if o6.Authority != "[2001:db8::1]:443" || o6.FlowID == o.FlowID {
		t.Fatalf("v6 open %+v", o6)
	}
	if id, _ := mustPayload(t, caps[5].value); caps[4].typ != rome.CapsuleDatagram || id != o.FlowID {
		t.Fatalf("an IPv4-mapped destination opened its own flow: %#x %d", caps[4].typ, id)
	}

	m.datagram(a, o.FlowID, []byte("answer"))
	m.datagram(a, 999, []byte("stray"))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, from, err := u.Receive(ctx)
	if err != nil || string(b) != "answer" || from != "192.0.2.53:53" {
		t.Fatalf("receive %q %q %v", b, from, err)
	}
	short, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if b, _, err := u.Receive(short); err == nil {
		t.Fatalf("a payload for an unknown flow arrived: %q", b)
	}
}

// D1: on carrier Q a payload goes as an HTTP Datagram when it fits the room, otherwise (or when the datagram send
// fails) as a DATAGRAM capsule.
func TestUDPDatagramOrCapsule(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierQ, room: 100}
	m.attach(a)
	u, _ := m.open()
	_ = u.Send(bytes.Repeat([]byte{1}, 90), "192.0.2.1:9")
	_ = u.Send(bytes.Repeat([]byte{2}, 200), "192.0.2.1:9")
	caps, dgs := a.take()
	if len(caps) != 2 || caps[1].typ != rome.CapsuleDatagram || len(dgs) != 1 {
		t.Fatalf("%d capsules, %d datagrams", len(caps), len(dgs))
	}
	if _, p := mustPayload(t, dgs[0]); len(p) != 90 {
		t.Fatalf("datagram payload %d B", len(p))
	}
	if _, p := mustPayload(t, caps[1].value); len(p) != 200 {
		t.Fatalf("capsule payload %d B", len(p))
	}
	a.dgErr = errors.New("too large now")
	_ = u.Send([]byte("x"), "192.0.2.1:9")
	if caps, dgs := a.take(); len(dgs) != 0 || len(caps) != 1 || caps[0].typ != rome.CapsuleDatagram {
		t.Fatalf("failed datagram: %d capsules, %d datagrams", len(caps), len(dgs))
	}
}

// D1: a failed ROME_UDP_STATUS or a ROME_UDP_CLOSE forgets the flow, so the next payload opens a new one; a 200
// keeps it.
func TestUDPStatusAndClose(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	_ = u.Send([]byte("a"), "192.0.2.1:9")
	caps, _ := a.take()
	first := mustOpen(t, caps[0]).FlowID

	m.capsule(a, rome.CapsuleUDPStatus, statusValue(first, 200, rome.UDPErrNone))
	_ = u.Send([]byte("b"), "192.0.2.1:9")
	if caps, _ := a.take(); len(caps) != 1 || caps[0].typ != rome.CapsuleDatagram {
		t.Fatalf("after 200: %d capsules", len(caps))
	}
	m.capsule(a, rome.CapsuleUDPStatus, statusValue(first, 502, rome.UDPErrDNS)) // not held
	_ = u.Send([]byte("c"), "192.0.2.1:9")
	caps, _ = a.take()
	second := mustOpen(t, caps[0]).FlowID
	if second == first {
		t.Fatal("a refused flow was reused")
	}
	m.capsule(a, rome.CapsuleUDPClose, closeValue(second))
	m.datagram(a, second, []byte("late"))
	_ = u.Send([]byte("d"), "192.0.2.1:9")
	caps, _ = a.take()
	if third := mustOpen(t, caps[0]).FlowID; third == second {
		t.Fatal("a closed flow was reused")
	}
}

// D1: while detached payloads are dropped; a resumed attachment re-opens every flow with flags bit 1, the same flow
// ID and authority; a new session's attachment forgets them, and the next payload opens a new flow.
func TestUDPResume(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	_ = u.Send([]byte("a"), "192.0.2.1:9")
	caps, _ := a.take()
	o := mustOpen(t, caps[0])

	m.detach()
	if err := u.Send([]byte("lost"), "192.0.2.1:9"); err != nil {
		t.Fatal(err)
	}
	if caps, _ := a.take(); len(caps) != 0 {
		t.Fatalf("%d capsules sent while detached", len(caps))
	}

	b := &fakeAttachment{kind: CarrierQ, room: 1200, resumed: true, next: 10}
	m.attach(b)
	caps, _ = b.take()
	if len(caps) != 1 {
		t.Fatalf("%d capsules on resume", len(caps))
	}
	r := mustOpen(t, caps[0])
	if r.FlowID != o.FlowID || r.Authority != o.Authority || r.Flags != rome.UDPResumable|rome.UDPResume {
		t.Fatalf("resume open %+v, first %+v", r, o)
	}
	// The previous connection can still be draining while b takes over.
	m.datagram(a, o.FlowID, []byte("stale"))
	m.capsule(a, rome.CapsuleUDPStatus, statusValue(o.FlowID, 403, rome.UDPErrProhibited))
	m.capsule(a, rome.CapsuleUDPClose, closeValue(o.FlowID))
	m.datagram(b, o.FlowID, []byte("current"))
	select {
	case p := <-u.(*udpSocket).in:
		if string(p.b) != "current" {
			t.Fatalf("stale datagram after resume: %q", p.b)
		}
	default:
		t.Fatal("old connection retired the resumed flow")
	}
	_ = u.Send([]byte("b"), "192.0.2.1:9")
	if caps, dgs := b.take(); len(caps) != 0 || len(dgs) != 1 {
		t.Fatalf("after resume: %d capsules, %d datagrams", len(caps), len(dgs))
	}
	// The server no longer had it: 410 forgets it.
	m.capsule(b, rome.CapsuleUDPStatus, statusValue(o.FlowID, 410, rome.UDPErrTerminated))
	_ = u.Send([]byte("c"), "192.0.2.1:9")
	caps, _ = b.take()
	if n := mustOpen(t, caps[0]); n.FlowID == o.FlowID || n.Flags != rome.UDPResumable {
		t.Fatalf("after 410: %+v", n)
	}

	m.detach()
	fresh := &fakeAttachment{kind: CarrierT, next: 20}
	m.attach(fresh)
	if caps, _ := fresh.take(); len(caps) != 0 {
		t.Fatalf("%d capsules on a new session", len(caps))
	}
	_ = u.Send([]byte("d"), "192.0.2.1:9")
	caps, _ = fresh.take()
	if n := mustOpen(t, caps[0]); n.FlowID != 21 || n.Flags != rome.UDPResumable {
		t.Fatalf("new session open %+v", n)
	}
}

// D1: closing a UDP session closes its flows on the server and ends Receive; the session's end ends every UDP
// session and refuses new ones.
func TestUDPClose(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	_ = u.Send([]byte("a"), "192.0.2.1:9")
	_ = u.Send([]byte("b"), "192.0.2.2:9")
	caps, _ := a.take()
	ids := map[uint64]bool{mustOpen(t, caps[0]).FlowID: true, mustOpen(t, caps[2]).FlowID: true}
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	caps, _ = a.take()
	if len(caps) != 2 {
		t.Fatalf("%d capsules on close", len(caps))
	}
	for _, c := range caps {
		id, err := rome.ParseUDPClose(c.value)
		if c.typ != rome.CapsuleUDPClose || err != nil || !ids[id] {
			t.Fatalf("close capsule %#x %d %v", c.typ, id, err)
		}
	}
	if _, _, err := u.Receive(context.Background()); !errors.Is(err, errUDPClosed) {
		t.Fatalf("receive after close: %v", err)
	}
	if err := u.Send([]byte("c"), "192.0.2.1:9"); !errors.Is(err, errUDPClosed) {
		t.Fatalf("send after close: %v", err)
	}
	_ = u.Close()

	v, _ := m.open()
	got := make(chan error, 1)
	go func() { _, _, err := v.Receive(context.Background()); got <- err }()
	m.close()
	if err := <-got; !errors.Is(err, errUDPClosed) {
		t.Fatalf("receive after the session ended: %v", err)
	}
	if _, err := m.open(); !errors.Is(err, ErrSessionEnded) {
		t.Fatalf("open after the session ended: %v", err)
	}
}

// D1 through the session (fake carrier T): OpenUDP's payload goes out as ROME_UDP_OPEN then a DATAGRAM capsule on the
// session stream, and a DATAGRAM capsule from the server comes back from the destination.
func TestSessionUDP(t *testing.T) {
	link, _ := testLink(t)
	c := newFakeCarrier()
	withFakeDial(t, c)
	s := New(Config{Link: link})
	t.Cleanup(func() { _ = s.Close() })
	started := make(chan error, 1)
	go func() { started <- s.Start(context.Background()) }()
	ctrl := <-c.opened
	answer(ctrl, http.StatusOK)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	up := make(chan sent, 16)
	go func() {
		r := rome.NewCapsuleReader(ctrl.upR)
		for {
			typ, value, err := r.Next()
			if err != nil {
				return
			}
			if typ == rome.CapsuleUDPOpen || typ == rome.CapsuleDatagram || typ == rome.CapsuleUDPClose {
				up <- sent{typ, append([]byte(nil), value...)}
			}
		}
	}()
	u, err := s.OpenUDP()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.Send([]byte("query"), "192.0.2.53:53"); err != nil {
		t.Fatal(err)
	}
	next := func() sent {
		select {
		case c := <-up:
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("no capsule on the session stream")
			return sent{}
		}
	}
	o := mustOpen(t, next())
	if d := next(); d.typ != rome.CapsuleDatagram {
		t.Fatalf("capsule %#x after the open", d.typ)
	} else if id, p := mustPayload(t, d.value); id != o.FlowID || p != "query" {
		t.Fatalf("payload flow %d %q", id, p)
	}
	go func() {
		_, _ = ctrl.downW.Write(rome.AppendCapsule(nil, rome.CapsuleDatagram,
			rome.AppendDatagramPayload(nil, o.FlowID, []byte("reply"))))
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	b, from, err := u.Receive(ctx)
	if err != nil || string(b) != "reply" || from != "192.0.2.53:53" {
		t.Fatalf("receive %q %q %v", b, from, err)
	}
	_ = u.Close()
	if c := next(); c.typ != rome.CapsuleUDPClose {
		t.Fatalf("capsule %#x on close", c.typ)
	}
}

func statusValue(id, status, code uint64) []byte {
	b := rome.AppendUDPStatus(nil, rome.UDPStatus{FlowID: id, Status: status, Error: code})
	_, v, _ := rome.NewCapsuleReader(bytes.NewReader(b)).Next()
	return v
}

func closeValue(id uint64) []byte {
	_, v, _ := rome.NewCapsuleReader(bytes.NewReader(rome.AppendUDPClose(nil, id))).Next()
	return v
}

// testClock is a settable clock.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// opens counts ROME_UDP_OPEN capsules among caps.
func opens(caps []sent) int {
	n := 0
	for _, c := range caps {
		if c.typ == rome.CapsuleUDPOpen {
			n++
		}
	}
	return n
}

// R3: a destination refused for policy or routing is not re-opened for 5 s; after connection_limit_reached the hold
// is 1 s, then 2 s; DNS errors and a terminated resume are not held; at most 64 authorities are held.
func TestUDPRefusedHold(t *testing.T) {
	clock := &testClock{t: time.Unix(1000, 0)}
	m := newUDPFlows(clock.now)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	refuse := func(dest string, status, code uint64) {
		t.Helper()
		_ = u.Send([]byte("x"), dest)
		caps, _ := a.take()
		if opens(caps) != 1 {
			t.Fatalf("%s: %d opens before the refusal", dest, opens(caps))
		}
		m.capsule(a, rome.CapsuleUDPStatus, statusValue(mustOpen(t, caps[0]).FlowID, status, code))
	}
	burst := func(dest string) int {
		for range 10 {
			_ = u.Send([]byte("y"), dest)
		}
		caps, _ := a.take()
		return opens(caps)
	}

	refuse("192.0.2.1:9", 403, rome.UDPErrProhibited)
	if n := burst("192.0.2.1:9"); n != 0 {
		t.Fatalf("%d opens within the hold", n)
	}
	clock.add(udpRefusedHold)
	if n := burst("192.0.2.1:9"); n != 1 {
		t.Fatalf("%d opens after the hold", n)
	}

	refuse("192.0.2.2:9", 429, rome.UDPErrLimit)
	clock.add(udpLimitHold - time.Millisecond)
	if n := burst("192.0.2.2:9"); n != 0 {
		t.Fatalf("%d opens within the first limit hold", n)
	}
	clock.add(time.Millisecond)
	caps := func() []sent { _ = u.Send([]byte("z"), "192.0.2.2:9"); c, _ := a.take(); return c }()
	m.capsule(a, rome.CapsuleUDPStatus, statusValue(mustOpen(t, caps[0]).FlowID, 429, rome.UDPErrLimit))
	clock.add(udpLimitHold)
	if n := burst("192.0.2.2:9"); n != 0 {
		t.Fatalf("%d opens within the doubled limit hold", n)
	}
	clock.add(udpLimitHoldMax - udpLimitHold)
	if n := burst("192.0.2.2:9"); n != 1 {
		t.Fatalf("%d opens after the doubled limit hold", n)
	}

	refuse("192.0.2.3:53", 502, rome.UDPErrDNS)
	if n := burst("192.0.2.3:53"); n != 1 {
		t.Fatalf("a DNS error held the destination: %d opens", n)
	}

	for i := range udpMaxHeld + 10 {
		refuse(netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}), 9).String(), 403, rome.UDPErrProhibited)
	}
	m.mu.Lock()
	n := len(m.held)
	m.mu.Unlock()
	if n > udpMaxHeld {
		t.Fatalf("%d authorities held", n)
	}
}

// R3: a socket keeps at most udpMaxFlowsPerSocket flows; a new destination beyond closes the least recently used.
func TestUDPFlowCap(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	dest := func(i int) string {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 9).String()
	}
	ids := map[string]uint64{}
	for i := range udpMaxFlowsPerSocket {
		_ = u.Send([]byte("x"), dest(i))
		caps, _ := a.take()
		ids[dest(i)] = mustOpen(t, caps[0]).FlowID
	}
	_ = u.Send([]byte("again"), dest(0)) // dest(1) is now the least recently used
	a.take()
	_ = u.Send([]byte("x"), dest(udpMaxFlowsPerSocket))
	caps, _ := a.take()
	if len(caps) != 3 || caps[0].typ != rome.CapsuleUDPClose || opens(caps) != 1 {
		t.Fatalf("over the cap: %d capsules", len(caps))
	}
	if id, _ := rome.ParseUDPClose(caps[0].value); id != ids[dest(1)] {
		t.Fatalf("closed flow %d, want the least recently used %d", id, ids[dest(1)])
	}
	if n := len(u.(*udpSocket).flows); n != udpMaxFlowsPerSocket {
		t.Fatalf("%d flows", n)
	}
}

// R3: flows closed while detached are closed on the server after a resume, and forgotten after a new session.
func TestUDPPendingClose(t *testing.T) {
	m := newUDPFlows(nil)
	a := &fakeAttachment{kind: CarrierT}
	m.attach(a)
	u, _ := m.open()
	v, _ := m.open()
	_ = u.Send([]byte("x"), "192.0.2.1:9")
	_ = v.Send([]byte("x"), "192.0.2.2:9")
	caps, _ := a.take()
	closed, kept := mustOpen(t, caps[0]).FlowID, mustOpen(t, caps[2]).FlowID
	m.detach()
	_ = u.Close()
	if caps, _ := a.take(); len(caps) != 0 {
		t.Fatalf("%d capsules while detached", len(caps))
	}
	b := &fakeAttachment{kind: CarrierT, resumed: true}
	m.attach(b)
	caps, _ = b.take()
	if len(caps) != 2 || caps[0].typ != rome.CapsuleUDPClose || caps[1].typ != rome.CapsuleUDPOpen {
		t.Fatalf("resume: %d capsules", len(caps))
	}
	if id, _ := rome.ParseUDPClose(caps[0].value); id != closed {
		t.Fatalf("closed %d, want %d", id, closed)
	}
	if o := mustOpen(t, caps[1]); o.FlowID != kept {
		t.Fatalf("re-opened %d, want %d", o.FlowID, kept)
	}
	m.detach()
	_ = v.Close()
	fresh := &fakeAttachment{kind: CarrierT}
	m.attach(fresh)
	if caps, _ := fresh.take(); len(caps) != 0 {
		t.Fatalf("new session: %d capsules", len(caps))
	}
}

// Discard without a copy so only the client's framing costs are counted.
type discardUDPAttachment struct{ *fakeAttachment }

func (discardUDPAttachment) SendDatagram([]byte) error { return nil }

func BenchmarkSendUDPPayload(b *testing.B) {
	var a Attachment = discardUDPAttachment{&fakeAttachment{kind: CarrierQ, room: 1400}}
	payload := make([]byte, 1200)
	b.ReportAllocs()
	for b.Loop() {
		sendUDPPayload(a, 65, payload)
	}
}
