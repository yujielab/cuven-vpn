package wg

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// termIdleEnv opens a 标准 tunnel with TCP-TERM and UDP-TERM granted and returns it with a device and a TCP
// connection the relay terminates (an echo).
func termIdleEnv(t *testing.T) (*Tunnel, *bufio.ReadWriter, func(payload []byte)) {
	t.Helper()
	env := udpTermStart(t, udpTermOffer, nil)
	tunnel, device := udpTermOpen(t, env)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	// The device's netstack refuses loopback destinations, so the echo listens on this host's own address.
	own, _ := hostAddr()
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(own, 0).String())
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
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	conn, err := device.DialTCP(ctx, ln.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	echoLine(t, rw) // the stream is open and carries data
	tunnel.mgr.trm.mu.Lock()
	open := 0
	for _, flow := range tunnel.mgr.trm.flows {
		if flow.open {
			open++
		}
	}
	tunnel.mgr.trm.mu.Unlock()
	if open != 1 {
		t.Fatalf("%d terminated TCP flows open, want 1 (the echo went through WireGuard?)", open)
	}
	udp, err := device.DialUDP(udpEchoServer(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	return tunnel, rw, func(payload []byte) { udpEcho(t, udp, payload) }
}

func echoLine(t *testing.T, rw *bufio.ReadWriter) {
	t.Helper()
	if _, err := rw.WriteString("ping\n"); err != nil {
		t.Fatal(err)
	}
	if err := rw.Flush(); err != nil {
		t.Fatal(err)
	}
	if line, err := rw.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo through TCP-TERM: %q, %v", line, err)
	}
}

// makeIdle puts the tunnel's last inner packet an hour back.
func makeIdle(t *testing.T, tunnel *Tunnel) {
	t.Helper()
	tunnel.mgr.idle.lastInner.Store(time.Now().Add(-time.Hour).UnixNano())
	if idle, _ := tunnel.InnerIdle(); !idle {
		t.Fatal("the tunnel does not read as idle an hour after its last inner packet")
	}
}

// R21 mobile-2: payload on a terminated TCP connection, and on a terminated UDP flow, is inner activity. Before, only
// WireGuard transport data was, so a tunnel carrying nothing but TCP-TERM traffic read as idle.
func TestIdleSeesTCPTerm(t *testing.T) {
	tunnel, rw, udp := termIdleEnv(t)

	makeIdle(t, tunnel)
	echoLine(t, rw)
	if idle, since := tunnel.InnerIdle(); idle || time.Since(since) > 10*time.Second {
		t.Fatalf("after TCP-TERM payload: idle %v, last inner %v ago", idle, time.Since(since))
	}

	makeIdle(t, tunnel)
	udp([]byte("udp-term payload"))
	if idle, since := tunnel.InnerIdle(); idle || time.Since(since) > 10*time.Second {
		t.Fatalf("after UDP-TERM payload: idle %v, last inner %v ago", idle, time.Since(since))
	}
}

// A busy stream stores the activity stamp at most once per termActivityEvery.
func TestTermActivityRateLimited(t *testing.T) {
	m := &carrierManager{}
	m.idle.init(time.Now().Add(-time.Hour))
	m.noteTermActivity()
	first := m.idle.lastInner.Load()
	if time.Since(time.Unix(0, first)) > time.Second {
		t.Fatal("the first payload did not mark the tunnel active")
	}
	for range 1000 {
		m.noteTermActivity()
	}
	if got := m.idle.lastInner.Load(); got != first {
		t.Fatalf("the stamp moved %v within the rate limit", time.Duration(got-first))
	}
	m.idle.lastInner.Store(first - int64(termActivityEvery))
	m.noteTermActivity()
	if got := m.idle.lastInner.Load(); got <= first-int64(termActivityEvery) {
		t.Fatal("no store after the interval passed")
	}
	// A sleeping tunnel (Tunnel.Sleep) is woken by payload even inside the interval.
	m.idle.asleep.Store(true)
	m.noteTermActivity()
	if m.idle.asleep.Load() {
		t.Fatal("payload did not end Sleep")
	}
}

// A new connection or flow the device opens wakes a hibernated tunnel, as a packet read for WireGuard does; with
// the tunnel awake nothing is posted.
func TestHibernatedTCPTermSYNWakes(t *testing.T) {
	woken := func(m *carrierManager) bool {
		select {
		case <-m.hib.wakeCh:
			return true
		default:
			return false
		}
	}
	newTerm := func() (*tcpTerm, *carrierManager) {
		m := &carrierManager{}
		m.hib.wakeCh = make(chan struct{}, 1)
		term := newTCPTerm(Config{TCPTermination: true, UDPTermination: true, Mode: ModeStandard}, m, newMemoryTUN(1280), nil, 1280)
		t.Cleanup(term.reset)
		return term, m
	}

	term, m := newTerm()
	term.route(tcpPacket4(0x02)) // SYN, tunnel awake
	if woken(m) {
		t.Fatal("a SYN posted a wake to a tunnel that is not hibernated")
	}
	m.hib.on.Store(true)
	term.route(tcpPacket4(0x10)) // a stray ACK of no known connection
	if woken(m) {
		t.Fatal("a non-SYN segment woke the tunnel")
	}
	term.route(tcpPacket4(0x02))
	if !woken(m) {
		t.Fatal("a SYN did not wake the hibernated tunnel")
	}

	// R21 review G1-4: a packet of a connection already terminated wakes the hibernated tunnel too (its stream
	// died with the carrier, and what follows needs the tunnel).
	term, m = newTerm()
	key, _, ok := parseTCP(tcpPacket4(0x10))
	if !ok {
		t.Fatal("the test's TCP packet does not parse")
	}
	term.mu.Lock()
	term.flows[key] = &tcpTermFlow{open: true}
	term.mu.Unlock()
	if !term.openStreams() {
		t.Fatal("an open terminated stream is not reported")
	}
	term.route(tcpPacket4(0x10))
	if woken(m) {
		t.Fatal("a terminated flow's segment posted a wake to a tunnel that is not hibernated")
	}
	m.hib.on.Store(true)
	term.route(tcpPacket4(0x10))
	if !woken(m) {
		t.Fatal("a segment of a terminated flow did not wake the hibernated tunnel")
	}
	term.mu.Lock()
	term.flows[key].open = false
	term.mu.Unlock()
	if term.openStreams() {
		t.Fatal("a flow whose stream ended still counts as open")
	}

	term, m = newTerm()
	m.hib.on.Store(true)
	udp := make([]byte, 36) // IPv4 + UDP, 10.0.0.2:50000 → 192.0.2.7:443
	udp[0], udp[9] = 0x45, 17
	udp[2], udp[3] = 0, 36
	copy(udp[12:16], []byte{10, 0, 0, 2})
	copy(udp[16:20], []byte{192, 0, 2, 7})
	udp[20], udp[21], udp[22], udp[23] = 0xc3, 0x50, 0x01, 0xbb
	udp[24], udp[25] = 0, 16
	if _, ok := parseUDP(udp); !ok {
		t.Fatal("the test's UDP packet does not parse")
	}
	term.route(udp)
	if !woken(m) {
		t.Fatal("a new UDP flow did not wake the hibernated tunnel")
	}
}

// 自动's window feed (mobile feedAuto) parks in Tunnel.WaitInner while the tunnel is idle. Under a load that is all
// TCP-TERM it must run: WaitInner returns on the stream's payload.
func TestFeedAutoRunsUnderTCPTerm(t *testing.T) {
	tunnel, rw, _ := termIdleEnv(t)
	makeIdle(t, tunnel)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	returned := make(chan time.Time, 1)
	go func() { returned <- tunnel.WaitInner(ctx) }()
	select {
	case at := <-returned:
		t.Fatalf("WaitInner returned %v on an idle tunnel", at)
	case <-time.After(200 * time.Millisecond):
	}
	echoLine(t, rw)
	select {
	case at := <-returned:
		if at.IsZero() || time.Since(at) > 10*time.Second {
			t.Fatalf("WaitInner returned %v", at)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("WaitInner stayed parked while a TCP-TERM stream carried payload: 自动's feed would not run")
	}
}

// R21 review G1-4: hibernation (held, lab only) does not close the carrier under a terminated TCP connection that
// is open but quiet: its CONNECT stream lives on the carrier. Once the connection ends the tunnel hibernates.
func TestHibernationSparesOpenTCPTermStream(t *testing.T) {
	was, wasAfter := hibernation.Load(), hibernateAfter()
	EnableHibernation(true)
	setHibernateAfter(2 * time.Second)
	t.Cleanup(func() { EnableHibernation(was); setHibernateAfter(wasAfter) })
	tunnel, rw, _ := termIdleEnv(t)
	m := tunnel.mgr
	if m.allowed[CarrierUDP] {
		t.Skip("the UDP carrier is allowed: this tunnel never hibernates")
	}
	slept := hibernateCounters.slept.Load()
	// Quiet for three hibernateAfter: the stream is open, so the carrier stays.
	time.Sleep(3 * hibernateAfter())
	if m.hib.on.Load() || hibernateCounters.slept.Load() != slept {
		t.Fatal("the tunnel hibernated under an open terminated TCP stream")
	}
	echoLine(t, rw) // and the connection still works

	// The connection ends: with nothing open the tunnel hibernates.
	tunnel.mgr.trm.mu.Lock()
	for _, flow := range tunnel.mgr.trm.flows {
		flow.open = false // as linger does when the stream ends
	}
	tunnel.mgr.trm.mu.Unlock()
	deadline := time.Now().Add(6*hibernateAfter() + 5*time.Second)
	for !m.hib.on.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the tunnel never hibernated once no terminated stream was open")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
