package romeclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/internal/rometest"
	"github.com/yujielab/cuven-vpn/core/netpath"
	"github.com/yujielab/cuven-vpn/core/rome/exp"
)

// slowQFront stands in front of a real relay on loopback, UDP and TCP on one port, as a path whose first QUIC
// datagrams are late: every datagram a client sends within hold of the first one is kept back until hold has
// passed, then the path is ordinary. Carrier T, whose head start has run out by then, wins the race; carrier Q's
// handshake completes soon after, within the race's grace. It counts the clients it saw on each carrier (a QUIC
// dial has a socket of its own, so a source address is a dial).
type slowQFront struct {
	port uint16

	mu       sync.Mutex
	first    time.Time
	udpPeers map[string]*net.UDPConn // client address -> its socket to the relay
	tcpConns int
}

func startSlowQFront(t *testing.T, relayPort uint16, hold time.Duration) *slowQFront {
	t.Helper()
	var udp *net.UDPConn
	var tcp net.Listener
	for range 20 {
		u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp4", u.LocalAddr().String())
		if err == nil {
			udp, tcp = u, l
			break
		}
		u.Close()
	}
	if udp == nil {
		t.Fatal("no port free on both UDP and TCP")
	}
	f := &slowQFront{port: uint16(udp.LocalAddr().(*net.UDPAddr).Port), udpPeers: map[string]*net.UDPConn{}}
	relay := net.JoinHostPort("127.0.0.1", itoa(relayPort))
	t.Cleanup(func() {
		udp.Close()
		tcp.Close()
		f.mu.Lock()
		for _, c := range f.udpPeers {
			c.Close()
		}
		f.mu.Unlock()
	})
	go func() { // client -> relay datagrams
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			f.mu.Lock()
			if f.first.IsZero() {
				f.first = time.Now()
			}
			wait := time.Until(f.first.Add(hold))
			up := f.udpPeers[from.String()]
			if up == nil {
				c, err := net.Dial("udp4", relay)
				if err != nil {
					f.mu.Unlock()
					continue
				}
				up = c.(*net.UDPConn)
				f.udpPeers[from.String()] = up
				go func() { // relay -> this client
					b := make([]byte, 65535)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						_, _ = udp.WriteToUDP(b[:n], from)
					}
				}()
			}
			f.mu.Unlock()
			b := bytes.Clone(buf[:n])
			if wait > 0 {
				time.AfterFunc(wait, func() { _, _ = up.Write(b) })
			} else {
				_, _ = up.Write(b)
			}
		}
	}()
	go func() { // carrier T: a plain byte relay
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.tcpConns++
			f.mu.Unlock()
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp4", relay)
				if err != nil {
					return
				}
				defer up.Close()
				go func() { _, _ = io.Copy(up, c); _ = up.(*net.TCPConn).CloseWrite() }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return f
}

func itoa(p uint16) string { return strconv.Itoa(int(p)) }

func (f *slowQFront) dials() (q, tc int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.udpPeers), f.tcpConns
}

// echoExact writes payload to c in pieces spread over spread and reads it back from an echoing origin; it reports
// whether every byte came back in order.
func echoExact(t *testing.T, c net.Conn, payload []byte, spread time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, err := io.ReadFull(c, got)
		if err == nil && !bytes.Equal(got, payload) {
			err = io.ErrUnexpectedEOF
		}
		done <- err
	}()
	const pieces = 100
	for i := range pieces {
		lo, hi := len(payload)*i/pieces, len(payload)*(i+1)/pieces
		if _, err := c.Write(payload[lo:hi]); err != nil {
			t.Fatalf("flow write at %d of %d bytes: %v", lo, len(payload), err)
		}
		time.Sleep(spread / pieces)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the flow's %d bytes did not come back exactly: %v", len(payload), err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the flow's echo did not complete")
	}
}

// The return to Q on the real stack: the product client's session against a real relay (both carriers on one port)
// behind a path whose first QUIC datagrams are 600 ms late. Carrier T wins the race; Q's handshake completes within
// the grace; the session moves to Q on the race's own connection (cold-keep-q: one QUIC dial in all) or, with
// cold-keep-q=off, on a second one it dials. A flow opened on T before the move carries its bytes across it
// exactly, and a flow opened after it works; the relay tells T's connection, with GOAWAY 3, that the session moved;
// and the Q connection's receive-window limit is the attachment's that the session is on, not T's.
func TestReturnToQRealStack(t *testing.T) {
	for _, tc := range []struct {
		name     string
		switches string
		qDials   int
	}{
		{"kept connection", "", 1},
		{"cold-keep-q=off: redial", "cold-keep-q=off", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp.Set(tc.switches)
			t.Cleanup(func() { exp.Set("") })
			savedMemory := carrierMemory
			carrierMemory = &netpath.CarrierMemory{}
			t.Cleanup(func() { carrierMemory = savedMemory })

			relay := rometest.Start(t, rometest.Options{Resume: true})
			link := relay.NewUser(t, "")
			front := startSlowQFront(t, link.Port, 600*time.Millisecond)
			link.Port = front.port
			origin := rometest.EchoTCP(t)

			// A ticket store, as the app has outside 高安全模式: the ticket names the session, so the Q attachment
			// resumes it and its flows.
			s := New(Config{Link: link, Network: "real/" + tc.name, Tickets: NewTicketStore(link)})
			t.Cleanup(func() { s.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := s.Start(ctx); err != nil {
				t.Fatal(err)
			}
			waitFor(t, 5*time.Second, func() bool { return s.Stats().Carrier != 0 })
			if c := s.Stats().Carrier; c != CarrierT {
				t.Fatalf("the session started on %v: the late QUIC datagrams should let T win", c)
			}
			s.mu.Lock()
			onT := s.att
			s.mu.Unlock()

			// A flow opened on T, sending across the move.
			before, err := s.OpenTCP(ctx, origin)
			if err != nil {
				t.Fatal(err)
			}
			defer before.Close()
			payload := make([]byte, 600<<10)
			_, _ = rand.Read(payload)
			moved := make(chan struct{})
			go func() {
				defer close(moved)
				echoExact(t, before, payload, 3*time.Second)
			}()

			waitFor(t, 10*time.Second, func() bool { return s.Stats().Carrier == CarrierQ })
			s.mu.Lock()
			onQ := s.att
			s.mu.Unlock()
			<-moved
			if t.Failed() {
				return
			}
			if !onQ.resumed {
				t.Fatal("the session on Q is not the resumed one: the return did not log in with the session's ticket")
			}

			// A flow opened after the move.
			after, err := s.OpenTCP(ctx, origin)
			if err != nil {
				t.Fatal(err)
			}
			defer after.Close()
			echoExact(t, after, payload[:128<<10], 100*time.Millisecond)

			if q, tcp := front.dials(); q != tc.qDials || tcp != 1 {
				t.Fatalf("%d QUIC dials and %d TCP connections, want %d and 1", q, tcp, tc.qDials)
			}
			// The relay counts the GOAWAY it hands T's connection; on a loaded runner it can come seconds after the
			// flows have crossed, so the wait is generous. Exactly one replacement is still required.
			waitFor(t, 20*time.Second, func() bool { return relay.Server.Replaced() >= 1 })
			if n := relay.Server.Replaced(); n != 1 {
				t.Fatalf("the relay replaced the session %d times, want 1", n)
			}
			select {
			case <-onT.c.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("T's connection is still open after the session moved")
			}
			if st := s.Stats(); st.FlowsLost != 0 {
				t.Fatalf("%d flows lost across the move", st.FlowsLost)
			}

			// The Q connection's receive windows are checked against the attachment the session is on: T's
			// attachment, whose limit the race's dial started with, no longer decides anything.
			q, ok := onQ.c.(*qCarrier)
			if !ok {
				t.Fatalf("the session's carrier is %T", onQ.c)
			}
			waitFor(t, 5*time.Second, func() bool { return onQ.settingsSeen.Load() })
			limit := onQ.windowLimit.Load()
			if limit == 0 || !windowAllowed(q.windowCfg, limit) || windowAllowed(q.windowCfg, limit+1) {
				t.Fatalf("the connection's limit is not its attachment's %d", limit)
			}
			onT.windowLimit.Store(1) // T's attachment now says nothing may grow
			if !windowAllowed(q.windowCfg, limit) {
				t.Fatal("the Q connection still takes its receive-window limit from T's attachment")
			}
			onQ.windowLimit.Store(limit / 2)
			if windowAllowed(q.windowCfg, limit) || !windowAllowed(q.windowCfg, limit/2) {
				t.Fatal("the Q connection does not follow its own attachment's limit")
			}
		})
	}
}

// A session that keeps no tickets (高安全模式) cannot resume its flows on another connection: with a flow open it
// stays on the carrier T that carries it, and the flow completes exactly. Before, the return to Q logged in again
// with the key, which starts a new session, and every flow on the working T connection was reset.
func TestReturnToQKeepsFlowsWithoutTickets(t *testing.T) {
	exp.Set("")
	t.Cleanup(func() { exp.Set("") })
	savedMemory := carrierMemory
	carrierMemory = &netpath.CarrierMemory{}
	t.Cleanup(func() { carrierMemory = savedMemory })
	relay := rometest.Start(t, rometest.Options{Resume: true})
	link := relay.NewUser(t, "")
	front := startSlowQFront(t, link.Port, 600*time.Millisecond)
	link.Port = front.port
	origin := rometest.EchoTCP(t)

	s := New(Config{Link: link, Network: "real/no-tickets"}) // no ticket store
	t.Cleanup(func() { s.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, func() bool { return s.Stats().Carrier == CarrierT })
	c, err := s.OpenTCP(ctx, origin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	payload := make([]byte, 400<<10)
	_, _ = rand.Read(payload)
	echoExact(t, c, payload, 4*time.Second) // across the kept connection's hold and the first timed tries
	if st := s.Stats(); st.Carrier != CarrierT || st.FlowsLost != 0 {
		t.Fatalf("carrier %v, %d flows lost: want T and none", st.Carrier, st.FlowsLost)
	}
	if n := relay.Server.Replaced(); n != 0 {
		t.Fatalf("%d connections were replaced: the session should not have moved", n)
	}
	// With the flow gone there is nothing to lose: the next try moves the session to Q.
	_ = c.Close()
	waitFor(t, 20*time.Second, func() bool { return s.Stats().Carrier == CarrierQ })
}
