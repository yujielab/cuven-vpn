package speedtest

import (
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/yujielab/cuven-vpn/core/chrometls"
	"github.com/yujielab/cuven-vpn/core/chrometls/persona"
	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// TestRelayQUICPersona runs the HTTPS/3 speed test with the QUIC persona on
// (DESIGN14 P2, ROADMAP16 decision 26) through a UDP forwarder that reads the
// client's Initials: every connection wears the persona (its 19-byte
// destination connection ID; stock quic-go picks 8–20 at random), and the test
// finishes. Throughput is TestRelaySpeedTest's: a reading under load is not
// what the persona guarantees. The authentication checks rerun as they are.
func TestRelayQUICPersona(t *testing.T) {
	p, err := persona.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	p.Initial.DCIDLength = 19
	chrometls.UsePersona(p)
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() {
		chrometls.SetQUICPersona(false)
		chrometls.UsePersona(nil)
	})
	t.Run("speed test", func(t *testing.T) {
		relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7), relayKey(9))
		fwd := forwardUDP(t, relay.endpoint)
		s, dialer := runRelayTest(t, Params{Endpoint: fwd.addr, Pin: relay.pin, RelayKey: relayKey(9), Carrier: CarrierHTTPS3}, quickPlan())
		if s.Phase != PhaseFinished || s.Carrier != CarrierHTTPS3 {
			t.Fatalf("phase %s, carrier %s, error %q", s.Phase, s.Carrier, s.Error)
		}
		if dialer.key != nil {
			t.Fatal("the relay key was not cleared")
		}
		lens := fwd.initialDCIDs()
		if len(lens) == 0 {
			t.Fatal("no client Initial reached the relay")
		}
		for _, n := range lens {
			if n != 19 {
				t.Fatalf("a client Initial with a %d-byte destination connection ID: not the persona's (all: %v)", n, lens)
			}
		}
	})
	t.Run("authentication", TestRelayAuthentication)
}

// udpForwarder relays datagrams between clients and a server, one upstream
// socket per client, and records the destination connection ID length of
// each client's first QUIC v1 Initial (later ones carry the ID the server
// chose).
type udpForwarder struct {
	addr string
	mu   sync.Mutex
	lens []int
}

func (f *udpForwarder) initialDCIDs() []int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.lens)
}

func forwardUDP(t *testing.T, server string) *udpForwarder {
	t.Helper()
	to, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &udpForwarder{addr: front.LocalAddr().String()}
	var wg sync.WaitGroup
	backs := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		f.mu.Lock()
		for _, b := range backs {
			b.Close()
		}
		f.mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65536)
		for {
			n, client, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			f.mu.Lock()
			// A long header (0x80), QUIC v1, type Initial (0b00).
			back := backs[client.String()]
			if back == nil && n > 6 && b[0]&0xb0 == 0x80 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 1 {
				f.lens = append(f.lens, int(b[5]))
			}
			if back == nil {
				if back, err = net.DialUDP("udp4", nil, to); err != nil {
					f.mu.Unlock()
					return
				}
				backs[client.String()] = back
				wg.Add(1)
				go func() {
					defer wg.Done()
					rbuf := make([]byte, 65536)
					for {
						m, err := back.Read(rbuf)
						if err != nil {
							return
						}
						front.WriteToUDP(rbuf[:m], client)
					}
				}()
			}
			f.mu.Unlock()
			back.Write(b)
		}
	}()
	return f
}

// TestRelayQUICPersonaRefused: a persona the QUIC carrier cannot wear (an
// empty client connection ID) fails the HTTPS/3 test with ErrTLS instead of
// running it on a stock QUIC handshake; the TCP carrier still runs.
func TestRelayQUICPersonaRefused(t *testing.T) {
	p, err := persona.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	p.Initial.SCIDLength = 0
	chrometls.UsePersona(p)
	chrometls.SetQUICPersona(true)
	t.Cleanup(func() {
		chrometls.SetQUICPersona(false)
		chrometls.UsePersona(nil)
	})
	relay := startTestRelay(t, cuventransport.HTTPS3Options{SpeedTest: true}, relayKey(7))
	s, _ := runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierHTTPS3}, quickPlan())
	if s.Phase != PhaseFailed || s.Error != ErrTLS {
		t.Fatalf("HTTPS/3 with a refused persona: phase %s, error %q", s.Phase, s.Error)
	}
	s, _ = runRelayTest(t, Params{Endpoint: relay.endpoint, Pin: relay.pin, RelayKey: relayKey(7), Carrier: CarrierTCP}, quickPlan())
	if s.Phase != PhaseFinished {
		t.Fatalf("TCP: phase %s, error %q", s.Phase, s.Error)
	}
}
