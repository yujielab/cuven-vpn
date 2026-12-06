package leakcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// fakeRelay serves the witness route like the relay: the exporter-bound bearer of key on this connection, then an
// answer with status (the relay's judgement of the source, which loopback cannot show).
func fakeRelay(t *testing.T, key []byte, status byte) (netip.AddrPort, []byte) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, err := cuventransport.HTTPS2Authorization(key, cuventransport.TLSSessionFromState(*r.TLS))
		if err != nil || r.Header.Get("Authorization") != want ||
			r.URL.Path != cuventransport.SpeedPathForKey(key)+cuventransport.SpeedWitnessRoute {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var nonce [cuventransport.WitnessNonceSize]byte
		q := r.URL.RawQuery
		if len(q) != 34 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for i := range nonce {
			var b byte
			for _, c := range q[2+2*i : 4+2*i] {
				b <<= 4
				switch {
				case c >= '0' && c <= '9':
					b |= byte(c - '0')
				default:
					b |= byte(c-'a') + 10
				}
			}
			nonce[i] = b
		}
		w.Write(cuventransport.AppendWitnessAnswer(nil, cuventransport.WitnessAnswer{Status: status, Nonce: nonce}))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	pin := sha256.Sum256(server.Certificate().Raw)
	return netip.MustParseAddrPort(server.Listener.Addr().String()), pin[:]
}

// fakeResolver answers every query on 127.0.0.1 (when answer is true) and returns its port.
func fakeResolver(t *testing.T, answer bool) uint16 {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer && n > 2 {
				buf[2] |= 0x80 // QR
				buf[3] = 0x03  // NXDOMAIN
				wrong := append([]byte(nil), buf[:n]...)
				wrong[0] ^= 0xff // a reply to another query first: not an answer to this one
				conn.WriteTo(wrong, from)
				conn.WriteTo(buf[:n], from)
			}
		}
	}()
	return uint16(conn.LocalAddr().(*net.UDPAddr).Port)
}

func TestLeakRoundAnswers(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	relay, pin := fakeRelay(t, key, cuventransport.WitnessOutside)
	dnsPort = fakeResolver(t, true)
	t.Cleanup(func() { dnsPort = 53 })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	cfg := Config{Relay4: relay, RelayKey: key, Pin: pin, ServerName: "relay.test", Resolver4: netip.MustParseAddr("127.0.0.1"),
		Gateway: netip.MustParseAddr("127.0.0.1"), GatewayPort: uint16(gateway.Addr().(*net.TCPAddr).Port), Timeout: 2 * time.Second}
	got := Round(t.Context(), PlainDialer, cfg)
	want := []Result{{Probe: Witness4, Answered: true}, {Probe: DNS4, Answered: true}, {Probe: LAN, Answered: true}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%+v, want %+v", got[i], want[i])
		}
	}
	// A refused connection is an answer too; silence is not.
	gateway.Close()
	if r := Round(t.Context(), PlainDialer, Config{Gateway: cfg.Gateway, GatewayPort: cfg.GatewayPort}); !r[0].Answered {
		t.Error("a refused connection was not an answer")
	}
	dnsPort = fakeResolver(t, false)
	if r := Round(t.Context(), PlainDialer, Config{Resolver4: cfg.Resolver4, Timeout: 300 * time.Millisecond}); r[0].Answered {
		t.Error("a silent resolver answered")
	}
	// The relay saw the request through the tunnel: not an outside answer.
	inside, pin2 := fakeRelay(t, key, cuventransport.WitnessInside)
	if r := Round(t.Context(), PlainDialer, Config{Relay4: inside, RelayKey: key, Pin: pin2}); r[0].Answered || !r[0].Inside {
		t.Errorf("inside: %+v", r[0])
	}
	// A wrong key gets no witness answer (the relay leaves it to the decoy).
	if r := Round(t.Context(), PlainDialer, Config{Relay4: relay, RelayKey: bytes.Repeat([]byte{8}, 32), Pin: pin}); r[0].Answered || r[0].Inside {
		t.Errorf("wrong key: %+v", r[0])
	}
	// A wrong pin never reaches the route.
	if r := Round(t.Context(), PlainDialer, Config{Relay4: relay, RelayKey: key, Pin: make([]byte, 32)}); r[0].Answered {
		t.Errorf("wrong pin: %+v", r[0])
	}
}

func TestLeakJudge(t *testing.T) {
	control := []Result{{Probe: DNS4, Answered: true}, {Probe: LAN, Answered: false}, {Probe: Witness4, Answered: true}}
	clean := []Result{{Probe: DNS4}, {Probe: LAN}, {Probe: Witness4, Inside: true}}
	leaky := []Result{{Probe: DNS4, Answered: true}, {Probe: LAN, Answered: true}, {Probe: Witness4}}
	v := Judge(control, clean, leaky, clean)
	want := map[Probe]Outcome{DNS4: Leak, LAN: Undetermined, Witness4: NoLeakObserved}
	for _, x := range v {
		if x.Outcome != want[x.Probe] || x.Text != x.Outcome.Text() {
			t.Errorf("%+v", x)
		}
	}
	if Judge(control)[0].Outcome != Undetermined {
		t.Error("no rounds judged as a pass")
	}
	if NoLeakObserved.Text() != "本次检查未发现泄漏" || Undetermined.Text() != "无法判断" || BeforeUnlock.Text != "依据文档" {
		t.Fatal("wording")
	}
}

func TestLeakDuring(t *testing.T) {
	dnsPort = fakeResolver(t, true)
	t.Cleanup(func() { dnsPort = 53 })
	ctx, cancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer cancel()
	rounds := During(ctx, PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: time.Second}, 100*time.Millisecond)
	if len(rounds) < 2 || !rounds[0][0].Answered {
		t.Fatalf("%d rounds: %+v", len(rounds), rounds)
	}
	if !Reconnect.Valid() || Transition("unlock").Valid() {
		t.Fatal("transitions")
	}
}

// BoundDialer really binds: on Linux to "lo" the loopback gateway answers; to an interface that does not exist the
// socket fails rather than taking the default route.
func TestLeakBoundDialer(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_BINDTODEVICE")
	}
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	addr := netip.MustParseAddrPort(gateway.Addr().String())
	conn, err := BoundDialer("lo", 0).DialTCP(t.Context(), addr)
	if err != nil {
		t.Skipf("binding needs CAP_NET_RAW here: %v", err)
	}
	conn.Close()
	if _, err := BoundDialer("nosuchif0", 0).DialTCP(t.Context(), addr); err == nil {
		t.Fatal("bound to a missing interface")
	}
	if _, err := BoundDialer("nosuchif0", 0).DialUDP(t.Context(), addr); err == nil {
		t.Fatal("UDP bound to a missing interface")
	}
	// An empty name (Linux) unbinds rather than binds: refused, never the default route.
	if _, err := BoundDialer("", 7).DialTCP(t.Context(), addr); err == nil {
		t.Fatal("an empty interface name connected on the default route")
	}
	if _, err := BoundDialer("", 7).DialUDP(t.Context(), addr); err == nil {
		t.Fatal("an empty interface name opened a UDP socket on the default route")
	}
	if CanBind("", 7) || !CanBind("lo", 0) {
		t.Fatal("CanBind")
	}
}

// A probe that cannot be set up is an error, never silence: its verdict is 「无法判断」 even when every other round
// was clean; a probe whose socket got a tunnel address went through the tunnel: not a leak, and no control either.
func TestLeakErrorsAndTunnelPath(t *testing.T) {
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	cfg := Config{Gateway: netip.MustParseAddr("127.0.0.1"), GatewayPort: uint16(gateway.Addr().(*net.TCPAddr).Port),
		Timeout: time.Second}
	broken := failingDialer{errBind}
	if r := Round(t.Context(), broken, cfg); r[0].Answered || !r[0].Err {
		t.Fatalf("a bind failure: %+v", r[0])
	}
	if r := Round(t.Context(), failingDialer{syscall.EPERM}, cfg); r[0].Answered || r[0].Err {
		t.Fatalf("a refused send is a blocked path, not an error: %+v", r[0])
	}
	control := Round(t.Context(), PlainDialer, cfg)
	clean := []Result{{Probe: LAN}}
	failed := []Result{{Probe: LAN, Err: true}}
	if v := Judge(control, clean, failed, clean); v[0].Outcome != Undetermined {
		t.Fatalf("a failed round judged %v", v[0].Outcome)
	}
	if v := Judge(control, clean); v[0].Outcome != NoLeakObserved {
		t.Fatalf("clean rounds judged %v", v[0].Outcome)
	}
	// A refused connection under the tunnel may be the tunnel netstack's reset: unknown path, not a leak.
	if v := Judge(control, []Result{{Probe: LAN, Answered: true, Refused: true}}); v[0].Outcome != Undetermined {
		t.Fatalf("a refusal under the tunnel judged %v", v[0].Outcome)
	}
	if v := Judge(control, []Result{{Probe: LAN, Answered: true}}); v[0].Outcome != Leak {
		t.Fatalf("an accepted connection under the tunnel judged %v", v[0].Outcome)
	}
	// The socket's local address is a tunnel address: the answer came through the tunnel.
	cfg.TunnelAddrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	r := Round(t.Context(), PlainDialer, cfg)
	if r[0].Answered || !r[0].Inside {
		t.Fatalf("a tunnel-path answer: %+v", r[0])
	}
	if v := Judge(r, clean); v[0].Outcome != Undetermined {
		t.Fatalf("a control that went through the tunnel judged %v", v[0].Outcome)
	}
}

type failingDialer struct{ err error }

func (f failingDialer) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) { return nil, f.err }
func (f failingDialer) DialUDP(context.Context, netip.AddrPort) (net.Conn, error) { return nil, f.err }
