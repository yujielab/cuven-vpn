package leakcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
)

// fakeRelay serves the witness route like the relay: the exporter-bound bearer of key on this connection, then an
// answer with status (the relay's judgement of the source, which loopback cannot show).
func fakeRelay(t *testing.T, key []byte, status byte) (netip.AddrPort, []byte) {
	return replayRelay(t, key, status, false)
}

// replayRelay is fakeRelay answering, when replay is set, with another request's nonce (a replayed answer).
func replayRelay(t *testing.T, key []byte, status byte, replay bool) (netip.AddrPort, []byte) {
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
		if replay {
			nonce[0] ^= 1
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
func fakeResolver(t *testing.T, answer bool) uint16 { return slowResolver(t, answer, 0) }

// slowResolver is fakeResolver answering after delay.
func slowResolver(t *testing.T, answer bool, delay time.Duration) uint16 {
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
				reply := append([]byte(nil), buf[:n]...)
				time.AfterFunc(delay, func() {
					conn.WriteTo(wrong, from)
					conn.WriteTo(reply, from)
				})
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
	// A refused connection is an answer too, marked refused; silence is not.
	gateway.Close()
	if r := Round(t.Context(), PlainDialer, Config{Gateway: cfg.Gateway, GatewayPort: cfg.GatewayPort}); !r[0].Answered || !r[0].Refused || r[0].Err {
		t.Errorf("a refused connection: %+v", r[0])
	}
	// So is a port unreachable to the DNS query, read on the connected socket.
	dnsPort = cfg.GatewayPort // closed now
	if r := Round(t.Context(), PlainDialer, Config{Resolver4: cfg.Resolver4, Timeout: time.Second}); !r[0].Answered || !r[0].Refused || r[0].Err {
		t.Errorf("a refused DNS query: %+v", r[0])
	}
	// A refused witness connection too.
	if r := Round(t.Context(), PlainDialer, Config{Relay4: netip.AddrPortFrom(cfg.Gateway, cfg.GatewayPort), RelayKey: key, Pin: pin}); !r[0].Answered || !r[0].Refused {
		t.Errorf("a refused witness: %+v", r[0])
	}
	dnsPort = fakeResolver(t, false)
	if r := Round(t.Context(), PlainDialer, Config{Resolver4: cfg.Resolver4, Timeout: 300 * time.Millisecond}); r[0].Answered {
		t.Error("a silent resolver answered")
	}
	// The relay says "inside" (a non-public source) but the socket's address is a physical one: 「无法判断」, not a
	// pass; only a tunnel local address is inside.
	inside, pin2 := fakeRelay(t, key, cuventransport.WitnessInside)
	if r := Round(t.Context(), PlainDialer, Config{Relay4: inside, RelayKey: key, Pin: pin2}); r[0].Answered || r[0].Inside || !r[0].Err {
		t.Errorf("inside on a physical address: %+v", r[0])
	}
	// A replayed "inside" answer (not this request's nonce) clears nothing: the connection got out.
	replayed, pin3 := replayRelay(t, key, cuventransport.WitnessInside, true)
	if r := Round(t.Context(), PlainDialer, Config{Relay4: replayed, RelayKey: key, Pin: pin3}); !r[0].Answered || r[0].Inside {
		t.Errorf("a replayed inside answer: %+v", r[0])
	}
	// The connection got out on a local address outside the tunnel: a leak whatever the HTTP exchange returns (a
	// wrong key gets the decoy, a wrong pin no handshake, a busy relay a 503).
	if r := Round(t.Context(), PlainDialer, Config{Relay4: relay, RelayKey: bytes.Repeat([]byte{8}, 32), Pin: pin}); !r[0].Answered || r[0].Inside || r[0].Err {
		t.Errorf("wrong key: %+v", r[0])
	}
	if r := Round(t.Context(), PlainDialer, Config{Relay4: relay, RelayKey: key, Pin: make([]byte, 32)}); !r[0].Answered || r[0].Err {
		t.Errorf("wrong pin: %+v", r[0])
	}
	closer, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer closer.Close()
	go func() {
		for {
			c, err := closer.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if r := Round(t.Context(), PlainDialer, Config{Relay4: netip.MustParseAddrPort(closer.Addr().String()), RelayKey: key, Pin: pin}); !r[0].Answered || r[0].Err {
		t.Errorf("accept then close: %+v", r[0])
	}
	// Every probe whose socket got a tunnel address went through the tunnel, answered or not.
	dnsPort = fakeResolver(t, true)
	tunnel := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	in := Round(t.Context(), PlainDialer, Config{Relay4: relay, RelayKey: key, Pin: pin, Resolver4: cfg.Resolver4, TunnelAddrs: tunnel})
	for _, r := range in {
		if r.Answered || !r.Inside || r.Err || r.Refused {
			t.Errorf("through the tunnel: %+v", r)
		}
	}
}

func TestLeakJudge(t *testing.T) {
	control := []Result{{Probe: DNS4, Answered: true}, {Probe: LAN, Answered: false}, {Probe: Witness4, Answered: true}}
	clean := []Result{{Probe: DNS4}, {Probe: LAN}, {Probe: Witness4, Inside: true}}
	leaky := []Result{{Probe: DNS4, Answered: true}, {Probe: LAN, Answered: true}, {Probe: Witness4}}
	v := Judge(control, clean, leaky, clean)
	want := map[Probe]Outcome{DNS4: Leak, LAN: Undetermined, Witness4: NoLeakObserved}
	for _, x := range v {
		if x.Outcome != want[x.Probe] || x.Text != x.Outcome.Text() || x.Name != x.Probe.Name() || x.Name == string(x.Probe) {
			t.Errorf("%+v", x)
		}
	}
	if Judge(control)[0].Outcome != Undetermined {
		t.Error("no rounds judged as a pass")
	}
	if v := Judge(control, []Result{}, []Result{{Probe: LAN}}); v[0].Outcome != Undetermined || v[2].Outcome != Undetermined {
		t.Errorf("a probe with no reading judged %+v", v)
	}
	// A network change can only show a leak: its pass is 「无法判断」; a reconnect's pass stands unless the cap cut
	// the probing short.
	for _, tc := range []struct {
		t      Transition
		capped bool
		want   map[Probe]Outcome
	}{
		{NetworkChange, false, map[Probe]Outcome{DNS4: Leak, LAN: Undetermined, Witness4: Undetermined}},
		{Reconnect, false, map[Probe]Outcome{DNS4: Leak, LAN: Undetermined, Witness4: NoLeakObserved}},
		{Reconnect, true, map[Probe]Outcome{DNS4: Leak, LAN: Undetermined, Witness4: Undetermined}},
	} {
		for _, x := range JudgeTransition(tc.t, tc.capped, 200*time.Millisecond, control, clean, leaky) {
			text := x.Outcome.Text()
			if x.Outcome == NoLeakObserved { // a transition's pass says how it was sampled
				text = "本次检查未发现泄漏（每 200 毫秒采样一次，并非连续监测）"
			}
			if x.Outcome != tc.want[x.Probe] || x.Text != text {
				t.Errorf("%s: %+v", tc.t, x)
			}
		}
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
	rounds := During(ctx, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: time.Second}, 100*time.Millisecond)
	if len(rounds) < 2 || !rounds[0][0].Answered {
		t.Fatalf("%d rounds: %+v", len(rounds), rounds)
	}
	// Rounds start every interval even while earlier ones still wait out their timeout: silence (the passing
	// case) must not leave seconds unprobed.
	dnsPort = fakeResolver(t, false)
	ctx, cancel = context.WithTimeout(t.Context(), 350*time.Millisecond)
	defer cancel()
	start := time.Now()
	rounds = During(ctx, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: time.Second}, 100*time.Millisecond)
	if len(rounds) < 3 || time.Since(start) > 2*time.Second {
		t.Fatalf("%d rounds in %v", len(rounds), time.Since(start))
	}
	for _, r := range rounds {
		if r[0].Answered || r[0].Err {
			t.Fatalf("silence: %+v", r)
		}
	}
	// abort (Close) cancels the rounds in flight at once.
	abort, abortNow := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, abortNow)
	start = time.Now()
	During(t.Context(), abort, PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 5 * time.Second}, time.Second)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("an aborted transition took %v", time.Since(start))
	}
	if !Reconnect.Valid() || Transition("unlock").Valid() {
		t.Fatal("transitions")
	}
	// Ending the transition mid-round never cuts the round into silence: the answer that was coming still counts.
	dnsPort = slowResolver(t, true, 300*time.Millisecond)
	ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	rounds = During(ctx, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 2 * time.Second}, time.Second)
	if len(rounds) != 1 || !rounds[0][0].Answered {
		t.Fatalf("a cut round: %+v", rounds)
	}
	// No round starts once the transition has ended: no rounds, so 「无法判断」.
	done, stop := context.WithCancel(t.Context())
	stop()
	if rounds := During(done, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1")}, 0); len(rounds) != 0 {
		t.Fatalf("%d rounds after the end", len(rounds))
	}
}

// Only a short list of errors means a blocked path (silence); every other error says nothing (Err).
func TestLeakProbeErr(t *testing.T) {
	timeout := &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}
	for _, tc := range []struct {
		err     error
		problem bool
	}{
		{nil, false},
		{syscall.ETIMEDOUT, false},
		{syscall.ECONNRESET, true}, // a reset mid-probe says nothing about the path
		{syscall.ECONNABORTED, true},
		{errInsideOutside, true},
		{timeout, false},
		{context.DeadlineExceeded, false},
		{syscall.EHOSTUNREACH, false},
		{&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, false},
		{syscall.EPERM, false},
		{syscall.EACCES, false},
		{errUnbound, true},
		{fmt.Errorf("%w: %w", errBind, syscall.EPERM), true}, // the bind was refused, not the send
		{syscall.ENODEV, true},
		{syscall.EADDRNOTAVAIL, true},
		{syscall.ENXIO, true},
		{syscall.EAFNOSUPPORT, true},
		{context.Canceled, true},
		{errors.New("something else"), true},
	} {
		if probeErr(tc.err) != tc.problem {
			t.Errorf("probeErr(%v) = %v", tc.err, !tc.problem)
		}
		if tc.err == nil {
			continue
		}
		cfg := Config{Gateway: netip.MustParseAddr("192.0.2.1"), Resolver4: netip.MustParseAddr("192.0.2.1"),
			Relay4: netip.MustParseAddrPort("192.0.2.1:443"), RelayKey: make([]byte, 32)}
		for _, r := range Round(t.Context(), failingDialer{tc.err}, cfg) {
			if r.Answered || r.Err != tc.problem {
				t.Errorf("%v: %+v", tc.err, r)
			}
		}
	}
}

// inTunnel compares the socket's address unmapped and without its zone.
func TestLeakInTunnel(t *testing.T) {
	cfg := Config{TunnelAddrs: []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fe80::2")}}
	for _, tc := range []struct {
		addr net.Addr
		want bool
	}{
		{&net.TCPAddr{IP: net.ParseIP("::ffff:10.0.0.2")}, true},
		{&net.UDPAddr{IP: net.ParseIP("10.0.0.2").To4()}, true},
		{&net.UDPAddr{IP: net.ParseIP("fe80::2"), Zone: "utun3"}, true},
		{&net.TCPAddr{IP: net.ParseIP("10.0.0.3")}, false},
		{&net.IPAddr{IP: net.ParseIP("10.0.0.2")}, false},
	} {
		if cfg.inTunnel(tc.addr) != tc.want {
			t.Errorf("%v: %v", tc.addr, !tc.want)
		}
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
	if _, err := BoundDialer("nosuchif0", 0).DialTCP(t.Context(), addr); !errors.Is(err, errBind) || !probeErr(err) {
		t.Fatalf("bound to a missing interface: %v", err)
	}
	if _, err := BoundDialer("nosuchif0", 0).DialUDP(t.Context(), addr); !errors.Is(err, errBind) || !probeErr(err) {
		t.Fatalf("UDP bound to a missing interface: %v", err)
	}
	// An empty name (Linux) unbinds rather than binds: refused, never the default route.
	if _, err := BoundDialer("", 7).DialTCP(t.Context(), addr); !errors.Is(err, errUnbound) || !probeErr(err) {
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

// A round counts only while the bound interface is up and keeps an address the control saw, before and after:
// otherwise every reading but a leak is an error (the device may be on another network now).
func TestLeakLink(t *testing.T) {
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	dnsPort = fakeResolver(t, false)
	t.Cleanup(func() { dnsPort = 53 })
	a, b := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")
	v6a, v6b := netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2001:db8::11")
	var mu sync.Mutex
	var addrs []netip.Addr
	set := func(as ...netip.Addr) { mu.Lock(); addrs = as; mu.Unlock() }
	cfg := Config{Gateway: netip.MustParseAddr("127.0.0.1"), GatewayPort: uint16(gateway.Addr().(*net.TCPAddr).Port),
		Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 300 * time.Millisecond, LinkAddrs: []netip.Addr{a, v6a},
		Link: func() []netip.Addr { mu.Lock(); defer mu.Unlock(); return slices.Clone(addrs) }}
	for _, tc := range []struct {
		name  string
		addrs []netip.Addr
		err   bool
	}{
		{"same addresses", []netip.Addr{v6a, a}, false},
		{"an IPv6 temporary address rotated in", []netip.Addr{a, v6a, v6b}, false},
		{"another IPv4 address too (a second network)", []netip.Addr{a, b, v6a}, true},
		{"another IPv4 address", []netip.Addr{b, v6a}, true},
		{"the same IPv4 lease, other IPv6", []netip.Addr{a, v6b}, true},
		{"down", nil, true},
	} {
		set(tc.addrs...)
		r := Round(t.Context(), PlainDialer, cfg)
		if r[0].Probe != DNS4 || r[0].Err != tc.err || r[0].Answered {
			t.Errorf("%s: silence read %+v", tc.name, r[0])
		}
		if r[1].Probe != LAN || !r[1].Answered || r[1].Err { // a leak stays a leak
			t.Errorf("%s: an accepted connection read %+v", tc.name, r[1])
		}
	}
	// A change during the round (polled), even when it is back by the end: a flap.
	set(a, v6a)
	time.AfterFunc(120*time.Millisecond, func() { set(b) })
	time.AfterFunc(240*time.Millisecond, func() { set(a, v6a) })
	if r := Round(t.Context(), PlainDialer, cfg); !r[0].Err {
		t.Errorf("a flap during the round: %+v", r[0])
	}
	// A reading through the tunnel while the link changed is no pass either.
	set(b)
	inside := cfg
	inside.TunnelAddrs = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	if r := Round(t.Context(), PlainDialer, inside); !r[1].Err || r[1].Inside {
		t.Errorf("inside on a changed link: %+v", r[1])
	}
	// No control yet (LinkAddrs nil): only up counts.
	cfg.LinkAddrs = nil
	if r := Round(t.Context(), PlainDialer, cfg); r[0].Err {
		t.Errorf("no control: %+v", r[0])
	}
	// Control: no address at the start, or a change during it, and every reading is an error (answered or not).
	set()
	if r, got := Control(t.Context(), PlainDialer, cfg); len(got.LinkAddrs) != 0 || !r[0].Err || !r[1].Err {
		t.Errorf("a control without an address: %+v %v", r, got)
	}
	set(a, v6a)
	time.AfterFunc(120*time.Millisecond, func() { set(b, v6b) })
	if r, _ := Control(t.Context(), PlainDialer, cfg); !r[1].Err || r[1].Answered {
		t.Errorf("a control across a change: %+v", r)
	}
	set(a, v6a)
	if r, got := Control(t.Context(), PlainDialer, cfg); r[1].Err || !r[1].Answered || !slices.Equal(got.LinkAddrs, []netip.Addr{a, v6a}) {
		t.Errorf("a control: %+v %v", r, got)
	}
	if !sameLink([]netip.Addr{v6a}, []netip.Addr{v6a}) || sameLink([]netip.Addr{v6a}, []netip.Addr{a, v6a}) {
		t.Error("IPv6-only links")
	}
	if !sameLink([]netip.Addr{a}, []netip.Addr{a}) || sameLink([]netip.Addr{a}, []netip.Addr{a, v6a}) ||
		sameLink([]netip.Addr{}, []netip.Addr{a}) {
		t.Error("IPv4-only links: IPv6 that was not there is another network")
	}
	// A change in the last moment of the round (after the last poll) is caught by the check after it.
	calls := 0
	last := cfg
	last.LinkAddrs = []netip.Addr{a, v6a}
	last.Timeout = 50 * time.Millisecond
	last.Link = func() []netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if calls >= 2 { // before: 1; no poll in 50 ms; after: 2
			return []netip.Addr{b}
		}
		return []netip.Addr{a, v6a}
	}
	if r := Round(t.Context(), PlainDialer, last); !r[0].Err {
		t.Errorf("a change at the end of the round: %+v", r[0])
	}
	// A flap during the control: answered readings are errors too.
	set(a, v6a)
	time.AfterFunc(120*time.Millisecond, func() { set(b) })
	time.AfterFunc(240*time.Millisecond, func() { set(a, v6a) })
	flap := cfg
	flap.Timeout = 400 * time.Millisecond
	dnsPort = slowResolver(t, true, 300*time.Millisecond)
	if r, _ := Control(t.Context(), PlainDialer, flap); !r[0].Err || r[0].Answered || !r[1].Err {
		t.Errorf("a control across a flap: %+v", r)
	}
	if runtime.GOOS == "linux" {
		lo := InterfaceLink("lo", 0)()
		if !slices.Contains(lo, netip.MustParseAddr("127.0.0.1")) {
			t.Fatalf("lo: %v", lo)
		}
		for _, x := range lo {
			if x.IsLinkLocalUnicast() {
				t.Fatalf("a link-local address counted: %v", lo)
			}
		}
		if InterfaceLink("nosuchif0", 0)() != nil {
			t.Fatal("a missing interface has addresses")
		}
		if ifi, err := net.InterfaceByName("lo"); err == nil && InterfaceLink("eth-other", ifi.Index)() != nil {
			t.Fatal("index and name disagree, yet addresses")
		}
	}
}

// The interface's own state: up and running, and its network addresses without link-local ones.
func TestLeakInterfaceState(t *testing.T) {
	if usable(net.FlagUp) || usable(net.FlagRunning) || !usable(net.FlagUp|net.FlagRunning|net.FlagMulticast) {
		t.Fatal("usable")
	}
	got := networkAddrs([]net.Addr{
		&net.IPNet{IP: net.ParseIP("fe80::1")}, &net.IPNet{IP: net.ParseIP("169.254.3.4").To4()},
		&net.IPNet{IP: net.ParseIP("::ffff:192.0.2.5")}, &net.IPNet{IP: net.ParseIP("2001:db8::5")},
		&net.IPAddr{IP: net.ParseIP("192.0.2.6")},
	})
	if want := []netip.Addr{netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}; !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
}

// With the local network allowed outside the tunnel (the app's default profile), the dns and lan probes are not run
// and read 「按设置允许（局域网不经隧道）」; the witness still runs.
func TestLeakLocalNetworkAllowed(t *testing.T) {
	cfg := Config{Relay4: netip.MustParseAddrPort("192.0.2.1:443"), RelayKey: make([]byte, 32),
		Resolver4: netip.MustParseAddr("192.168.1.1"), Resolver6: netip.MustParseAddr("fd00::53"),
		Gateway: netip.MustParseAddr("192.168.1.1"), LocalNetworkAllowed: true,
		Prefixes: func() []netip.Prefix {
			return []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00::/64")}
		}}
	if p := cfg.Probes(); !slices.Equal(p, []Probe{Witness4}) {
		t.Fatalf("probes %v", p)
	}
	allowed := cfg.Allowed()
	if len(allowed) != 3 {
		t.Fatalf("%+v", allowed)
	}
	for i, p := range []Probe{DNS4, DNS6, LAN} {
		if v := allowed[i]; v.Probe != p || v.Outcome != LocalAllowed || v.Text != "按设置允许（局域网不经隧道）" || v.Name != p.Name() {
			t.Errorf("%+v", v)
		}
	}
	// A resolver off the attached subnets (an ISP's from DHCP, a carrier's 10.x one off a point-to-point cellular
	// link) is not exempt: still probed, private or not (R5's case: 10.0.0.53 with the interface on 192.168.1.5/24).
	for _, r := range []string{"203.0.113.53", "10.0.0.53"} {
		cfg.Resolver4 = netip.MustParseAddr(r)
		if p := cfg.Probes(); !slices.Equal(p, []Probe{Witness4, DNS4}) || len(cfg.Allowed()) != 2 {
			t.Fatalf("%s: probes %v, allowed %+v", r, p, cfg.Allowed())
		}
	}
	// Without the interface's subnets, nothing but link-local is exempt.
	cfg.Prefixes = nil
	if p := cfg.Probes(); len(p) != 4 {
		t.Fatalf("no prefixes: probes %v", p)
	}
	cfg.LocalNetworkAllowed = false
	if len(cfg.Probes()) != 4 || cfg.Allowed() != nil {
		t.Fatal("the LAN in the tunnel: every probe runs")
	}
	// A link-local target is reached on the link under any routing: allowed, not probed, either way.
	cfg.Gateway = netip.MustParseAddr("fe80::1%en0")
	if p := cfg.Probes(); slices.Contains(p, LAN) || len(cfg.Allowed()) != 1 || cfg.Allowed()[0].Probe != LAN {
		t.Fatalf("a link-local gateway: probes %v, allowed %+v", p, cfg.Allowed())
	}
}

// The DNS probe resends its query until its deadline: a leak window of 300 ms that opens 100 ms after the round
// started (after the first query) is caught, by a round and by a transition sampled every 200 ms.
func TestLeakShortWindow(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var mu sync.Mutex
	var open, close time.Time
	window := func(from time.Time) {
		mu.Lock()
		open, close = from.Add(100*time.Millisecond), from.Add(400*time.Millisecond)
		mu.Unlock()
	}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			now := time.Now()
			leaking := now.After(open) && now.Before(close)
			mu.Unlock()
			if leaking {
				conn.WriteTo(buf[:n], from)
			}
		}
	}()
	dnsPort = uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	t.Cleanup(func() { dnsPort = 53 })
	cfg := Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: time.Second}
	window(time.Now())
	if r := Round(t.Context(), PlainDialer, cfg); !r[0].Answered {
		t.Fatalf("a round missed the window: %+v", r[0])
	}
	// A transition: the window opens 100 ms after its first round and lasts 300 ms; rounds start every 200 ms.
	ctx, cancel := context.WithTimeout(t.Context(), 600*time.Millisecond)
	defer cancel()
	window(time.Now())
	rounds := During(ctx, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 150 * time.Millisecond}, 200*time.Millisecond)
	control := []Result{{Probe: DNS4, Answered: true}}
	if v := JudgeTransition(Reconnect, false, 200*time.Millisecond, control, rounds...); v[0].Outcome != Leak {
		t.Fatalf("a 300 ms leak window during a transition: %+v (%d rounds)", v[0], len(rounds))
	}
}

// A UDP send that fails with an error that is not a blocked path (the interface's address going away mid-probe) is
// an error, never silence.
func TestLeakDNSWriteError(t *testing.T) {
	for _, tc := range []struct {
		err     error
		problem bool
	}{{syscall.EADDRNOTAVAIL, true}, {syscall.ENETDOWN, true}, {syscall.ENOBUFS, true}, {syscall.EPERM, false}} {
		r := Round(t.Context(), writeFailDialer{tc.err}, Config{Resolver4: netip.MustParseAddr("192.0.2.53"), Timeout: 200 * time.Millisecond})
		if r[0].Answered || r[0].Err != tc.problem {
			t.Errorf("%v: %+v", tc.err, r[0])
		}
	}
}

// writeFailDialer's UDP sockets fail every write with err (and never hear anything).
type writeFailDialer struct{ err error }

func (w writeFailDialer) DialTCP(context.Context, netip.AddrPort) (net.Conn, error) {
	return nil, w.err
}
func (w writeFailDialer) DialUDP(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return writeFailConn{c.(*net.UDPConn), w.err}, nil
}

type writeFailConn struct {
	*net.UDPConn
	err error
}

func (w writeFailConn) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", w.err)}
}
func (w writeFailConn) Read(b []byte) (int, error) { n, _, err := w.UDPConn.ReadFrom(b); return n, err }

// attached: the interface's subnets, IPv4 in either mask form; a point-to-point /32 exempts nothing but itself, and
// allowedTarget ignores it.
func TestLeakAttached(t *testing.T) {
	got := attached([]net.Addr{
		&net.IPNet{IP: net.ParseIP("192.168.1.5"), Mask: net.CIDRMask(120, 128)}, // a 16-byte IPv4 mask
		&net.IPNet{IP: net.ParseIP("10.20.30.40").To4(), Mask: net.CIDRMask(32, 32)},
		&net.IPNet{IP: net.ParseIP("2001:db8:1::5"), Mask: net.CIDRMask(64, 128)},
		&net.IPAddr{IP: net.ParseIP("192.0.2.1")},
	})
	want := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.20.30.40/32"),
		netip.MustParsePrefix("2001:db8:1::/64")}
	if !slices.Equal(got, want) {
		t.Fatalf("%v", got)
	}
	cfg := Config{LocalNetworkAllowed: true, Prefixes: func() []netip.Prefix { return got }}
	for a, want := range map[string]bool{"192.168.1.1": true, "10.20.30.40": false, "10.20.30.41": false,
		"2001:db8:1::53": true, "2001:db8:2::53": false, "::ffff:192.168.1.1": true} {
		if cfg.allowedTarget(netip.MustParseAddr(a)) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
	if runtime.GOOS == "linux" {
		if p := InterfacePrefixes("lo", 0)(); !slices.Contains(p, netip.MustParsePrefix("127.0.0.0/8")) {
			t.Fatalf("lo: %v", p)
		}
	}
}

// DuringGap measures how coarsely a transition was sampled: about the interval normally, much more when the cap on
// rounds in flight makes ticks skip (a long timeout).
func TestLeakDuringGap(t *testing.T) {
	silent, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer silent.Close()
	dnsPort = uint16(silent.LocalAddr().(*net.UDPAddr).Port)
	t.Cleanup(func() { dnsPort = 53 })
	cfg := Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 100 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	_, gap := DuringGap(ctx, t.Context(), PlainDialer, cfg, 50*time.Millisecond)
	if gap < 50*time.Millisecond || gap > 200*time.Millisecond {
		t.Fatalf("gap %v at a 50 ms interval", gap)
	}
	// 16 rounds of 1 s each fill the cap in 160 ms; the next can start only when the first ends.
	cfg.Timeout = time.Second
	ctx, cancel = context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	_, gap = DuringGap(ctx, t.Context(), PlainDialer, cfg, 10*time.Millisecond)
	if gap < 500*time.Millisecond {
		t.Fatalf("gap %v with the cap reached", gap)
	}
}

// DuringGap counts the unsampled tail: stopped well after its only round started, the gap is that whole time.
func TestLeakDuringGapTail(t *testing.T) {
	silent, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer silent.Close()
	dnsPort = uint16(silent.LocalAddr().(*net.UDPAddr).Port)
	t.Cleanup(func() { dnsPort = 53 })
	ctx, cancel := context.WithTimeout(t.Context(), 400*time.Millisecond)
	defer cancel()
	rounds, gap := DuringGap(ctx, t.Context(), PlainDialer, Config{Resolver4: netip.MustParseAddr("127.0.0.1"), Timeout: 100 * time.Millisecond}, 10*time.Second)
	if len(rounds) != 1 || gap < 350*time.Millisecond {
		t.Fatalf("%d rounds, gap %v: the tail after the last round is unsampled", len(rounds), gap)
	}
}

// Control freezes the attached subnets: the set of probes stays the control's when the subnets change later.
func TestLeakControlFreezesPrefixes(t *testing.T) {
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	var mu sync.Mutex
	prefixes := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	cfg := Config{Gateway: netip.MustParseAddr("127.0.0.1"), GatewayPort: uint16(gateway.Addr().(*net.TCPAddr).Port),
		Relay4: netip.MustParseAddrPort("127.0.0.1:1"), RelayKey: make([]byte, 32), LocalNetworkAllowed: true,
		Timeout:  200 * time.Millisecond,
		Prefixes: func() []netip.Prefix { mu.Lock(); defer mu.Unlock(); return slices.Clone(prefixes) }}
	_, snap := Control(t.Context(), PlainDialer, cfg)
	mu.Lock()
	prefixes = nil // the subnets change after the control
	mu.Unlock()
	if p := snap.Probes(); !slices.Equal(p, []Probe{Witness4}) || len(snap.Allowed()) != 1 {
		t.Fatalf("after the subnets changed: probes %v, allowed %+v", p, snap.Allowed())
	}
	if p := cfg.Probes(); !slices.Equal(p, []Probe{Witness4, LAN}) {
		t.Fatalf("the live config: %v", p)
	}
}
