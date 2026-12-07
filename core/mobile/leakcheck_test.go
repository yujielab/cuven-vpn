package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yujielab/cuven-vpn/core/cuventransport"
	"github.com/yujielab/cuven-vpn/core/leakcheck"
)

func TestNewLeakCheckConfig(t *testing.T) {
	key := strings.Repeat("B", 42) + "E="
	for _, bad := range []string{
		"", "{", `{"interfaceName":"lo"}`, // no probe
		`{"gateway":"192.168.1.1"}`,                                                    // no interface
		`{"interfaceIndex":7,"gateway":"192.168.1.1"}`,                                 // Linux binds by name: an index alone would not bind
		`{"interfaceName":"lo","relay4":"[2001:db8::1]:443","relayKey":"` + key + `"}`, // v6 in relay4
		`{"interfaceName":"lo","relay4":"192.0.2.1:443"}`,                              // no key
		`{"interfaceName":"lo","relay4":"192.0.2.1:443","relayKey":"x"}`,               // bad key
		`{"interfaceName":"lo","gateway":"192.168.1.1","pin":"00"}`,
		`{"interfaceName":"lo","gateway":"192.168.1.1","timeoutMs":60000}`,
		`{"interfaceName":"lo","resolver6":"192.168.1.1"}`,
		`{"interfaceName":"lo","resolver6":"fe80::1"}`,                           // link-local without its zone
		`{"interfaceName":"lo","gateway":"127.0.0.1"}`,                           // loopback
		`{"interfaceName":"lo","gateway":"0.0.0.0"}`,                             // unspecified
		`{"interfaceName":"lo","gateway":"224.0.0.1"}`,                           // multicast
		`{"interfaceName":"lo","relay4":"192.0.2.1:0","relayKey":"` + key + `"}`, // port 0
		`{"interfaceName":"lo","gateway":"192.168.1.1","tunnelAddrs":["x"]}`,
		`{"interfaceName":"lo","gateway":"fe80::1"}`,                                // IPv6 link-local without its zone
		`{"interfaceName":"lo","resolver6":"fe80::1%en0"}`,                          // only a link-local target: nothing to run
		`{"interfaceName":"lo","gateway":"169.254.1.1","localNetworkAllowed":true}`, // only allowed targets: a check that runs nothing
	} {
		if _, err := NewLeakCheck(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	c, err := NewLeakCheck(`{"interfaceName":"eth0","interfaceIndex":4,"relay4":"192.0.2.1:443","relay6":"[2001:db8::1]:443","relayKey":"` + key +
		`","pin":"` + strings.Repeat("ab", 32) + `","resolver4":"192.168.1.1","resolver6":"2001:db8::53","gateway":"192.168.1.1"}`)
	if err != nil || len(c.cfg.Probes()) != 5 {
		t.Fatalf("%v", err)
	}
	c.Close()
	// IPv4 has no zones: a 169.254/16 gateway is accepted, and as a link-local target it is allowed, not probed.
	// Tunnel addresses are kept unmapped and unzoned, as the socket's address is compared.
	c, err = NewLeakCheck(`{"interfaceName":"eth0","gateway":"169.254.1.1","resolver4":"192.168.1.1","tunnelAddrs":["::ffff:10.0.0.2","fe80::2%utun3"]}`)
	if err != nil || len(c.cfg.Allowed()) != 1 || c.cfg.Allowed()[0].Probe != "lan" {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("fe80::2")}; !slices.Equal(c.cfg.TunnelAddrs, want) {
		t.Fatalf("%v", c.cfg.TunnelAddrs)
	}
	c.Close()
}

// The witness end to end through the mobile API, bound to lo, against a relay that checks the key: every request is
// authorized (the control's wipe of its key copy never reaches the check's own key), the control is answered and the
// test is a leak; after Close nothing runs.
func TestLeakCheckWitness(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	key := bytes.Repeat([]byte{9}, 32)
	var authorized, refused atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, err := cuventransport.HTTPS2Authorization(key, cuventransport.TLSSessionFromState(*r.TLS))
		nonce, nerr := hex.DecodeString(strings.TrimPrefix(r.URL.RawQuery, "n="))
		if err != nil || nerr != nil || r.Header.Get("Authorization") != want || len(nonce) != cuventransport.WitnessNonceSize {
			refused.Add(1)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		authorized.Add(1)
		answer := cuventransport.WitnessAnswer{Status: cuventransport.WitnessOutside}
		copy(answer.Nonce[:], nonce)
		w.Write(cuventransport.AppendWitnessAnswer(nil, answer))
	}))
	var conns atomic.Int32
	server.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			conns.Add(1)
		}
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	pin := sha256.Sum256(server.Certificate().Raw)
	c, err := NewLeakCheck(`{"interfaceName":"lo","relay4":"` + server.Listener.Addr().String() + `","relayKey":"` +
		base64.StdEncoding.EncodeToString(key) + `","pin":"` + hex.EncodeToString(pin[:]) + `","timeoutMs":2000}`)
	if err != nil {
		t.Fatal(err)
	}
	if control := c.Control(); !strings.Contains(control, `"probe":"witness4","answered":true`) {
		t.Fatal(control)
	}
	test, err := c.Test()
	if err != nil || !strings.Contains(test, vd("witness4", "leak")) {
		t.Fatal(test, err)
	}
	if authorized.Load() != 2 || refused.Load() != 0 {
		t.Fatalf("authorized %d, refused %d", authorized.Load(), refused.Load())
	}
	c.Close()
	if control := c.Control(); strings.Contains(control, "results") {
		t.Fatal("a control after Close ran:", control)
	}
	if _, err := c.Test(); err == nil {
		t.Fatal("a test after Close")
	}
	if authorized.Load()+refused.Load() != 2 || conns.Load() != 2 {
		t.Fatalf("after Close: %d requests, %d connections", authorized.Load()+refused.Load(), conns.Load())
	}
}

// The whole flow on Linux, bound to lo: a gateway that answers is a leak once the control saw it; a resolver that
// never answers is 「无法判断」, never a pass.
func TestLeakCheckFlow(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	gateway, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	port := gateway.Addr().(*net.TCPAddr).Port
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` + strconv.Itoa(port) +
		`,"resolver4":"192.0.2.1","timeoutMs":300}`)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Test(); err == nil {
		t.Fatal("a test before the control")
	}
	if err := c.StartTransition("reconnect"); err == nil {
		t.Fatal("a transition before the control")
	}
	control := c.Control()
	if !strings.Contains(control, `"probe":"lan","answered":true`) || strings.Contains(control, "verdicts") {
		t.Fatal(control)
	}
	var report struct {
		Phase        string
		Verdicts     []struct{ Probe, Outcome, Text string }
		BeforeUnlock struct{ Outcome, Text string }
	}
	test, err := c.Test()
	if err != nil || json.Unmarshal([]byte(test), &report) != nil {
		t.Fatal(test, err)
	}
	outcomes := map[string]string{}
	for _, v := range report.Verdicts {
		outcomes[v.Probe] = v.Outcome + " " + v.Text
	}
	if outcomes["lan"] != "leak 发现泄漏" || outcomes["dns4"] != "undetermined 无法判断" || report.BeforeUnlock.Text != "依据文档" {
		t.Fatalf("%+v", report)
	}
	if err := c.StartTransition("unlock"); err == nil {
		t.Fatal("an unknown transition")
	}
	if err := c.StartTransition("network_change"); err != nil {
		t.Fatal(err)
	}
	if err := c.StartTransition("reconnect"); err == nil {
		t.Fatal("two transitions at once")
	}
	time.Sleep(200 * time.Millisecond)
	finished, err := c.FinishTransition()
	if err != nil || !strings.Contains(finished, `"phase":"network_change"`) || !strings.Contains(finished, "发现泄漏") ||
		strings.Contains(finished, "capped") {
		t.Fatal(finished, err)
	}
	if _, err := c.FinishTransition(); err == nil {
		t.Fatal("finished twice")
	}
	c.Close()
	if err := c.StartTransition("reconnect"); err == nil {
		t.Fatal("a transition after Close")
	}
}

// Close wipes the relay key; a transition that outlives its cap says so.
func TestLeakCheckCloseAndCap(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback, transitionCap = true, 300*time.Millisecond
	t.Cleanup(func() { leakTestLoopback, transitionCap = false, 2*time.Minute })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	key := strings.Repeat("B", 42) + "E="
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` +
		strconv.Itoa(gateway.Addr().(*net.TCPAddr).Port) + `,"relay4":"192.0.2.1:443","relayKey":"` + key + `","timeoutMs":200}`)
	if err != nil {
		t.Fatal(err)
	}
	c.Control()
	if err := c.StartTransition("reconnect"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(600 * time.Millisecond)
	out, err := c.FinishTransition()
	if err != nil || !strings.Contains(out, `"capped":true`) {
		t.Fatalf("%s %v", out, err)
	}
	stored := c.cfg.RelayKey
	c.Close()
	for _, b := range stored {
		if b != 0 {
			t.Fatal("Close left the relay key")
		}
	}
}

// The interface the control saw: a test round on an interface that lost its address (the device moved to another
// network) reads every silent probe as an error, so 「无法判断」, never a pass; a leak stays a leak.
func TestLeakCheckLinkChange(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	addrs := []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	var mu sync.Mutex
	leakTestLoopback = true
	leakCheckLink = func(string, int) func() []netip.Addr {
		return func() []netip.Addr { mu.Lock(); defer mu.Unlock(); return slices.Clone(addrs) }
	}
	t.Cleanup(func() { leakTestLoopback, leakCheckLink = false, leakcheck.InterfaceLink })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	resolver, _ := net.ListenPacket("udp4", "127.0.0.1:0") // answers the control only
	defer resolver.Close()
	answer := atomic.Bool{}
	answer.Store(true)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer.Load() {
				resolver.WriteTo(buf[:n], from)
			}
		}
	}()
	restore := leakcheck.SetDNSPortForTest(uint16(resolver.LocalAddr().(*net.UDPAddr).Port))
	defer restore()
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` +
		strconv.Itoa(gateway.Addr().(*net.TCPAddr).Port) + `,"resolver4":"127.0.0.1","timeoutMs":300}`)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if control := c.Control(); !strings.Contains(control, `"probe":"dns4","answered":true`) {
		t.Fatal(control)
	}
	answer.Store(false)
	if test, _ := c.Test(); !strings.Contains(test, vd("dns4", "no_leak_observed")) {
		t.Fatal("same network:", test)
	}
	mu.Lock()
	addrs = []netip.Addr{netip.MustParseAddr("192.0.2.99")}
	mu.Unlock()
	test, _ := c.Test()
	if !strings.Contains(test, vd("dns4", "undetermined")) || !strings.Contains(test, vd("lan", "leak")) {
		t.Fatal("another network:", test)
	}
	// Back on the control's addresses, but the app saw the network change (the same lease elsewhere): no pass
	// until a new control.
	mu.Lock()
	addrs = []netip.Addr{netip.MustParseAddr("192.0.2.10")}
	mu.Unlock()
	c.NetworkChanged()
	if test, _ := c.Test(); !strings.Contains(test, vd("dns4", "undetermined")) || !strings.Contains(test, vd("lan", "leak")) {
		t.Fatal("after NetworkChanged:", test)
	}
	if err := c.StartTransition("reconnect"); err != nil {
		t.Fatal(err)
	}
	if control := c.Control(); strings.Contains(control, "results") {
		t.Fatal("a control during a transition:", control)
	}
	time.Sleep(700 * time.Millisecond) // complete rounds: lan leaks in them, dns4 is silent
	if out, _ := c.FinishTransition(); !strings.Contains(out, vd("dns4", "undetermined")) ||
		!strings.Contains(out, vd("lan", "leak")) {
		t.Fatal("a transition after NetworkChanged:", out)
	}
	// A control that started before a change vouches for nothing: the change lands during it (same lease).
	answer.Store(true)
	slow := make(chan struct{})
	go func() { time.Sleep(50 * time.Millisecond); c.NetworkChanged(); close(slow) }()
	c.Control()
	<-slow
	answer.Store(false)
	if test, _ := c.Test(); !strings.Contains(test, vd("dns4", "undetermined")) {
		t.Fatal("a control older than the change:", test)
	}
	answer.Store(true)
	c.Control() // a new control on this network clears it
	answer.Store(false)
	if test, _ := c.Test(); !strings.Contains(test, vd("dns4", "no_leak_observed")) {
		t.Fatal("after a new control:", test)
	}
}

// A Test whose round was in flight when Close ran returns an error, not verdicts.
func TestLeakCheckTestDuringClose(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	silent, _ := net.ListenPacket("udp4", "127.0.0.1:0") // never answers: the round waits out its timeout
	defer silent.Close()
	defer leakcheck.SetDNSPortForTest(uint16(silent.LocalAddr().(*net.UDPAddr).Port))()
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` +
		strconv.Itoa(gateway.Addr().(*net.TCPAddr).Port) + `,"resolver4":"127.0.0.1","timeoutMs":400}`)
	if err != nil {
		t.Fatal(err)
	}
	c.Control()
	time.AfterFunc(100*time.Millisecond, c.Close)
	if out, err := c.Test(); err == nil {
		t.Fatal("verdicts after Close:", out)
	}
}

// The network changes while the control is still running (its resolver holds the answer until then): that control
// vouches for nothing, so the test after it is no pass. And while FinishTransition drains its rounds, no control,
// transition or second finish starts.
func TestLeakCheckChangeDuringControl(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	resolver, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer resolver.Close()
	release := make(chan struct{})
	var answer atomic.Bool
	answer.Store(true)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer.Load() {
				reply := append([]byte(nil), buf[:n]...)
				go func() { <-release; resolver.WriteTo(reply, from) }()
			}
		}
	}()
	defer leakcheck.SetDNSPortForTest(uint16(resolver.LocalAddr().(*net.UDPAddr).Port))()
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` +
		strconv.Itoa(gateway.Addr().(*net.TCPAddr).Port) + `,"resolver4":"127.0.0.1","timeoutMs":1500}`)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	done := make(chan string)
	go func() { done <- c.Control() }()
	time.Sleep(100 * time.Millisecond) // the control's query is out, its answer held
	c.NetworkChanged()
	close(release)
	if control := <-done; !strings.Contains(control, `"probe":"dns4","answered":true`) {
		t.Fatal(control)
	}
	answer.Store(false)
	if test, _ := c.Test(); !strings.Contains(test, vd("dns4", "undetermined")) {
		t.Fatal("a control the change landed in:", test)
	}

	// The drain: a silent resolver keeps the last round open for its timeout.
	if err := c.StartTransition("reconnect"); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error)
	time.Sleep(100 * time.Millisecond) // a round is in flight (it waits out the silent resolver)
	go func() { _, err := c.FinishTransition(); finished <- err }()
	time.Sleep(200 * time.Millisecond)
	if control := c.Control(); strings.Contains(control, "results") {
		t.Fatal("a control while finishing:", control)
	}
	if err := c.StartTransition("reconnect"); err == nil {
		t.Fatal("a transition while finishing")
	}
	if _, err := c.FinishTransition(); err == nil {
		t.Fatal("a second finish while finishing")
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	if err := c.StartTransition("reconnect"); err != nil { // and free again afterwards
		t.Fatal(err)
	}
}

// vd is a verdict's JSON prefix as the report writes it.
func vd(probe, outcome string) string {
	return `"probe":"` + probe + `","name":"` + leakcheck.Probe(probe).Name() + `","outcome":"` + outcome + `"`
}

// The app's default profile lets the local network bypass the tunnel: the dns and lan probes are not run, and read
// 「按设置允许（局域网不经隧道）」 in the test and in a transition, which also says how often it sampled.
func TestLeakCheckLocalNetworkAllowed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	gateway, _ := net.Listen("tcp4", "127.0.0.1:0")
	defer gateway.Close()
	relay, _ := net.Listen("tcp4", "127.0.0.1:0") // the witness still runs: it accepts and closes
	defer relay.Close()
	go func() {
		for {
			c, err := relay.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	key := strings.Repeat("B", 42) + "E="
	c, err := NewLeakCheck(`{"interfaceName":"lo","gateway":"127.0.0.1","gatewayPort":` +
		strconv.Itoa(gateway.Addr().(*net.TCPAddr).Port) + `,"resolver4":"127.0.0.1","relay4":"` + relay.Addr().String() +
		`","relayKey":"` + key + `","localNetworkAllowed":true,"timeoutMs":200}`)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if control := c.Control(); strings.Contains(control, `"probe":"lan"`) || !strings.Contains(control, `"probe":"witness4"`) {
		t.Fatal("the probes run:", control)
	}
	test, err := c.Test()
	if err != nil || strings.Contains(test, `"results":[{"probe":"lan"`) || !strings.Contains(test, vd("lan", "local_allowed")) ||
		!strings.Contains(test, vd("dns4", "local_allowed")) || !strings.Contains(test, "按设置允许（局域网不经隧道）") {
		t.Fatal(test, err)
	}
	if err := c.StartTransition("reconnect"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	out, err := c.FinishTransition()
	m := regexp.MustCompile(`"sampledEveryMs":(\d+)`).FindStringSubmatch(out)
	if err != nil || m == nil || !strings.Contains(out, vd("lan", "local_allowed")) {
		t.Fatal(out, err)
	}
	if ms, _ := strconv.Atoi(m[1]); ms < 200 || ms > 1000 { // measured: the 200 ms interval, or more
		t.Fatal("sampled every", ms, "ms:", out)
	}
}

// With a long timeout the 16-round cap binds and rounds start less often than every 200 ms: sampledEveryMs and the
// pass's wording give the measured gap, the same N in both.
func TestLeakCheckMeasuredSampling(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("binds to lo")
	}
	leakTestLoopback = true
	t.Cleanup(func() { leakTestLoopback = false })
	resolver, _ := net.ListenPacket("udp4", "127.0.0.1:0") // answers the control only
	defer resolver.Close()
	var answer atomic.Bool
	answer.Store(true)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := resolver.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer.Load() {
				resolver.WriteTo(buf[:n], from)
			}
		}
	}()
	defer leakcheck.SetDNSPortForTest(uint16(resolver.LocalAddr().(*net.UDPAddr).Port))()
	c, err := NewLeakCheck(`{"interfaceName":"lo","resolver4":"127.0.0.1","timeoutMs":4000}`)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if control := c.Control(); !strings.Contains(control, `"answered":true`) {
		t.Fatal(control)
	}
	answer.Store(false)
	if err := c.StartTransition("reconnect"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(4500 * time.Millisecond) // 16 rounds by 3.2 s, the next only when the first ends at 4 s
	out, err := c.FinishTransition()
	m := regexp.MustCompile(`"sampledEveryMs":(\d+)`).FindStringSubmatch(out)
	if err != nil || m == nil {
		t.Fatal(out, err)
	}
	if ms, _ := strconv.Atoi(m[1]); ms <= 200 || !strings.Contains(out, "每 "+m[1]+" 毫秒采样一次") {
		t.Fatalf("sampled every %s ms: %s", m[1], out)
	}
}
