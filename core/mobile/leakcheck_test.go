package mobile

import (
	"encoding/json"
	"net"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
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
	} {
		if _, err := NewLeakCheck(bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	c, err := NewLeakCheck(`{"interfaceName":"eth0","interfaceIndex":4,"relay4":"192.0.2.1:443","relay6":"[2001:db8::1]:443","relayKey":"` + key +
		`","pin":"` + strings.Repeat("ab", 32) + `","resolver4":"192.168.1.1","resolver6":"fe80::1%en0","gateway":"192.168.1.1"}`)
	if err != nil || len(c.cfg.Probes()) != 5 {
		t.Fatalf("%v", err)
	}
	c.Close()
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
	if err != nil || !strings.Contains(finished, `"phase":"network_change"`) || !strings.Contains(finished, "发现泄漏") {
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
