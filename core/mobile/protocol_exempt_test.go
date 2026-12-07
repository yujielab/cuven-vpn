package mobile

import (
	"net/netip"
	"testing"
	"time"
)

// 例外网络 under Rome and across a switch: the exemption layer sits in front of the engine, so an exempt name is
// answered by its resolver and its flows go out directly, never into either backend; other traffic goes into the
// running protocol, whichever it is.
func TestExemptionsHoldOnRomeAndAcrossSwitch(t *testing.T) {
	fastDrain(t)
	link, relay := strictRelay(t)
	sol := &solomonStandIn{}
	sol.install(t)
	bypass, err := NewBypass(`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"serverHosts":["rometest.invalid"],"ipv4":true,"ipv6":false,"mtu":1280}`)
	if err != nil {
		t.Fatal(err)
	}
	defer bypass.Close()
	if err := bypass.SetRules(`{"v":1,"enabled":true,"revision":1,"rules":[{"domain":"exempt-test.com","exact":false}]}`); err != nil {
		t.Fatal(err)
	}
	e := NewEngine()
	defer e.Stop()
	if err := e.StartRome(link, 1280, false, false); err != nil {
		t.Fatal(err)
	}
	if err := e.SetSolomonParams("192.0.2.1:51820", "k", "k", "", "k", 1280, false, false, false, "", "", 0); err != nil {
		t.Fatal(err)
	}
	bypass.Attach(e)

	client := netip.MustParseAddrPort("10.77.0.2:53001")
	resolver := netip.MustParseAddrPort("198.19.255.9:53")
	sentToEngine := func() int64 { return e.payload.packetsSent.Load() }

	// The exempt name's query is answered by the layer: nothing reaches Rome.
	check := func(phase string) {
		t.Helper()
		before := sentToEngine()
		if err := bypass.WriteBatch(encodeTestBatch(bypassTestPacket(client, resolver, dnsQueryMessage("www.exempt-test.com")))); err != nil {
			t.Fatal(err)
		}
		answer := readBypass(t, bypass)
		if len(answer) < 32 || netip.AddrFrom4([4]byte(answer[12:16])) != resolver.Addr() {
			t.Fatalf("%s: no answer from the exemption resolver", phase)
		}
		synthetic := netip.AddrFrom4([4]byte(answer[len(answer)-4:])) // the A record's address
		// A flow to the exempt name's address goes out directly.
		syn := tcpPacket(client.Addr().As4(), synthetic.As4(), 40100, 443, pfSYN)
		if err := bypass.WriteBatch(encodeTestBatch(syn)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		if n := sentToEngine() - before; n != 0 {
			t.Fatalf("%s: %d packets of an exempt name reached the engine (%s)", phase, n, e.ProtocolState())
		}
		// Control: a packet to an ordinary destination goes into the running protocol.
		other := bypassTestPacket(netip.MustParseAddrPort("10.77.0.2:53002"), netip.MustParseAddrPort("198.51.100.20:9"), []byte("x"))
		if err := bypass.WriteBatch(encodeTestBatch(other)); err != nil {
			t.Fatal(err)
		}
		if n := sentToEngine() - before; n != 1 {
			t.Fatalf("%s: %d ordinary packets reached the engine, want 1", phase, n)
		}
	}
	check("on Rome")
	if err := e.SwitchProtocol(ProtocolSolomon); err != nil {
		t.Fatal(err)
	}
	check("during the switch's drain")
	waitDrained(t, e)
	check("on Solomon")
	if sol.opened.Load() != 0 {
		t.Fatal("an exempt TCP flow was carried by Solomon")
	}
	_ = relay
}

// readBypass returns the exemption layer's next packet to the device.
func readBypass(t *testing.T, b *Bypass) []byte {
	t.Helper()
	got := make(chan []byte, 1)
	go func() {
		batch, err := b.ReadBatch()
		if err != nil {
			got <- nil
			return
		}
		got <- decodeTestBatch(t, batch)[0]
	}()
	select {
	case p := <-got:
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("the exemption layer did not answer")
		return nil
	}
}
