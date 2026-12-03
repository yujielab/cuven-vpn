package mobile

import "testing"

// TestDialFirstOffByDefault (DESIGN17 owner decision: 实验性, off by default): the options a new engine gives its next
// Hysteria 2 session, and the 例外网络 layer's direct relay without "dialFirst", do not dial first; SetDialFirst and
// "dialFirst":true turn it on.
func TestDialFirstOffByDefault(t *testing.T) {
	e := NewEngine()
	if e.hy2TunnelOptions(1280, false).DialFirst {
		t.Fatal("the engine dials first by default")
	}
	e.SetDialFirst(true)
	if !e.hy2TunnelOptions(1280, false).DialFirst {
		t.Fatal("SetDialFirst(true) does not reach the session's options")
	}
	e.SetDialFirst(false)
	if e.hy2TunnelOptions(1280, false).DialFirst {
		t.Fatal("SetDialFirst(false) does not reach the session's options")
	}
	for config, want := range map[string]bool{
		`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280}`:                   false,
		`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280,"dialFirst":false}`: false,
		`{"resolver":"198.19.255.9","upstream":["1.1.1.1"],"ipv4":true,"mtu":1280,"dialFirst":true}`:  true,
	} {
		b, err := NewBypass(config)
		if err != nil {
			t.Fatal(err)
		}
		got := b.director.DirectOptions().DialFirst
		b.Close()
		if got != want {
			t.Fatalf("%s: direct relay dial-first %v, want %v", config, got, want)
		}
	}
}
