package netpath

import (
	"testing"
	"time"
)

func TestCarrierMemory(t *testing.T) {
	var m CarrierMemory
	now := time.Now()
	m.SetQUICBlocked("", true, now)
	m.SetRTT("", time.Second)
	if m.QUICBlocked("", now) || m.RTT("") != 0 {
		t.Fatal("the unknown network was remembered")
	}
	m.SetQUICBlocked("1/en0", true, now)
	if !m.QUICBlocked("1/en0", now) || m.QUICBlocked("1/en0", now.Add(QUICBlockedFor)) || m.QUICBlocked("2/pdp_ip0", now) {
		t.Fatal("blocked mark wrong")
	}
	m.SetQUICBlocked("1/en0", false, now)
	if m.QUICBlocked("1/en0", now) {
		t.Fatal("not cleared")
	}
	// The RTT is smoothed: one slow sample moves it by an eighth.
	m.SetRTT("1/en0", 80*time.Millisecond)
	m.SetRTT("1/en0", 880*time.Millisecond)
	if got := m.RTT("1/en0"); got != 180*time.Millisecond {
		t.Fatalf("RTT %v, want 180ms", got)
	}
	for i := range maxNetworks + 1 {
		m.SetRTT(string(rune('a'+i)), time.Millisecond)
	}
	if m.RTT("1/en0") != 0 || len(m.nets) != maxNetworks {
		t.Fatalf("not bounded: %d networks", len(m.nets))
	}
}
