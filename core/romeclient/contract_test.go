package romeclient

import (
	"context"
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// The contract's stubs compile together and fail closed: no carrier, no UDP, nothing resumable, no tickets.
func TestContractStubsFailClosed(t *testing.T) {
	s := New(Config{})
	relay := s.Relay()
	if relay.OpenTCP == nil || relay.OpenUDP == nil || relay.Done == nil {
		t.Fatal("incomplete relay")
	}
	if err := s.Start(context.Background()); err == nil {
		t.Fatal("Start succeeded without carriers")
	}
	if _, err := relay.OpenUDP(); err == nil {
		t.Fatal("UDP opened without the mux")
	}
	if _, _, ok := NewTicketStore(rome.Link{}).Take(); ok {
		t.Fatal("the stub store gave a ticket")
	}
	if b := (&noResume{}); b.Resumable() { // the stub itself: S1 installs the real buffer (resume.go)
		t.Fatal("the stub buffer is resumable")
	}
	_ = s.Close()
	_ = s.Close()
	select {
	case <-s.Done():
	default:
		t.Fatal("Done not closed")
	}
}
