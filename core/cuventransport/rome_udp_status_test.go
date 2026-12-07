package cuventransport

import (
	"testing"

	"github.com/yujielab/cuven-vpn/core/rome"
)

// A ROME_UDP_STATUS of an opened flow carries error 0 (ROME-v1 §7.1: "200 | 0 none | Open"), and every error type
// its own code.
func TestRomeUDPErrorCodes(t *testing.T) {
	for errType, want := range map[string]uint64{
		"":                  rome.UDPErrNone,
		rome.ErrRequest:     rome.UDPErrRequest,
		rome.ErrProhibited:  rome.UDPErrProhibited,
		rome.ErrTerminated:  rome.UDPErrTerminated,
		rome.ErrLimit:       rome.UDPErrLimit,
		rome.ErrDNS:         rome.UDPErrDNS,
		rome.ErrUnroutable:  rome.UDPErrUnroutable,
		rome.ErrUnavailable: rome.UDPErrUnavailable,
		rome.ErrDNSTimeout:  rome.UDPErrDNSTimeout,
	} {
		if got := romeUDPError(errType); got != want {
			t.Errorf("romeUDPError(%q) = %d, want %d", errType, got, want)
		}
	}
}
