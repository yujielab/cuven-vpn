//go:build sim

package wg

import "sync/atomic"

// The idle-send census (R21 mobile-9, internal/sim's TestIdleSendCensus): each place that makes the client send
// names itself just before it sends, and the Sim matches the names to the packets on its path by virtual time.

var sendCensus atomic.Pointer[func(source string)]

// SetSendCensus installs f as the census (nil: none). f runs on the sender's goroutine.
func SetSendCensus(f func(source string)) {
	if f == nil {
		sendCensus.Store(nil)
		return
	}
	sendCensus.Store(&f)
}

func censusSend(source string) {
	if f := sendCensus.Load(); f != nil {
		(*f)(source)
	}
}
