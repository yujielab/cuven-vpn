// Package quiet keeps Cuven's gomobile frameworks silent (DESIGN13 H1). gomobile sends Go's standard logger to the
// system log (os_log, subsystem org.golang.mobile), where one line could carry an address or a name, and the
// vendored gVisor stack and the quic-go fork write through loggers of their own. Every exported entry of the mobile
// packages (core/mobile, mobileenroll, mobileexempt, mobilespeed, mobilemodules) calls Silence first.
package quiet

import (
	"io"
	"log"
	"time"

	"github.com/quic-go/quic-go"
	gvlog "gvisor.dev/gvisor/pkg/log"
)

// Silence points Go's standard logger at io.Discard, gives gVisor's logger an emitter that drops everything, and
// silences the quic-go fork (its patch 17). It is idempotent and cheap once silent (an uncontended mutex and two
// atomic loads), so it runs at every entry rather than once: if anything pointed a logger elsewhere since the last
// entry, the next entry silences it again.
func Silence() {
	if log.Writer() != io.Discard {
		log.SetOutput(io.Discard)
	}
	if _, ok := gvlog.Log().Emitter.(discard); !ok {
		gvlog.SetTarget(discard{})
	}
	if !quic.LogsSilenced() {
		quic.SilenceLogs()
	}
}

// Silent reports whether the standard logger, gVisor's logger and the quic-go fork are all silent.
func Silent() bool {
	_, gvisor := gvlog.Log().Emitter.(discard)
	return log.Writer() == io.Discard && gvisor && quic.LogsSilenced()
}

// discard is gVisor's emitter for nothing: it never even formats the message.
type discard struct{}

func (discard) Emit(int, gvlog.Level, time.Time, string, ...any) {}
