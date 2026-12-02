package mobile

import logs "github.com/yujielab/cuven-vpn/core/internal/quiet"

// quiet keeps the framework silent (DESIGN13 H1): gomobile sends Go's standard logger to the system log, where a
// line could carry an address or a name, and gVisor and the quic-go fork write through loggers of their own. Every
// exported function and method of this package calls quiet first (TestQuietAtEveryEntry), so whatever the
// extension calls first, nothing of the core reaches os_log. Once silent it costs an uncontended mutex and two
// atomic loads per call, a few nanoseconds against a batch of up to 64 packets.
func quiet() { logs.Silence() }
