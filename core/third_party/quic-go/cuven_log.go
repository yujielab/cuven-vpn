package quic

import "github.com/quic-go/quic-go/internal/utils"

// Cuven: patch 17. SilenceLogs stops every message quic-go writes through the process's standard logger, for the
// rest of the process: its own logger, the UDP buffer warnings and the qlog messages. Cuven's mobile frameworks call
// it at every exported entry (core/internal/quiet), so the fork stays silent even if the standard logger were later
// pointed somewhere other than io.Discard. A process that never calls it, such as the relay, logs as upstream does.
func SilenceLogs() { utils.Silence() }

// LogsSilenced reports whether SilenceLogs was called.
func LogsSilenced() bool { return utils.Silenced() }
