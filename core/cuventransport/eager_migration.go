package cuventransport

import "sync/atomic"

// Eager migration (R18 robustness, handover; prototype, DEFAULT OFF): the relay's HTTPS/3 listeners follow a
// client to a new address on its first non-probing packet there, before the address is validated, under the
// three-times anti-amplification limit (quic-go's R18 handover patch, quic.Config.MigrateBeforeValidation). The
// relay's -eager-migration sets it before the listeners start.
var eagerMigration atomic.Bool

// SetEagerMigration turns it on or off for listeners created afterwards.
func SetEagerMigration(on bool) { eagerMigration.Store(on) }
