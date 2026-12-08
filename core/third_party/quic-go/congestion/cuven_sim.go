package congestion

import (
	"math/rand"

	"github.com/quic-go/quic-go/internal/congestion/bbr"
	"github.com/quic-go/quic-go/internal/utils"
)

// Cuven: patch 36. What a simulation needs to drive the built-in controllers without a connection.

// RTTStats is the connection's RTT statistics type: the built-in controllers take no other as State.RTT.
type RTTStats = utils.RTTStats

// NewRTTStats returns RTT statistics for a simulated connection; feed it with UpdateRTT.
func NewRTTStats() *RTTStats { return utils.NewRTTStats() }

// SimSeed makes BBRv1's one random choice (the PROBE_BW gain cycle's starting phase) follow seed, for every BBRv1
// sender of the process from then on. It is not safe for concurrent use with running connections: for simulation
// tests only, in a test binary that runs no connection at the same time.
func SimSeed(seed int64) { bbr.RandInt31n = rand.New(rand.NewSource(seed)).Int31n }
