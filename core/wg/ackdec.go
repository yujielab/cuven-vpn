package wg

import "sync/atomic"

// quicAckDecimation is the HTTPS/3 carrier's ACK decimation (quic-go patch 28): once the relay's downstream carries
// bulk data the client acknowledges every 10 ack-eliciting packets or a quarter of the minimum RTT (never later than
// max_ack_delay) instead of every 2; gaps and ECN-CE marks are still acknowledged at once. The relay then receives,
// decrypts and processes about a fifth of the ACKs, and the client sends fewer packets. Nothing else on the wire
// changes, and no NEG position is needed. Off until the cost-and-loss A/B sets the default.
var quicAckDecimation atomic.Bool

// carrierAckDecimation is whether an HTTPS/3 carrier of cfg's tunnel decimates its ACKs.
func carrierAckDecimation(cfg Config) bool { return cfg.QUICAckDecimation || quicAckDecimation.Load() }

// SetQUICAckDecimation switches ACK decimation for HTTPS/3 carriers dialled from now on.
func SetQUICAckDecimation(on bool) { quicAckDecimation.Store(on) }
