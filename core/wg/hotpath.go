package wg

import (
	"sync/atomic"

	"github.com/yujielab/cuven-vpn/core/internal/sendq"
)

// Client hot-path switches (DESIGN19 §2.2 COST-1 / COST-3 stage A). Each one selects an allocation- or copy-free
// variant of a per-packet step; off is the former path, kept as the A/B control arm. The defaults are the
// expected winners; the final measurement sets the real ones. A switch is read when a carrier or tunnel is made
// (or per packet where noted), so flipping one affects new carriers and tunnels.
var (
	// hotSealedDatagram (H1): the HTTPS/3 carrier's data envelopes are sealed with room for the CONNECT-UDP
	// prefix in front and handed to quic-go as they are (quic-go patch 31): one allocation per packet and no copy
	// after the seal, instead of the seal's buffer, the writer's framing copy, http3's prefix copy and quic-go's
	// frame copy.
	hotSealedDatagram atomic.Bool
	// hotSealedCapsule (H6): the TCP carrier's data envelopes are sealed with room for the DATAGRAM capsule header,
	// so the capsule is the sealed buffer itself (no second allocation and copy).
	hotSealedCapsule atomic.Bool
	// hotOwnedReceive (H3): an envelope the carrier already copied out of its socket buffer (HTTPS/3 datagrams and
	// capsules, TCP capsules) goes to the bind as it is, without the pump's copy into a pooled buffer.
	hotOwnedReceive atomic.Bool
	// hotTUNPool (H4): the in-memory TUN keeps the packets between the app and wireguard-go in pooled buffers
	// instead of a new slice per packet, in both directions (read per packet).
	hotTUNPool atomic.Bool
	// hotBatchWake (H5, COST-3 stage A): a batch of WireGuard messages from the bind wakes the HTTPS/3 or TCP
	// writer once, after the whole batch is queued, rather than once per message.
	hotBatchWake atomic.Bool
	// hotLargeBatch (COST-3 stage A): wireguard-go moves up to packetBatchSizeLarge (64) packets per call between
	// the TUN, its workers and the bind instead of packetBatchSize (8): fewer calls and goroutine wakes per burst.
	// It never waits to fill a batch (memoryTUN.Read and the bind's receive return what is there), and wireguard-go's
	// buffer pools are bounded on iOS (PreallocatedBuffersPerPool), so steady memory does not grow. Read when a
	// tunnel's WireGuard device is made.
	hotLargeBatch atomic.Bool
	// hotDirectDatagrams (H7): the HTTPS/3 carrier's datagram reader hands each envelope to the bind's sink itself,
	// rather than through the carrier's incoming queue and the manager's pump goroutine: one goroutine hop and
	// one channel fewer per downlink packet. Capsules still go through the pump. Read when the pump starts.
	hotDirectDatagrams atomic.Bool
	// hotFewerClocks (H8): the HTTPS/3 writer checks whether to pass the round trip to its queue on one envelope in
	// rttCheckEvery instead of reading the clock for every envelope (the update stays about once a second under
	// load; at a trickle it may wait for rttCheckEvery envelopes). Read per envelope.
	hotFewerClocks atomic.Bool
)

// rttCheckEvery is H8's spacing.
const rttCheckEvery = 32

// packetBatchSizeLarge is hotLargeBatch's batch size.
const packetBatchSizeLarge = 64

// batchSize is the batch size wireguard-go is given now.
func batchSize() int {
	if hotLargeBatch.Load() {
		return packetBatchSizeLarge
	}
	return packetBatchSize
}

func init() {
	hotSealedDatagram.Store(true)
	hotSealedCapsule.Store(true)
	hotOwnedReceive.Store(true)
	hotTUNPool.Store(true)
	hotBatchWake.Store(true)
	// Off: wire measured 64 no better than 8 (claude/r16-wire); packetBatchSize / SetPacketBatchSize rules then.
	hotLargeBatch.Store(false)
	hotDirectDatagrams.Store(true)
	hotFewerClocks.Store(true)
}

// HotPath names the switches for SetHotPath.
type HotPath struct {
	SealedDatagram, SealedCapsule, OwnedReceive, TUNPool, BatchWake, LargeBatch, DirectDatagrams, FewerClocks bool
}

// DefaultHotPath is every switch at its default.
func DefaultHotPath() HotPath {
	return HotPath{SealedDatagram: true, SealedCapsule: true, OwnedReceive: true, TUNPool: true, BatchWake: true, LargeBatch: false, DirectDatagrams: true, FewerClocks: true}
}

// SetHotPath sets the client hot-path switches; HotPath{} is the former path everywhere (the control arm).
func SetHotPath(h HotPath) {
	hotSealedDatagram.Store(h.SealedDatagram)
	hotSealedCapsule.Store(h.SealedCapsule)
	hotOwnedReceive.Store(h.OwnedReceive)
	hotTUNPool.Store(h.TUNPool)
	hotBatchWake.Store(h.BatchWake)
	hotLargeBatch.Store(h.LargeBatch)
	hotDirectDatagrams.Store(h.DirectDatagrams)
	hotFewerClocks.Store(h.FewerClocks)
}

// CurrentHotPath reports the switches.
func CurrentHotPath() HotPath {
	return HotPath{
		SealedDatagram: hotSealedDatagram.Load(), SealedCapsule: hotSealedCapsule.Load(),
		OwnedReceive: hotOwnedReceive.Load(), TUNPool: hotTUNPool.Load(), BatchWake: hotBatchWake.Load(),
		LargeBatch: hotLargeBatch.Load(), DirectDatagrams: hotDirectDatagrams.Load(),
		FewerClocks: hotFewerClocks.Load(),
	}
}

// sealedWriter is a carrier that takes data envelopes sealed with headroom in front (H1, H6).
type sealedWriter interface {
	// sealHeadroom is the room the carrier wants in front of the envelope, or -1 when it takes plain envelopes now.
	sealHeadroom() int
	// writeSealed queues buf, whose envelope is buf[headroom:]; the carrier keeps buf. eligible is
	// bypassEligibleWriter's mark; tag is the envelope's inner-flow tag (flow_sched.go), zero when untagged.
	writeSealed(buf []byte, headroom int, eligible bool, tag sendq.Tag) error
}

// batchWriter is a carrier whose writer can be woken once per batch (H5).
type batchWriter interface {
	// holdWake makes the carrier's pushes skip the writer's wake until releaseWake; it reports false when the
	// carrier does not batch now.
	holdWake() bool
	releaseWake()
}
