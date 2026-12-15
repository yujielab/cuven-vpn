//go:build sim

package wg

import (
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

// In the sim build every WireGuard device a tunnel creates stays reachable for the process's life. wireguard-go sets
// finalizers on a device's queues (flushInboundQueue) that receive from channels made in the testing/synctest bubble;
// a finalizer runs outside any bubble, so Go aborts the binary ("receive on synctest channel from outside bubble").
// internal/sim keeps its stacks the same way, but a device whose Open failed was never reachable from a stack.
// The queues belong to the PEERS (device/peer.go: peer.queue.inbound), and a kept device still drops its peers:
// Close removes them all and a rescue re-adds the peer (RemovePeer, configurePeer). So every configured peer is
// kept too (TestCoverHOL aborted the sim run in CI with the devices alone kept).
var simKept struct {
	sync.Mutex
	devices []*device.Device
	peers   []*device.Peer
}

func init() {
	simKeepDevice = func(d *device.Device) {
		simKept.Lock()
		simKept.devices = append(simKept.devices, d)
		simKept.Unlock()
	}
	simKeepPeer = func(p *device.Peer) {
		if p == nil {
			return
		}
		simKept.Lock()
		simKept.peers = append(simKept.peers, p)
		simKept.Unlock()
	}
}

// SimCounters are the current carrier's cumulative counters as the throttle controller reads them, for the Cuven
// Sim's windows (builds with the tag sim only).
type SimCounters struct {
	Carrier                         string
	PacketsSent, PacketsLost        uint64
	PacketsReceived, PacketsMissing uint64
	BytesSent, BytesReceived        uint64
	SRTT, MinRTT                    time.Duration
}

// SimCounters returns the current carrier's counters; ok is false while the tunnel reconnects.
func (t *Tunnel) SimCounters() (SimCounters, bool) {
	if t.mgr == nil {
		return SimCounters{}, false
	}
	ac := t.mgr.current.Load()
	if ac == nil {
		return SimCounters{}, false
	}
	s := ac.conn.stats()
	return SimCounters{
		Carrier: ac.conn.kind().String(), PacketsSent: s.packetsSent, PacketsLost: s.packetsLost,
		PacketsReceived: s.packetsReceived, PacketsMissing: s.packetsMissing,
		BytesSent: s.bytesSent, BytesReceived: s.bytesReceived, SRTT: s.srtt, MinRTT: s.minRTT,
	}, true
}
