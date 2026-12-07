//go:build ios

package mobile

import wgdevice "golang.zx2c4.com/wireguard/device"

// The extension's wireguard-go caps (owner plan A4): 64-packet queues, and a message-buffer pool of 256 buffers of
// wgdevice.MaxSegmentSize each (≈ 425 KiB on iOS), which bounds every byte the device holds in flight; the defaults
// (1024 of each) let peak memory spike under a burst. A full pool blocks the reader until a buffer is returned, so
// the cap holds packets back rather than growing the heap.
const (
	wgQueuePackets = 64
	wgPoolBuffers  = 256
)

// capWireGuardQueues sets the caps (iOS only: elsewhere wireguard-go declares them as constants); it runs before any device is made (wgdevice.NewDevice reads them).
func capWireGuardQueues() {
	wgdevice.QueueStagedSize = wgQueuePackets
	wgdevice.QueueOutboundSize = wgQueuePackets
	wgdevice.QueueInboundSize = wgQueuePackets
	wgdevice.QueueHandshakeSize = wgQueuePackets
	wgdevice.PreallocatedBuffersPerPool = wgPoolBuffers
}

func init() { capWireGuardQueues() }
