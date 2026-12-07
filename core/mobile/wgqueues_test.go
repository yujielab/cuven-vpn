//go:build ios

package mobile

import (
	"os"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// stubTUN is a TUN that never delivers a packet.
type stubTUN struct{ events chan tun.Event }

func (s stubTUN) File() *os.File                                           { return nil }
func (s stubTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) { select {} }
func (s stubTUN) Write(bufs [][]byte, offset int) (int, error)             { return len(bufs), nil }
func (s stubTUN) MTU() (int, error)                                        { return 1280, nil }
func (s stubTUN) Name() (string, error)                                    { return "stub", nil }
func (s stubTUN) Events() <-chan tun.Event                                 { return s.events }
func (s stubTUN) Close() error                                             { return nil }
func (s stubTUN) BatchSize() int                                           { return 1 }

// TestWireGuardQueueCap checks that a device made after capWireGuardQueues allocates at most wgPoolBuffers message
// buffers: the next Get blocks until one is returned.
func TestWireGuardQueueCap(t *testing.T) {
	saved := []int{device.QueueStagedSize, device.QueueOutboundSize, device.QueueInboundSize, device.QueueHandshakeSize}
	savedPool := device.PreallocatedBuffersPerPool
	t.Cleanup(func() {
		device.QueueStagedSize, device.QueueOutboundSize, device.QueueInboundSize, device.QueueHandshakeSize = saved[0], saved[1], saved[2], saved[3]
		device.PreallocatedBuffersPerPool = savedPool
	})
	capWireGuardQueues()
	if device.QueueOutboundSize != wgQueuePackets || device.QueueInboundSize != wgQueuePackets ||
		device.QueueStagedSize != wgQueuePackets || device.QueueHandshakeSize != wgQueuePackets {
		t.Fatalf("queues not capped")
	}
	d := device.NewDevice(stubTUN{events: make(chan tun.Event)}, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	var bufs []*[device.MaxMessageSize]byte
	for range wgPoolBuffers {
		bufs = append(bufs, d.GetMessageBuffer())
	}
	got := make(chan struct{})
	go func() { b := d.GetMessageBuffer(); d.PutMessageBuffer(b); close(got) }()
	select {
	case <-got:
		t.Fatalf("a %dth buffer was handed out", wgPoolBuffers+1)
	case <-time.After(200 * time.Millisecond):
	}
	d.PutMessageBuffer(bufs[0])
	<-got // returned once one is free
	for _, b := range bufs[1:] {
		d.PutMessageBuffer(b)
	}
}
