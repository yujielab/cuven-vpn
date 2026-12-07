package wg

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"

	"github.com/yujielab/cuven-vpn/core/internal/fq"
)

// packetBatchSize is how many packets wireguard-go moves per call between the tunnel, its crypto and the bind
// (DESIGN19 COST-3 stage A). 64 measured the same as 8 in TestPerfRelayCost (2 runs each, HTTPS/3 flood), so it
// stays 8, which holds less memory in the extension. wireguard-go reads it once per device.
var packetBatchSize = 8

// SetPacketBatchSize sets packetBatchSize for devices created afterwards (1–128).
func SetPacketBatchSize(n int) { packetBatchSize = min(max(n, 1), 128) }

const (
	// packetQueueSize bounds each direction between the app's packet flow and
	// wireguard-go. 128 dropped uplink bursts (BENCH7); a full queue still
	// drops, as a network interface does.
	packetQueueSize = 512
)

type memoryTUN struct {
	mtu     int
	batch   int // BatchSize, fixed when made (hotLargeBatch)
	ingress chan []byte
	egress  chan []byte
	done    chan struct{}
	events  chan tun.Event
	close   sync.Once
	// written is when wireguard-go last delivered a packet (wall-clock Unix nanoseconds): one it authenticated and
	// decrypted, which no relay can forge. The reconnect storm guard reads it (carriers_supervise.go).
	written atomic.Int64
	// fq, when set (FQ-TUNNEL U, fairqueue.go), replaces ingress: packets wait per inner flow and Read takes them
	// only while gate reports room in the carrier's queue.
	fq   *fq.Queue
	gate func() (room bool, rtt time.Duration, wait <-chan struct{})
}

var _ tun.Device = (*memoryTUN)(nil)

func newMemoryTUN(mtu int) *memoryTUN {
	return &memoryTUN{
		mtu:     mtu,
		batch:   batchSize(),
		ingress: make(chan []byte, packetQueueSize),
		egress:  make(chan []byte, packetQueueSize),
		done:    make(chan struct{}),
		events:  make(chan tun.Event),
	}
}

func (t *memoryTUN) File() *os.File           { return nil }
func (t *memoryTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *memoryTUN) Name() (string, error)    { return "Cuven", nil }
func (t *memoryTUN) Events() <-chan tun.Event { return t.events }
func (t *memoryTUN) BatchSize() int           { return t.batch }

func (t *memoryTUN) Close() error {
	t.close.Do(func() {
		close(t.done)
		close(t.events)
	})
	return nil
}

func (t *memoryTUN) inject(packet []byte) error {
	select {
	case <-t.done:
		return net.ErrClosed
	default:
	}
	if t.fq != nil {
		t.fq.Push(packet)
		return nil
	}
	// Avoid allocating when a blocked peer has filled the queue. Only the
	// app's single packet-pump writer submits outgoing packets.
	if len(t.ingress) == cap(t.ingress) {
		return nil
	}
	select {
	case t.ingress <- tunClone(packet):
		return nil
	case <-t.done:
		return net.ErrClosed
	default:
		return nil
	}
}

func (t *memoryTUN) Read(buffers [][]byte, sizes []int, offset int) (int, error) {
	if t.fq != nil {
		return t.readFQ(buffers, sizes, offset)
	}
	var packet []byte
	select {
	case <-t.done:
		return 0, os.ErrClosed
	case packet = <-t.ingress:
	}
	for index, buffer := range buffers {
		if len(buffer)-offset < len(packet) {
			return index, io.ErrShortBuffer
		}
		sizes[index] = copy(buffer[offset:], packet)
		tunRelease(packet)
		if index == len(buffers)-1 {
			return len(buffers), nil
		}
		select {
		case <-t.done:
			return index + 1, os.ErrClosed
		case packet = <-t.ingress:
		default:
			return index + 1, nil
		}
	}
	return 0, nil
}

func (t *memoryTUN) Write(buffers [][]byte, offset int) (int, error) {
	if len(buffers) > 0 {
		t.written.Store(time.Now().UnixNano())
	}
	for index, buffer := range buffers {
		select {
		case <-t.done:
			return index, os.ErrClosed
		default:
		}
		if len(t.egress) == cap(t.egress) || len(buffer)-offset > t.mtu {
			continue
		}
		select {
		case t.egress <- tunClone(buffer[offset:]):
		case <-t.done:
			return index, os.ErrClosed
		default:
		}
	}
	return len(buffers), nil
}

func validIPPacket(packet []byte) bool {
	if len(packet) == 0 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return false
		}
		headerSize := int(packet[0]&0x0f) * 4
		return headerSize >= 20 && headerSize <= len(packet) && int(binary.BigEndian.Uint16(packet[2:4])) == len(packet)
	case 6:
		return len(packet) >= 40 && int(binary.BigEndian.Uint16(packet[4:6]))+40 == len(packet)
	default:
		return false
	}
}

// tunBufferSize is the size of the TUN's pooled packet buffers (H4, hotpath.go); a longer packet gets a slice of
// its own. It holds the tunnel's MTU (wireGuardMTU) and is no allocator size class or power of two, so a slice
// from elsewhere (the TCP-TERM netstack's packets share the egress queue) is never taken for a pooled one.
const tunBufferSize = 1544

var tunBuffers = sync.Pool{New: func() any { return new([tunBufferSize]byte) }}

// tunClone copies packet into a pooled buffer under H4, or into a new slice.
func tunClone(packet []byte) []byte {
	if len(packet) > tunBufferSize || !hotTUNPool.Load() {
		return slices.Clone(packet)
	}
	buf := tunBuffers.Get().(*[tunBufferSize]byte)
	return buf[:copy(buf[:], packet)]
}

// tunRelease returns a packet tunClone made to the pool once its holder is done with it. A slice of another
// capacity is left to the collector. The caller must own packet: nothing may read it afterwards.
func tunRelease(packet []byte) {
	if cap(packet) == tunBufferSize {
		tunBuffers.Put((*[tunBufferSize]byte)(packet[:tunBufferSize]))
	}
}
