package udp

import (
	"sync/atomic"

	"github.com/quic-go/quic-go/internal/protocol"
)

// Cuven: patch 41. readSize is how many bytes of each datagram a socket reads: upstream's 1452 unless
// SetReadSize raised it (a longer datagram is truncated and fails decryption, as upstream). It is process-wide
// because a server's socket reads before it knows the connection.
var readSize atomic.Int64

// ReadSize returns the bytes a socket reads per datagram.
func ReadSize() int {
	if n := readSize.Load(); n > 0 {
		return int(n)
	}
	return protocol.MaxPacketBufferSize
}

// SetReadSize sets the bytes a socket reads per datagram, clamped to [1452, 1472]; 0 restores 1452.
func SetReadSize(n int) {
	if n <= 0 {
		readSize.Store(0)
		return
	}
	readSize.Store(int64(min(max(n, protocol.MaxPacketBufferSize), protocol.MaxPacketBufferCap)))
}
