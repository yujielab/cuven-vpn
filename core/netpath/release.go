package netpath

import "time"

// Releasing retired sockets (DESIGN15 I8d, ROADMAP16 C7), once the connection hopped (D15-I8, 实验性). A QUIC
// transport cannot be closed while its connection lives (closing it would close the connection), so a retired path
// keeps its OS socket until Close and MaxPaths caps the migrations of a connection: stage 11's behaviour, kept for
// every connection that never hops. After a Hop, a retired path keeps delivering late packets for releaseLinger,
// then its OS socket is closed while the pathConn and its transport stay: reads wait for Close, writes are dropped.
// Only open OS sockets then count towards MaxPaths; maxRetained bounds what stays in memory.

// releaseLinger is how long a retired path still receives (a variable for tests).
var releaseLinger = 3 * time.Second

const (
	// maxRetained bounds the paths, released or not, one connection keeps until Close.
	maxRetained = 64
)

// release closes the OS socket of a retired path. It is idempotent and does nothing on a path that is not
// retired.
func (c *pathConn) release() {
	if !c.retired.Load() || !c.released.CompareAndSwap(false, true) {
		return
	}
	_ = c.UDPConn.Close()
}

// retireLater retires socket now and releases it after releaseLinger.
func retireLater(socket *pathConn) {
	socket.retire()
	time.AfterFunc(releaseLinger, socket.release)
}
