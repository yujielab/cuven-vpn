package cuventransport

import (
	"io"
	"net"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// RelayUpstreamBatch (Solomon push, CPU per GB; on by default) makes a relay session read its WireGuard upstream
// with recvmmsg, up to relayUpstreamBatch datagrams per system call, instead of one read per datagram. The relay's
// downlink spent most of its non-crypto time in one read syscall per packet (TestPerfRelayCost). Off, or on an
// upstream that is not a UDP socket (chain mode, the Cuven Sim), it reads one at a time.
var RelayUpstreamBatch = true

const relayUpstreamBatch = 32

// RelaySkipSealWhenFull (Solomon push, on by default): the relay does not seal a downstream Data envelope that its
// HTTPS/3 send queue would drop (the queue is full), so overload costs no AEAD work.
var RelaySkipSealWhenFull = true

// readUpstream calls deliver with each datagram read from upstream until a read fails or deliver returns false.
// A datagram is valid only during its deliver call.
func readUpstream(upstream io.Reader, deliver func([]byte) bool) {
	if conn, ok := upstream.(*net.UDPConn); ok && RelayUpstreamBatch {
		if readBatched(conn, deliver) {
			return
		}
	}
	var response [MaxPayloadSize + 1]byte
	for {
		n, err := upstream.Read(response[:])
		if err != nil || !deliver(response[:n]) {
			return
		}
	}
}

// batchReader is ipv4.PacketConn's or ipv6.PacketConn's ReadBatch.
type batchReader interface {
	ReadBatch(ms []ipv4.Message, flags int) (int, error)
}

// readBatched reads with recvmmsg; it returns false, before reading anything, when the socket cannot.
func readBatched(conn *net.UDPConn, deliver func([]byte) bool) bool {
	var reader batchReader
	if remote, ok := conn.RemoteAddr().(*net.UDPAddr); ok && remote.IP.To4() == nil {
		reader = ipv6Batch{ipv6.NewPacketConn(conn)}
	} else {
		reader = ipv4.NewPacketConn(conn)
	}
	buffers := make([]byte, relayUpstreamBatch*(MaxPayloadSize+1))
	messages := make([]ipv4.Message, relayUpstreamBatch)
	for i := range messages {
		messages[i].Buffers = [][]byte{buffers[i*(MaxPayloadSize+1) : (i+1)*(MaxPayloadSize+1)]}
	}
	for {
		n, err := reader.ReadBatch(messages, 0)
		if err != nil {
			return true // the socket closed (or failed): the session ends as with a failed read
		}
		for i := range n {
			if !deliver(messages[i].Buffers[0][:messages[i].N]) {
				return true
			}
		}
	}
}

type ipv6Batch struct{ c *ipv6.PacketConn }

func (b ipv6Batch) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	return b.c.ReadBatch(ms, flags)
}
