package cuventransport

import "sync/atomic"

// simInitialPacketSize, when not 0, is the QUIC initial packet size of HTTPS/3 carriers on both sides (client and
// relay). Only internal/sim sets it: its sockets are not *net.UDPConn, so quic-go runs no path MTU discovery there and
// every carrier would stay at 1200 bytes, where a full 1280-byte inner packet does not fit a DATAGRAM and rides
// capsules instead (the lab's real sockets discover 1452 on a 1500-byte path). 0 (the default) changes nothing.
var simInitialPacketSize atomic.Uint32

// SetSimInitialPacketSize sets simInitialPacketSize (internal/sim only).
func SetSimInitialPacketSize(n uint16) { simInitialPacketSize.Store(uint32(n)) }

// SimInitialPacketSize returns simInitialPacketSize.
func SimInitialPacketSize() uint16 { return uint16(simInitialPacketSize.Load()) }
