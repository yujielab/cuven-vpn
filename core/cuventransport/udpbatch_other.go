//go:build !linux

package cuventransport

import "net"

// Batching is Linux-only: elsewhere x/net's batch calls move one datagram per call anyway.
const batchSupported = false

func socketSupportsGSO(*net.UDPConn) bool { return false }

func enableGRO(*net.UDPConn) bool { return false }

func groSegmentSize([]byte) int { return 0 }

func putGSOSize(b []byte, _ int) []byte { return b[:0] }

func gsoFailed(err error) bool { return false }
