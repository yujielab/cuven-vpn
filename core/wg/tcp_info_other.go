//go:build !linux && !darwin

package wg

import "net"

// readTCPInfo reports no kernel counters; the carrier counts what it reads.
func readTCPInfo(*net.TCPConn) (tcpInfo, bool) { return tcpInfo{}, false }
