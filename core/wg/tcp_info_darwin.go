//go:build darwin

package wg

import (
	"net"
	"time"

	"golang.org/x/sys/unix"
)

// readTCPInfo reads the kernel's TCP_CONNECTION_INFO counters of conn.
func readTCPInfo(conn *net.TCPConn) (tcpInfo, bool) {
	if conn == nil {
		return tcpInfo{}, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return tcpInfo{}, false
	}
	var info *unix.TCPConnectionInfo
	controlErr := raw.Control(func(fd uintptr) {
		info, err = unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
	})
	if controlErr != nil || err != nil || info == nil {
		return tcpInfo{}, false
	}
	return tcpInfo{
		srtt:          time.Duration(info.Srtt) * time.Millisecond,
		rttvar:        time.Duration(info.Rttvar) * time.Millisecond,
		segmentsIn:    info.Rxpackets,
		segmentsOut:   info.Txpackets,
		retransmits:   info.Txretransmitpackets,
		bytesSent:     info.Txbytes,
		bytesReceived: info.Rxbytes,
		outOfOrder:    info.Rxoutoforderbytes / 1400,
	}, true
}
